"""Capture a closed demo store at a FIFO barrier on the existing Relate owner."""

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
from time import monotonic_ns
from uuid import uuid4

from proofgate.api import _permit_map, _rejected
from proofgate.api_auth import DemoCredentials
from proofgate.api_owner import ApiCoordinator, NativeOwner, _Initialize, _reader
from proofgate.api_protocol import ApiError, ApiRequest, ApiSettings
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, CommandRejected, ResultStatus
from proofgate.coordinator import Lifecycle
from proofgate.replay_runtime import replay_directory
from proofgate.replay_seed import load_fixture
from proofgate.session_read import _active_read_binding
from proofgate.snapshot import EvaluationSnapshot, EvaluationSnapshotRequest, snapshot_fingerprint
from proofgate.storage import StoreUnavailable
from proofgate_evaluation.coordinator import _grant
from proofgate_execution import ExecutionStore
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.procurement import _action_target
from proofgate_resolution.work_unit import owner_cut


_CAPTURE = "CAPTURE_EXPORT"
_AUTHORIZE = "AUTHORIZE_EXPORT"
_EXPORTERS = frozenset({"reviewer", "operator"})
_BUDGETS = {"max_nodes": 2000, "max_edges": 6000}


@dataclass(frozen=True)
class CaptureSnapshot:
    decision_id: str
    destination: Path


@dataclass(frozen=True)
class AuthorizeSnapshot:
    decision_id: str


@dataclass(frozen=True)
class ExportAuthorization:
    workspace_id: str
    session_id: str
    decision_id: str
    scope_id: str
    export_cutoff_sequence: int


@dataclass(frozen=True)
class SnapshotResult:
    path: Path
    workspace_id: str
    session_id: str
    decision_id: str
    scope_id: str
    export_cutoff_sequence: int
    pause_ms: float


def _is_export(request):
    return type(request) is ApiRequest and request.operation in {_CAPTURE, _AUTHORIZE}


def _verify_demo(reader, settings):
    fixture = settings.fixture
    if fixture.base.get("fictional") is not True or not settings.anchors:
        raise CommandRejected("UNAUTHORIZED")
    for anchor in settings.anchors:
        version = reader.version(anchor.version_id)
        if version is None or (version.content_hash, version.kind, version.origin) != (
            anchor.content_hash, "AUTHORITY", f"fixture:PG03-v{fixture.version}",
        ):
            raise CommandRejected("UNAUTHORIZED")


def _scope_universe(history, settings):
    # A whole-store copy includes every persisted scope, including drafts.
    scopes = set(settings.scope_universe)
    for label in ("ScopeRegistry", "PurchaseProposal", "SourceVersion"):
        records = history.query(
            f"MATCH (n:{label} {{session_id:$session}}) RETURN DISTINCT n.scope_id AS scope",
            {"session": history.session_id},
        )
        scopes.update(record["scope"] for record in records if record["scope"] is not None)
    return scopes


def _decision_scope(history, decision_id):
    decision_ref = Ref("Decision", decision_id)
    decision = history.require(decision_ref)
    action_ref = Ref("Action", decision["action_id"])
    action, proposal = _action_target(history, action_ref)
    if Link("VERIFIED_BY", decision_ref) not in history.links(action_ref, "VERIFIED_BY"):
        raise CommandRejected("INTEGRITY_ERROR")
    if any(decision.get(key) != action.get(key) for key in ("action_revision", "payload_hash")):
        raise CommandRejected("INTEGRITY_ERROR")
    return history.require(proposal)["scope_id"]


def _authorize_export(reader, request, settings, workspace_id):
    if request.alias not in _EXPORTERS or request.alias not in settings.authority_sources:
        raise CommandRejected("UNAUTHORIZED")
    history = reader.history
    cut = owner_cut(reader, settings.clock)
    _verify_demo(reader, settings)
    scope = _decision_scope(history, request.payload.decision_id)
    scopes = _scope_universe(history, settings) | {scope}
    if not scopes <= request.scopes:
        raise CommandRejected("REFERENCE_MISSING")
    source = settings.authority_sources[request.alias]
    for identity in sorted(scopes):
        _grant(reader, source, request.alias, "EXPORT", identity,
               cut.effective_at, cut.recorded_sequence, settings.anchors)
    return ExportAuthorization(workspace_id, history.session_id, request.payload.decision_id,
                               scope, cut.recorded_sequence)


def _destination(path, source):
    if not isinstance(path, Path) or not path.is_absolute() or path.name != "store.rl":
        raise CommandRejected("INVALID_DESTINATION")
    parent = path.parent
    if not parent.is_dir() or parent.resolve() != parent or parent == source.parent:
        raise CommandRejected("INVALID_DESTINATION")
    if path.exists() or path.is_symlink():
        raise CommandRejected("DESTINATION_EXISTS")
    return path


def _sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _copy_closed(source, destination, *, verify_copy=False):
    # Relate 1.2.0 in this verified environment is single-file after owner close.
    prefix = (source.name + ".", source.name + "-")
    if any(item.name.startswith(prefix) for item in source.parent.iterdir()):
        raise CommandRejected("SNAPSHOT_SIDECAR_UNSUPPORTED")
    seal = snapshot_fingerprint(source) if verify_copy else None
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output, source.open("rb") as original:
            shutil.copyfileobj(original, output)
            output.flush()
            os.fsync(output.fileno())
        if seal is not None and snapshot_fingerprint(destination) != seal:
            raise CommandRejected("SNAPSHOT_COPY_FAILED")
        _sync_directory(destination.parent)
        return seal
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def _require_snapshot_source(runtime, prior, source):
    if _active_read_binding(runtime.catalog, prior) != source:
        raise StoreUnavailable("The snapshot source differs from the paused owner session")


def _reopen_original(runtime, prior, source):
    _require_snapshot_source(runtime, prior, source)
    reopened = runtime._install(prior.session_id, existing=True)
    try:
        if reopened != prior:
            raise StoreUnavailable("The reopened store differs from the paused owner session")
        _require_snapshot_source(runtime, prior, source)
    except StoreUnavailable:
        runtime.close()
        raise


def _validate_envelope(command, request):
    expected = CaptureSnapshot if request.operation == _CAPTURE else AuthorizeSnapshot
    if type(request.payload) is not expected:
        raise CommandRejected("INVALID_COMMAND")
    if request.request_id != command.request_id or request.session_id != command.session_id:
        raise CommandRejected("INVALID_COMMAND")
    if request.resource not in (None, request.payload.decision_id):
        raise CommandRejected("INVALID_COMMAND")


class MaintenanceCoordinator(ApiCoordinator):
    """Place typed maintenance in the same PG05 command queue as ordinary API work."""

    def __init__(self, assembly, store_factory):
        super().__init__(assembly, store_factory)
        self._paused = False
        self._maintenance_failed = False

    @property
    def maintenance_failed(self):
        with self._changed:
            return self._maintenance_failed

    def _admission_error(self, command, context):
        if self._paused:
            return "NOT_READY"
        if type(command.payload) is EvaluationSnapshotRequest and context.principal_id != "runtime":
            return "UNAUTHORIZED"
        return super()._admission_error(command, context)

    def _dispatch(self, runtime, command):
        request = command.payload
        if type(request) is EvaluationSnapshotRequest:
            return self._evaluation_snapshot(runtime, request)
        if not _is_export(request):
            return super()._dispatch(runtime, command)
        _validate_envelope(command, request)
        reader = _reader(runtime.store)
        with History(runtime.store).read():
            authorized = _authorize_export(reader, request, self.settings, runtime.workspace_id)
        if request.operation == _AUTHORIZE:
            return authorized
        source = _active_read_binding(runtime.catalog, self._session)
        if (authorized.workspace_id, authorized.session_id) != (source.workspace_id, source.session_id):
            raise StoreUnavailable("Export authorization belongs to another store")
        path = _destination(request.payload.destination, source.store_path)
        pause_ms, _ = self._snapshot(runtime, source, path)
        return SnapshotResult(path, authorized.workspace_id, authorized.session_id,
                              authorized.decision_id, authorized.scope_id,
                              authorized.export_cutoff_sequence, pause_ms)

    def _evaluation_snapshot(self, runtime, request):
        source = _active_read_binding(runtime.catalog, self._session)
        path = _destination(request.destination, source.store_path)
        parent = path.parent.stat()
        if path.is_relative_to(runtime.catalog.root) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise CommandRejected("INVALID_DESTINATION")
        reader = _reader(runtime.store)
        with History(runtime.store).read():
            cut = owner_cut(reader, self.settings.clock)
        pause_ms, (digest, size) = self._snapshot(runtime, source, path, verify_copy=True)
        return EvaluationSnapshot(path, self._session.session_id, cut.recorded_sequence,
                                  pause_ms, cut.effective_at, digest, size, runtime.workspace_id)

    def _snapshot(self, runtime, source, path, *, verify_copy=False):
        prior = self._session
        _require_snapshot_source(runtime, prior, source)
        started = monotonic_ns()
        self._set_maintenance(paused=True)
        try:
            runtime.close()
        except BaseException as error:
            self._set_maintenance(paused=True, failed=True)
            raise StoreUnavailable("Could not close the owner before snapshot") from error
        seal = self._copy_and_reopen(runtime, prior, source, path, verify_copy=verify_copy)
        return (monotonic_ns() - started) / 1_000_000, seal

    def _copy_and_reopen(self, runtime, prior, source, path, *, verify_copy):
        copied = False
        try:
            try:
                _require_snapshot_source(runtime, prior, source)
                seal = _copy_closed(source.store_path, path, verify_copy=verify_copy)
                copied = True
            except OSError as error:
                raise CommandRejected("SNAPSHOT_COPY_FAILED") from error
        finally:
            try:
                _reopen_original(runtime, prior, source)
            except BaseException as error:
                self._set_maintenance(paused=True, failed=True)
                if copied:
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        error.add_note("Partial snapshot cleanup failed in the private staging directory")
                raise StoreUnavailable("Could not reopen the original after snapshot") from error
            self._set_maintenance(paused=False)
        return seal

    def _set_maintenance(self, *, paused, failed=False):
        with self._changed:
            self._paused = paused
            self._maintenance_failed = failed
            self._changed.notify_all()


def _existing_only(root, factory):
    catalog = SessionCatalog(root)
    expected = catalog.active_id()
    if expected is None:
        raise FileNotFoundError("No active ProofGate session")
    catalog.store_path(expected, existing=True)

    def open_existing(path, session_id):
        if session_id != expected or not path.is_file():
            raise StoreUnavailable("The expected existing session is unavailable")
        return factory(path, session_id)

    return open_existing


def _unwrap(result):
    if result.status is ResultStatus.SUCCEEDED:
        return result.value
    code = result.code or "STORAGE_UNAVAILABLE"
    if code.startswith("SNAPSHOT_") or result.status is not ResultStatus.REJECTED:
        raise ApiError(503, code, "El dueño local no confirmó el expediente.")
    raise _rejected(code)


class MaintenanceOwner(NativeOwner):
    """The PG18 native owner with closed-copy maintenance and review admission."""

    def __init__(self, path, settings, credentials, timeout, store_factory=ExecutionStore, *, initialize=True):
        super().__init__(path, settings, credentials, timeout, store_factory)
        self._initialize_demo = initialize
        self._blocked = False

    def _guard_reopen(self):
        if self._blocked or (self._worker is not None and self._worker.maintenance_failed):
            raise ApiError(503, "STORAGE_UNAVAILABLE", "El dueño requiere reiniciar tras el mantenimiento.")

    def open(self):
        self._guard_reopen()
        config, _, _ = self._assembly
        factory = self._store_factory
        if not self._initialize_demo:
            factory = _existing_only(config.data_dir, factory)
        worker = MaintenanceCoordinator.start(self._assembly, store_factory=factory)
        try:
            if worker.state is not Lifecycle.READY:
                raise RuntimeError(worker.startup_error or "STORAGE_UNAVAILABLE")
            if self._initialize_demo:
                initial = CommandEnvelope(uuid4().hex, worker.session.session_id, _Initialize())
                _unwrap(worker.submit(initial, CommandContext("runtime")).result(timeout=30))
        except BaseException:
            worker.shutdown()
            raise
        self._worker = worker

    def dispatch(self, request):
        self._guard_reopen()
        return super().dispatch(request)

    def close(self):
        if self._worker is not None and self._worker.maintenance_failed:
            self._blocked = True
        super().close()

    def _export(self, session_id, alias, scopes, operation, payload):
        request_id = uuid4().hex
        with self._lock:
            if not self.ready:
                raise ApiError(503, "STORAGE_UNAVAILABLE", "El dueño local no está disponible.")
            request = ApiRequest(operation, alias, frozenset(scopes), payload.decision_id, payload,
                                 session_id, request_id, workspace_id=self._worker.session.workspace_id)
            work = CommandEnvelope(request_id, session_id, request)
            handle = self._worker.submit(work, request.trusted_context())
        # The caller owns the staging directory until the native copy/reopen finishes.
        return _unwrap(handle.result())

    def capture_snapshot(self, session_id, alias, scopes, decision_id, destination):
        return self._export(session_id, alias, scopes, _CAPTURE, CaptureSnapshot(decision_id, destination))

    def authorize_snapshot(self, session_id, alias, scopes, decision_id):
        return self._export(session_id, alias, scopes, _AUTHORIZE, AuthorizeSnapshot(decision_id))


def _permissions():
    result = _permit_map()
    for alias in _EXPORTERS:
        result[alias] = result[alias].difference({"EXPORTS_UNAVAILABLE"}).union({"EXPORT"})
    return result


def maintenance_lifespan(data_dir, origin, clock, request_timeout=10.0, agent_scopes=None,
                         store_factory=ExecutionStore):
    """Compose the unchanged PG18 routes with the maintenance-capable owner."""

    @asynccontextmanager
    async def lifespan(app):
        fixture = load_fixture()
        scopes = frozenset(row["scope_id"] for row in fixture.base["scope_registries"])
        grants = scopes if agent_scopes is None else frozenset(agent_scopes)
        if not grants <= scopes:
            raise ValueError("Agent scopes must belong to the fictional fixture")
        settings = ApiSettings(fixture, fixture.anchors, dict(fixture.authority_sources), clock, _BUDGETS, scopes)
        with replay_directory(data_dir, create=True) as path:
            credentials = DemoCredentials(path, _permissions(), scopes, grants, origin)
            owner = MaintenanceOwner(path, settings, credentials, request_timeout, store_factory=store_factory)
            try:
                await asyncio.to_thread(owner.open)
                app.state.owner, app.state.credentials = owner, credentials
                yield
            finally:
                try:
                    await asyncio.to_thread(owner.close)
                finally:
                    credentials.close()

    return lifespan
