"""Adapt the local API to the native single-owner command lifecycle."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from threading import Lock
from uuid import uuid4

from proofgate.commands import CommandContext, CommandEnvelope, CommandRejected, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, SessionInfo
from proofgate.replay_seed import seed_replay, stage_change
from proofgate.storage import StoreUnavailable
from proofgate_approvals import Approve
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.persistence import EvaluationHistory
from proofgate_execution import ExecutionStore
from proofgate_execution.changes import apply_change
from proofgate_graph import GraphCoordinator, PublishSourceVersion
from proofgate_graph.coordinator import _HANDLERS
from proofgate_graph.history import History
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .api_mutations import mutate, register_source
from .api_protocol import ApiError, ApiRequest, TrustedContext
from .api_reads import _authorize, read_operation


_READS = frozenset({"LIST_ACTIONS", "GET_ACTION", "GET_EVIDENCE", "LIST_CHANGES", "GET_IMPACT"})
_INITIAL_SCENARIO = "policy-change"
_WITNESS_READS = {"EXPERIMENTS", "AGENT_RUNS_UNAVAILABLE", "EXPORTS_UNAVAILABLE"}


class _Initialize:
    """Private startup command. It has no HTTP route."""


def _reader(store):
    reader = EvidenceReader(store)
    reader.history = EvaluationHistory(store)
    return reader


@dataclass(frozen=True)
class _SeedAdmission:
    anchors: tuple
    sources: dict


class _SeedRuntime:
    """Replay the immutable PG-03 scenario inside one startup transaction."""

    def __init__(self, reader, settings):
        self.reader = reader
        self.settings = settings
        self.session_id = reader.history.session_id

    def set_time(self, value):
        self.time = datetime.fromisoformat(value)

    @contextmanager
    def worker(self, _service):
        yield self

    def send(self, _worker, payload, actor="operator", setup=False, request_id=None):
        history = self.reader.history
        if setup and isinstance(payload, PublishSourceVersion):
            return register_source(history._store, payload)
        if setup:
            return _HANDLERS[type(payload)](history, payload)
        if not isinstance(payload, Approve):
            raise CommandRejected("INVALID_COMMAND")
        admission = _SeedAdmission(self.settings.anchors, self.settings.authority_sources)
        return apply_change(self.reader, payload, request_id, actor, self.time, self.reader.cutoff(), admission)


def _seed(store, settings, scenario):
    adapter = _SeedRuntime(_reader(store), settings)
    with History(store).transaction():
        seed_replay(adapter, settings.fixture, scenario)
        stage_change(adapter, settings.fixture, scenario)


class ApiCoordinator(GraphCoordinator):
    def __init__(self, assembly, store_factory):
        config, self.settings, self.credentials = assembly
        super().__init__(config, store_factory)

    def _admission_error(self, command, context):
        request = command.payload
        if type(request) is ApiRequest:
            if request.alias != context.principal_id:
                return "UNAUTHORIZED"
            if self.credentials is not None:
                if (type(context) is not TrustedContext or context != request.trusted_context()
                        or self._session is None or context.workspace_id != self._session.workspace_id
                        or not self.credentials.matches_owner_context(context)):
                    return "UNAUTHORIZED"
        if type(request) is _Initialize and context.principal_id != "runtime":
            return "UNAUTHORIZED"
        return super()._admission_error(command, context)

    def _run_request(self, runtime, request):
        try:
            super()._run_request(runtime, request)
        finally:
            # The HTTP caller already holds its own handle. The native ledger owns recovery.
            with self._changed:
                self._tracked.pop(request.envelope.request_id, None)

    def _dispatch(self, runtime, command):
        request = command.payload
        if type(request) is _Initialize:
            return self._initialize(runtime.store, runtime.workspace_id)
        if (type(request) is not ApiRequest or request.session_id != command.session_id
                or request.request_id != command.request_id):
            raise CommandRejected("INVALID_COMMAND")
        if request.operation == "RESET_SCENARIO":
            return self._reset(runtime, request)
        if request.operation in _READS or request.operation in _WITNESS_READS:
            reader = _reader(runtime.store)
            with History(runtime.store).read():
                cut = owner_cut(reader, self.settings.clock)
                if request.operation in _WITNESS_READS:
                    _authorize(reader, request, self.settings, cut.effective_at, cut.recorded_sequence)
                    return None
                return read_operation(reader, request, self.settings, cut.effective_at, cut.recorded_sequence)
        return mutate(runtime, request, self.settings)

    def _initialize(self, store, workspace_id):
        history = History(store)
        with history.read():
            def has(label):
                return bool(history.query(
                    f"MATCH (n:{label} {{session_id:$session}}) RETURN 1 AS found LIMIT 1",
                    {"session": history.session_id},
                ))

            sources, actions = has("Source"), has("Action")
        if sources != actions:
            raise CommandRejected("DEMO_STORE_INCOMPLETE")
        if not sources:
            _seed(store, self.settings, _INITIAL_SCENARIO)
        self.credentials.rotate(history.session_id, workspace_id)

    def _reset(self, runtime, request):
        if request.alias != "operator" or request.scopes != self.settings.scope_universe:
            raise CommandRejected("UNAUTHORIZED")
        reader = _reader(runtime.store)
        with History(runtime.store).read():
            cut = owner_cut(reader, self.settings.clock)
            for scope in sorted(request.scopes):
                _grant(reader, self.settings.authority_sources[request.alias], request.alias, "RESET_SCENARIO",
                       scope, cut.effective_at, cut.recorded_sequence, self.settings.anchors)
        previous = self._session
        catalog = runtime.catalog
        identity = catalog.fresh_id()
        path = catalog.store_path(identity, existing=False)
        runtime._close_for_reset()
        try:
            store = runtime.store = runtime._open_store(path, identity, existing=False)
            _seed(store, self.settings, request.payload.scenario)
            catalog.activate(identity)
            self.credentials.rotate(identity, runtime.workspace_id)
        except Exception:
            try:
                runtime.close()
                runtime._install(previous.session_id, existing=True)
                catalog.activate(previous.session_id)
            except Exception as error:
                raise StoreUnavailable("Unable to restore the prior demo session") from error
            raise
        with self._changed:
            self._session = SessionInfo(identity, path, store.durability,
                                        store.owner_thread_id, runtime.workspace_id)
        return {"session_id": identity, "previous_session_id": previous.session_id,
                "workspace_id": runtime.workspace_id,
                "scenario": request.payload.scenario}


class NativeOwner:
    def __init__(self, path, settings, credentials, timeout, store_factory=ExecutionStore):
        self._assembly = CoordinatorConfig(path), settings, credentials
        self._timeout = timeout
        self._store_factory = store_factory
        self._lock = Lock()
        self._worker = None

    def open(self):
        worker = ApiCoordinator.start(self._assembly, store_factory=self._store_factory)
        try:
            if worker.state != Lifecycle.READY:
                code = worker.startup_error or "STORAGE_UNAVAILABLE"
                raise RuntimeError(f"{code}: directorio en uso o almacén inaccesible")
            request_id, session = uuid4().hex, worker.session.session_id
            result = worker.submit(CommandEnvelope(request_id, session, _Initialize()),
                                   CommandContext("runtime")).result(timeout=30)
            if result.status != ResultStatus.SUCCEEDED:
                raise RuntimeError(result.code or "STARTUP_UNAVAILABLE")
        except BaseException:
            worker.shutdown()
            raise
        self._worker = worker

    @property
    def ready(self):
        return self._worker is not None and self._worker.state == Lifecycle.READY

    @property
    def workspace_id(self):
        worker = self._worker
        session = worker.session if worker is not None else None
        return session.workspace_id if session is not None else None

    def dispatch(self, request):
        with self._lock:
            if not self.ready:
                try:
                    self.close()
                    self.open()
                except (OSError, RuntimeError, TimeoutError) as error:
                    raise ApiError(503, "STORAGE_UNAVAILABLE", "El almacén local no está disponible.") from error
            worker = self._worker
            envelope = CommandEnvelope(request.request_id, request.session_id, request)
            handle = worker.submit(envelope, request.trusted_context())
        result = handle.result(self._timeout)
        if result.code == "COMMIT_UNKNOWN":
            # Do not retry the command here. Wait for the native lease to be released.
            try:
                worker.shutdown()
            except TimeoutError:
                return result
        return result

    def close(self):
        if self._worker is not None:
            self._worker.shutdown()
            self._worker = None
