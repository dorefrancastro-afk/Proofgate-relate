"""Own a replay session and call the existing typed services in serial phases."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
import fcntl
import os
from uuid import uuid4

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate.storage import ActiveSessionMissing, WorkspaceMismatch, WorkspaceUnbound
from proofgate.workspace import canonical_root, require_private_root
from proofgate_execution import ExecutionStore
from proofgate_graph import GraphCoordinator
from proofgate_graph.commands import GraphEnvelope
from proofgate_impact import ImpactCoordinator


class ReplayFailure(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@contextmanager
def replay_directory(path, *, create):
    try:
        path = canonical_root(path)
    except ValueError as error:
        raise ReplayFailure("INVALID_DATA_DIR", "El directorio de datos debe ser directo.") from error
    if create:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        require_private_root(path)
    except (OSError, ValueError) as error:
        raise ReplayFailure("INVALID_DATA_DIR", "El directorio de datos debe ser privado y pertenecer al usuario.") from error
    root = path
    flags = os.O_NOFOLLOW | (os.O_RDWR | os.O_CREAT if create else os.O_RDONLY)
    try:
        lock = os.open(root / ".proofgate-replay.lock", flags, 0o600)
    except FileNotFoundError:
        # A previously created graph remains inspectable with its original owner lease.
        yield root
        return
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ReplayFailure("DATA_DIR_BUSY", "El directorio ya tiene una operación activa.") from error
        yield root
    finally:
        os.close(lock)


def _install_fresh(root):
    with SessionCatalog(root) as catalog:
        runtime = _SessionRuntime(catalog, ExecutionStore)
        try:
            prior = catalog.active_id_for_write()
            if prior is not None:
                runtime._verify_store_binding(catalog.store_path(prior, existing=True), prior)
            return prior, runtime._install(catalog.fresh_id(), existing=False)
        finally:
            runtime.close()


def create_session(root):
    try:
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="proofgate-session") as worker:
            return worker.submit(_install_fresh, root).result()
    except BlockingIOError as error:
        raise ReplayFailure("DATA_DIR_BUSY", "Ya hay un escritor en el directorio de datos.") from error
    except ActiveSessionMissing as error:
        raise ReplayFailure(error.startup_code, "Falta el marcador de sesión activa. Se conserva el historial.") from error
    except (WorkspaceMismatch, WorkspaceUnbound) as error:
        raise ReplayFailure(error.startup_code, "El almacén requiere una identidad de workspace válida.") from error


class ReplayRuntime:
    def __init__(self, root, session_id, bundle):
        self.config = CoordinatorConfig(root)
        self.session_id = session_id
        self.anchors = bundle.anchors
        self.authority_sources = bundle.authority_sources
        self.set_time(bundle.base["clock"]["t0"])

    def set_time(self, instant):
        self._time = datetime.fromisoformat(instant) if isinstance(instant, str) else instant

    def clock(self):
        return self._time

    def _open(self, service, options):
        if service is GraphCoordinator:
            return service.start(self.config, store_factory=ExecutionStore)
        defaults = {"clock": self.clock, "anchors": self.anchors}
        if service is not ImpactCoordinator:
            defaults["authority_sources"] = self.authority_sources
        return service.start_fixture(self.config, store_factory=ExecutionStore, **(defaults | options))

    @contextmanager
    def worker(self, service, **options):
        worker = self._open(service, options)
        try:
            if worker.state is not Lifecycle.READY:
                raise ReplayFailure(worker.startup_error or "OWNER_UNAVAILABLE",
                                    "No se pudo iniciar el dueño de Relate.")
            if worker.session.session_id != self.session_id:
                raise ReplayFailure("SESSION_CHANGED", "La sesión del recorrido cambió entre fases.")
            yield worker
        finally:
            worker.shutdown()

    def send(self, worker, payload, actor="operator", setup=False, request_id=None):
        envelope = GraphEnvelope if setup else CommandEnvelope
        command = envelope(request_id or uuid4().hex, self.session_id, payload)
        result = worker.submit(command, CommandContext(actor)).result(timeout=30)
        if result.status != ResultStatus.SUCCEEDED:
            raise ReplayFailure(result.code or "COMMAND_FAILED",
                                f"{type(payload).__name__} terminó en {result.status}.")
        return result.value
