"""Single-owner Relate worker with ordered commands and persistent sessions."""
import logging
from collections import deque
from dataclasses import dataclass
from enum import StrEnum
from itertools import count
from math import isfinite
from pathlib import Path
from threading import Condition, Event, Thread
from time import monotonic
from typing import Callable

from .catalog import SessionCatalog
from .commands import (
    CommandContext,
    CommandEnvelope,
    CommandRejected,
    CommandResult,
    GetValue,
    PutValues,
    RequestHandle,
    ResetScenario,
    ResultStatus,
)
from .storage import CommitOutcomeUnknown, RelateStore, StoreSessionMismatch, StoreUnavailable


LOG = logging.getLogger(__name__)


def rejection_code(error: ValueError | TypeError) -> str:
    return error.code if isinstance(error, CommandRejected) else "INVALID_COMMAND"


class Lifecycle(StrEnum):
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    READY = "READY"
    DRAINING = "DRAINING"
    FAILED = "FAILED"


@dataclass(frozen=True)
class CoordinatorConfig:
    data_dir: Path
    durability: str = "full"
    queue_capacity: int = 64
    shutdown_timeout: float = 10.0

    def __post_init__(self):
        if not isinstance(self.data_dir, Path) or not self.data_dir.is_absolute():
            raise ValueError("data_dir must be an absolute path")
        if self.durability != "full":
            raise ValueError("ProofGate requires full Relate durability")
        if type(self.queue_capacity) is not int or self.queue_capacity < 1:
            raise ValueError("queue_capacity must be a positive integer")
        if not isfinite(self.shutdown_timeout) or self.shutdown_timeout <= 0:
            raise ValueError("shutdown_timeout must be finite and positive")


@dataclass(frozen=True)
class SessionInfo:
    session_id: str
    store_path: Path
    durability: str
    owner_thread_id: int
    workspace_id: str | None = None


@dataclass
class _Request:
    envelope: CommandEnvelope
    handle: RequestHandle
    sequence: int
    admitted_at: float

    def finish(self, status: ResultStatus, code: str | None = None, *, value=None) -> None:
        self.handle._complete(CommandResult(self.envelope.request_id, status, code, value, self.sequence))
        LOG.info("command id=%r sequence=%d status=%s elapsed=%.6f",
                 self.envelope.request_id, self.sequence, status, monotonic() - self.admitted_at)


class _SessionRuntime:
    """Worker-local catalog and connection lifecycle."""

    def __init__(self, catalog: SessionCatalog, factory: Callable[[Path, str], RelateStore]):
        self.catalog = catalog
        self.factory = factory
        self.workspace_id = catalog.bind_workspace()
        self.store: RelateStore | None = None

    def open(self) -> SessionInfo:
        identity = self.catalog.active_id_for_write()
        if identity is None:
            return self._install(self.catalog.fresh_id(), existing=False)
        return self._install(identity, existing=True)

    def _verify_store_binding(self, path: Path, identity: str) -> None:
        with RelateStore._open(path, read_only=True) as connection:
            RelateStore.check_workspace(connection, identity, self.workspace_id)

    def _open_store(self, path: Path, identity: str, *, existing: bool) -> RelateStore:
        if existing:
            self._verify_store_binding(path, identity)
        store = self.factory(path, identity)
        if not existing:
            try:
                store.bind_new_workspace(self.workspace_id)
                path.chmod(0o600)
            except BaseException:
                store.close()
                raise
        return store

    def _install(self, identity: str, *, existing: bool) -> SessionInfo:
        path = self.catalog.store_path(identity, existing=existing)
        store = self._open_store(path, identity, existing=existing)
        try:
            if not existing:
                self.catalog.activate(identity)
        except Exception:
            store.close()
            raise
        self.store = store
        return SessionInfo(identity, path, store.durability, store.owner_thread_id, self.workspace_id)

    def _close_for_reset(self) -> None:
        try:
            self.close()
        except Exception as error:
            raise StoreUnavailable("Closing the previous session failed") from error

    def reset(self, prior: SessionInfo) -> SessionInfo:
        active = self.catalog.active_id_for_write()
        if (self.workspace_id, active) != (prior.workspace_id, prior.session_id):
            raise StoreSessionMismatch("Reset requires the owner's active session")
        self._close_for_reset()
        try:
            return self._install(self.catalog.fresh_id(), existing=False)
        except Exception:
            try:
                self._install(prior.session_id, existing=True)
            except Exception as error:
                raise StoreUnavailable("Unable to recover the previous session") from error
            raise

    def close(self) -> None:
        store = self.store
        self.store = None
        if store is not None:
            store.close()


class Coordinator:
    def __init__(self, config: CoordinatorConfig, store_factory):
        self._config = config
        self._store_factory = store_factory
        self._changed = Condition()
        self._opened = Event()
        self._state = Lifecycle.STOPPED
        self._startup_error: str | None = None
        self._session: SessionInfo | None = None
        self._queue: deque[_Request] = deque()
        self._tracked: dict[str, RequestHandle] = {}
        self._sequence = count(1)
        self._worker = Thread(target=self._work, name="proofgate-relate")

    @classmethod
    def start(cls, config: CoordinatorConfig, *, store_factory=RelateStore) -> "Coordinator":
        service = cls(config, store_factory)
        service._state = Lifecycle.STARTING
        service._worker.start()
        service._opened.wait()
        return service

    @property
    def state(self) -> Lifecycle:
        with self._changed:
            return self._state

    @property
    def startup_error(self) -> str | None:
        with self._changed:
            return self._startup_error

    @property
    def session(self) -> SessionInfo | None:
        with self._changed:
            return self._session

    def submit(self, command: CommandEnvelope, context: CommandContext) -> RequestHandle:
        handle = RequestHandle(command.request_id)
        with self._changed:
            rejection = self._admission_error(command, context)
            if rejection:
                handle._complete(CommandResult(command.request_id, ResultStatus.REJECTED, rejection))
                return handle
            self._tracked[command.request_id] = handle
            self._queue.append(_Request(command, handle, next(self._sequence), monotonic()))
            self._changed.notify()
        return handle

    def _admission_error(self, command: CommandEnvelope, context: CommandContext) -> str | None:
        if self._state is not Lifecycle.READY:
            return "NOT_READY"
        if not all(isinstance(value, str) and value for value in (command.request_id, context.principal_id)):
            return "INVALID_COMMAND"
        if command.request_id in self._tracked:
            return "DUPLICATE_REQUEST"
        if command.session_id != self._session.session_id:
            return "SESSION_MISMATCH"
        if len(self._queue) >= self._config.queue_capacity:
            return "QUEUE_FULL"
        return None

    def status(self, request_id: str) -> CommandResult | None:
        with self._changed:
            handle = self._tracked.get(request_id)
        return None if handle is None else handle.result(0)

    def shutdown(self) -> None:
        with self._changed:
            if self._state is Lifecycle.READY:
                self._state = Lifecycle.DRAINING
                self._changed.notify_all()
        self._worker.join(self._config.shutdown_timeout)
        if self._worker.is_alive():
            raise TimeoutError("Worker still draining; submitted outcomes remain queryable")

    def _next_request(self) -> _Request | None:
        with self._changed:
            self._changed.wait_for(lambda: self._queue or self._state is not Lifecycle.READY)
            return self._queue.popleft() if self._queue else None

    def _work(self) -> None:
        try:
            with SessionCatalog(self._config.data_dir) as catalog:
                self._serve(_SessionRuntime(catalog, self._store_factory))
        except BaseException as error:
            LOG.info("worker stopped with %s", type(error).__name__)
            startup_code = error.startup_code if isinstance(error, StoreUnavailable) else "STORAGE_UNAVAILABLE"
            self._finish_worker(failed=True, startup_code=startup_code)
        else:
            self._finish_worker(failed=False)
        finally:
            self._opened.set()

    def _serve(self, runtime: _SessionRuntime) -> None:
        try:
            session = runtime.open()
            with self._changed:
                self._session = session
                self._state = Lifecycle.READY
            LOG.info("ready session=%s owner_thread=%d durability=%s",
                     session.session_id, session.owner_thread_id, session.durability)
            self._opened.set()
            while request := self._next_request():
                self._run_request(runtime, request)
        finally:
            runtime.close()

    def _finish_worker(self, *, failed: bool, startup_code: str | None = None) -> None:
        with self._changed:
            if failed and self._state is Lifecycle.STARTING:
                self._startup_error = startup_code
            self._state = Lifecycle.FAILED if failed else Lifecycle.STOPPED
            pending = list(self._queue)
            self._queue.clear()
            self._session = None
        for request in pending:
            request.finish(ResultStatus.FAILED, "WORKER_UNAVAILABLE")

    def _run_request(self, runtime: _SessionRuntime, request: _Request) -> None:
        command = request.envelope
        rejection = self._dispatch_error(command)
        if rejection:
            request.finish(ResultStatus.REJECTED, rejection)
            return
        try:
            value = self._dispatch(runtime, command)
        except CommitOutcomeUnknown:
            request.finish(ResultStatus.OUTCOME_UNKNOWN, "COMMIT_UNKNOWN")
            raise StoreUnavailable("Connection uncertain after commit")
        except StoreUnavailable:
            request.finish(ResultStatus.FAILED, "STORAGE_UNAVAILABLE")
            raise
        except (TypeError, ValueError) as error:
            request.finish(ResultStatus.REJECTED, rejection_code(error))
        except Exception as error:
            LOG.info("command id=%r failed with %s", command.request_id, type(error).__name__)
            request.finish(ResultStatus.FAILED, "STORAGE_UNAVAILABLE")
        except BaseException:
            request.finish(ResultStatus.OUTCOME_UNKNOWN, "WORKER_UNAVAILABLE")
            raise
        else:
            request.finish(ResultStatus.SUCCEEDED, value=value)

    def _dispatch_error(self, command: CommandEnvelope) -> str | None:
        if command.session_id != self._session.session_id:
            return "SESSION_MISMATCH"
        if command.deadline is not None:
            if type(command.deadline) not in (int, float):
                return "INVALID_COMMAND"
            if isinstance(command.deadline, float) and not isfinite(command.deadline):
                return "INVALID_COMMAND"
            if monotonic() >= command.deadline:
                return "DEADLINE_EXPIRED"
        return None

    def _dispatch(self, runtime: _SessionRuntime, command: CommandEnvelope):
        match command.payload:
            case GetValue(key):
                return runtime.store.get(key)
            case PutValues(values):
                return runtime.store.put_many(values)
            case ResetScenario():
                session = runtime.reset(self._session)
                with self._changed:
                    self._session = session
                return session
            case _:
                raise ValueError("Unsupported command payload")
