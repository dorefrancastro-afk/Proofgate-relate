"""The PG-05 worker's connection and transaction boundary."""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
import os
from pathlib import Path
import threading

import relate

from proofgate.commands import CommandRejected


_DURABILITY_ENV = "RELATE_DURABILITY_MODE"
_OPEN_LOCK = threading.Lock()
_READ_SESSION = "MATCH (s:ProofGateSession) RETURN s.id AS id"
_CREATE_SESSION = "CREATE (:ProofGateSession {id:$session})"
_READ_WORKSPACE = "MATCH (s:ProofGateSession) RETURN s.id AS id, s.workspace_id AS workspace_id"
_BIND_WORKSPACE = "MATCH (s:ProofGateSession {id:$session}) SET s.workspace_id=$workspace"
_READ_VALUE = (
    "MATCH (:ProofGateSession {id:$session})-[:HAS_PROBE_VALUE]->"
    "(v:ProofGateValue {key:$key}) RETURN v.value AS value"
)
_WRITE_VALUE = (
    "MATCH (s:ProofGateSession {id:$session}) "
    "MERGE (s)-[:HAS_PROBE_VALUE]->(v:ProofGateValue {key:$key}) "
    "SET v.value=$value RETURN v.value AS value"
)


class StoreUnavailable(RuntimeError):
    """The connection cannot safely serve this request."""

    startup_code = "STORAGE_UNAVAILABLE"


class StoreSessionMismatch(StoreUnavailable):
    """The existing store does not identify the requested session."""


class ActiveSessionMissing(StoreUnavailable):
    """Existing stores require an explicit active-session marker."""

    startup_code = "ACTIVE_SESSION_MISSING"


class WorkspaceMismatch(StoreUnavailable):
    """The store or catalog belongs to a different local workspace."""

    startup_code = "WORKSPACE_MISMATCH"


class WorkspaceUnbound(StoreUnavailable):
    """Require an explicit migration of a legacy writable workspace."""

    startup_code = "WORKSPACE_UNBOUND"


class CommitOutcomeUnknown(RuntimeError):
    """Commit returned an error after the write may have reached the store."""


class RelateStore:
    """Operate on one persisted session from the thread that opens the store."""

    durability = "full"

    def __init__(self, path: Path, session_id: str) -> None:
        if not path.is_absolute() or path.suffix != ".rl":
            raise ValueError("The Relate store requires an absolute .rl path")
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("Session ID must be a nonempty string")

        self._owner = threading.current_thread()
        self.owner_thread_id = threading.get_ident()
        self._session_id = session_id
        self._path = path
        self._closed = False
        self._poisoned = False
        self._in_transaction = False
        self._transaction_token = None
        self._statement_serial = 0
        existing = path.exists()
        self._connection = self._open(path)
        try:
            self._connection.autocommit = False
            self._check_session(existing)
        except BaseException as error:
            try:
                self.close()
            except Exception as close_error:
                error.add_note(f"Store close also failed: {close_error}")
            raise

    @classmethod
    def _open(cls, path: Path, *, read_only: bool = False) -> relate.Connection:
        # Relate captures the process-wide setting at native open.
        with _OPEN_LOCK:
            previous_mode = os.environ.get(_DURABILITY_ENV)
            os.environ[_DURABILITY_ENV] = cls.durability
            try:
                return relate.connect(str(path), read_only=read_only)
            finally:
                if previous_mode is None:
                    os.environ.pop(_DURABILITY_ENV, None)
                else:
                    os.environ[_DURABILITY_ENV] = previous_mode

    @staticmethod
    def check_workspace(connection, session_id, workspace_id):
        if connection.execute(_READ_WORKSPACE).data() != [{"id": session_id, "workspace_id": workspace_id}]:
            raise WorkspaceMismatch("The native session belongs to a different workspace")

    def bind_new_workspace(self, workspace_id) -> None:
        with self._transaction():
            self._execute(_BIND_WORKSPACE, {"session": self._session_id, "workspace": workspace_id})
            self.check_workspace(self._connection, self._session_id, workspace_id)

    def _check_session(self, existing: bool) -> None:
        if self._read("RETURN 1 AS health") != [{"health": 1}]:
            raise StoreUnavailable("Relate health query failed")

        sessions = self._read(_READ_SESSION)
        if sessions == [{"id": self._session_id}]:
            return
        if sessions or existing:
            raise StoreSessionMismatch("The Relate store has a missing or different session ID")

        with self._transaction():
            self._execute(_CREATE_SESSION, {"session": self._session_id})

    def get(self, key: str) -> str | None:
        self._check_key(key)
        rows = self._read(_READ_VALUE, {"session": self._session_id, "key": key})
        if not rows:
            return None
        if len(rows) != 1 or not isinstance(rows[0].get("value"), str):
            raise StoreUnavailable("The Relate store contains an invalid value record")
        return rows[0]["value"]

    def put(self, key: str, value: str) -> None:
        self.put_many(((key, value),))

    def put_many(self, values: Sequence[tuple[str, str]]) -> None:
        values = tuple(values)
        for key, value in values:
            self._check_key(key)
            if not isinstance(value, str):
                raise ValueError("Value must be a string")

        with self._transaction():
            for key, value in values:
                records = self._execute(
                    _WRITE_VALUE, {"session": self._session_id, "key": key, "value": value}
                ).data()
                if records != [{"value": value}]:
                    raise StoreUnavailable("The Relate store failed to write one value record")

    def _read(self, query: str, parameters: dict[str, str] | None = None) -> list[dict]:
        with self._read_transaction():
            return self._execute(query, parameters).data()

    @contextmanager
    def _transaction_boundary(self) -> Iterator[None]:
        self._require_available()
        if self._in_transaction:
            raise CommandRejected("NESTED_TRANSACTION")
        self._in_transaction = True
        self._transaction_token = object()
        try:
            yield
        finally:
            self._transaction_token = None
            self._in_transaction = False

    @contextmanager
    def _read_transaction(self) -> Iterator[None]:
        with self._transaction_boundary():
            try:
                yield
            finally:
                self._rollback()

    @contextmanager
    def _transaction(self) -> Iterator[None]:
        with self._transaction_boundary():
            try:
                yield
            except BaseException:
                self._rollback()
                raise
            self._commit()

    def _commit(self) -> None:
        try:
            self._connection.commit()
        except Exception as error:
            unknown = CommitOutcomeUnknown("Relate did not confirm the write")
            try:
                self._rollback()
            except StoreUnavailable as rollback_error:
                unknown.add_note(str(rollback_error))
            raise unknown from error

    def _rollback(self) -> None:
        try:
            self._connection.rollback()
        except Exception as error:
            self._poisoned = True
            raise StoreUnavailable("Relate rollback failed. Restart the service.") from error

    def _execute(self, query: str, parameters: dict[str, str] | None = None) -> relate.Cursor:
        self._require_available()
        # Native observers can pin the current statement boundary before any
        # other code reads or mutates this connection.
        self._statement_serial += 1
        return self._connection.execute(query, parameters)

    def _require_owner(self) -> None:
        if threading.current_thread() is not self._owner:
            raise StoreUnavailable("Relate must be used from its owner thread")

    def _require_available(self) -> None:
        self._require_owner()
        if self._closed or self._poisoned:
            raise StoreUnavailable("The Relate connection is unavailable")

    @staticmethod
    def _check_key(key: str) -> None:
        if not isinstance(key, str) or not key:
            raise ValueError("Value key must be a nonempty string")

    def close(self) -> None:
        self._require_owner()
        try:
            self._connection.close()
        finally:
            self._closed = True
