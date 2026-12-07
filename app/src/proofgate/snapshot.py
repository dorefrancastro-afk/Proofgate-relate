"""Internal evaluation access to a closed, detached Relate copy."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from hashlib import file_digest
import os
from pathlib import Path

from proofgate.commands import CommandRejected
from proofgate.storage import RelateStore, WorkspaceMismatch


@dataclass(frozen=True)
class EvaluationSnapshotRequest:
    destination: Path


@dataclass(frozen=True)
class EvaluationSnapshot:
    path: Path
    session_id: str
    recorded_sequence: int
    pause_ms: float
    effective_at: datetime
    store_sha256: str
    store_size_bytes: int
    workspace_id: str

    def _verify(self):
        if snapshot_fingerprint(self.path) != (self.store_sha256, self.store_size_bytes):
            raise CommandRejected("SNAPSHOT_INTEGRITY")

    @contextmanager
    def open(self):
        from proofgate_evidence.historical import _reader

        self._verify()
        try:
            with RelateStore._open(self.path, read_only=True) as connection:
                # In Relate 1.2.0, this mode rejects write statements immediately.
                # Manual transactions can stage a write even when its commit is refused.
                try:
                    RelateStore.check_workspace(connection, self.session_id, self.workspace_id)
                except WorkspaceMismatch as error:
                    raise CommandRejected("SNAPSHOT_WORKSPACE_MISMATCH") from error
                reader = _reader(connection, self.session_id)
                if reader.cutoff() != self.recorded_sequence:
                    raise CommandRejected("SNAPSHOT_CUTOFF_MISMATCH")
                yield reader
        finally:
            self._verify()


def snapshot_fingerprint(path):
    if not path.is_file() or path.resolve() != path:
        raise CommandRejected("SNAPSHOT_UNAVAILABLE")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stored:
        digest = file_digest(stored, "sha256").hexdigest()
        return digest, os.fstat(stored.fileno()).st_size
