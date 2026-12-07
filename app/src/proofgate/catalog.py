"""Persistent active-session pointer and exclusive data-directory lease."""
from contextlib import contextmanager
import fcntl
import json
import os
import re
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

from proofgate_evidence.integrity import EvidenceError, decode_json

from .storage import ActiveSessionMissing, StoreSessionMismatch, WorkspaceMismatch, WorkspaceUnbound
from .workspace import canonical_root, require_private_root


_IDENTITY = re.compile(r"[0-9a-f]{32}")
_MARKER_MAX_BYTES = 512


def _read_marker(path: Path, field: str, label: str, invalid: type[Exception]) -> str | None:
    message = f"Invalid {label} marker"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise invalid(message) from error
    with os.fdopen(descriptor, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise invalid(message)
        raw = file.read(_MARKER_MAX_BYTES + 1)
        if len(raw) > _MARKER_MAX_BYTES:
            raise invalid(message)
    try:
        data = decode_json(raw)
    except EvidenceError as error:
        raise invalid(message) from error
    if (not isinstance(data, dict) or set(data) != {"version", field}
            or type(data["version"]) is not int or data["version"] != 1):
        raise invalid(message)
    identity = data[field]
    if not isinstance(identity, str) or _IDENTITY.fullmatch(identity) is None:
        raise invalid(message)
    return identity


def _require_read_lease(descriptor: int, path: Path) -> None:
    message = "The read lease does not identify the existing private store lock"
    lease = os.fstat(descriptor)
    if (not stat.S_ISREG(lease.st_mode) or lease.st_uid != os.geteuid()
            or lease.st_mode & 0o077 or lease.st_nlink != 1):
        raise StoreSessionMismatch(message)
    try:
        named = path.stat(follow_symlinks=False)
    except FileNotFoundError as error:
        raise StoreSessionMismatch(message) from error
    if not os.path.samestat(lease, named):
        raise StoreSessionMismatch(message)


class SessionCatalog:
    def __init__(self, data_dir: Path):
        self.root = canonical_root(data_dir).resolve(strict=True)
        require_private_root(self.root)
        self._active = self.root / "active.json"
        self._workspace = self.root / ".proofgate-workspace.json"
        self._lock = self.root / ".proofgate.lock"
        self._lease: int | None = None
        self._lease_read_only = False

    def __enter__(self):
        return self._acquire_lease(os.O_RDWR | os.O_CREAT)

    @contextmanager
    def _read_existing_lease(self):
        # The former owner left this lock. Share its exclusion without
        # creating a file or opening the lease descriptor for writing.
        self._acquire_lease(os.O_RDONLY | os.O_NONBLOCK, read_only=True)
        self._lease_read_only = True
        try:
            yield self
            _require_read_lease(self._lease, self._lock)
        finally:
            self.__exit__()

    def _acquire_lease(self, flags, *, read_only=False):
        fd = os.open(self._lock, flags | os.O_NOFOLLOW, 0o600)
        try:
            if read_only:
                _require_read_lease(fd, self._lock)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if read_only:
                _require_read_lease(fd, self._lock)
        except (OSError, StoreSessionMismatch):
            os.close(fd)
            raise
        self._lease = fd
        return self

    def __exit__(self, *_):
        os.close(self._lease)
        self._lease = None
        self._lease_read_only = False

    def workspace_id(self) -> str | None:
        if self._lease is None:
            raise RuntimeError("Reading workspace identity requires the store lease")
        return _read_marker(self._workspace, "workspace_id", "workspace", WorkspaceMismatch)

    def bind_workspace(self) -> str:
        identity = self.workspace_id()
        if identity is not None:
            return identity
        if self._active.exists() or self._active.is_symlink() or any(self.root.glob("*.rl")):
            raise WorkspaceUnbound("An existing store requires explicit workspace migration")
        identity = uuid4().hex
        self._write_marker(self._workspace, {"version": 1, "workspace_id": identity})
        return identity

    def active_id(self) -> str | None:
        return _read_marker(self._active, "session_id", "active session", ValueError)

    def active_id_for_write(self) -> str | None:
        if self._lease is None or self._lease_read_only:
            raise RuntimeError("Selecting a writable session requires the writable store lease")
        identity = self.active_id()
        if identity is None and any(path.name.endswith(".rl") for path in self.root.iterdir()):
            raise ActiveSessionMissing("The active session marker is missing")
        return identity

    def store_path(self, identity: str, *, existing: bool) -> Path:
        if _IDENTITY.fullmatch(identity) is None:
            raise ValueError("Invalid session identity")
        path = self.root / f"{identity}.rl"
        if path.is_symlink():
            raise ValueError("The session store must be a regular file")
        if existing and not path.is_file():
            raise FileNotFoundError("The active session store is missing")
        if not existing and path.exists():
            raise FileExistsError("The new session store already exists")
        return path

    def fresh_id(self) -> str:
        return uuid4().hex

    def activate(self, identity: str) -> None:
        self._write_marker(self._active, {"version": 1, "session_id": identity})

    def _write_marker(self, destination, data):
        if self._lease_read_only:
            raise RuntimeError("A read-only lease cannot change session markers")
        with NamedTemporaryFile(dir=self.root, delete=False, prefix=".pg-marker-") as file:
            temporary = Path(file.name)
            try:
                file.write((json.dumps(data) + "\n").encode())
                file.flush()
                os.fsync(file.fileno())
            except OSError:
                temporary.unlink(missing_ok=True)
                raise
        try:
            os.replace(temporary, destination)
        except OSError:
            temporary.unlink(missing_ok=True)
            raise
