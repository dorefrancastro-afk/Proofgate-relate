"""Bind a private read to the owner-selected active Relate instance."""

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import stat

from proofgate_graph.versioned import VersionedStore

from .coordinator import SessionInfo
from .storage import StoreSessionMismatch, WorkspaceMismatch


@dataclass(frozen=True)
class _ActiveSessionRead:
    workspace_id: str
    session_id: str
    store_path: Path
    instance_identity: tuple[int, int]
    store_identity: tuple[int, int]

    def matches_session(self, session):
        return (type(session) is SessionInfo and session.durability == "full"
                and (self.workspace_id, self.session_id, self.store_path)
                == (session.workspace_id, session.session_id, session.store_path))


def _active_read_binding(lease, session):
    """Resolve only the captured current session under the existing store lease."""
    try:
        workspace, identity = lease.workspace_id(), lease.active_id()
        if (type(session) is not SessionInfo or workspace is None or identity is None
                or (workspace, identity) != (session.workspace_id, session.session_id)
                or session.durability != "full"):
            raise StoreSessionMismatch("The captured session is no longer current")
        path = lease.store_path(identity, existing=True)
        if path != session.store_path or path.parent != lease.root:
            raise StoreSessionMismatch("The current session belongs to another instance")
        root = lease.root.stat(follow_symlinks=False)
        store = path.stat(follow_symlinks=False)
        if not stat.S_ISDIR(root.st_mode) or not stat.S_ISREG(store.st_mode) or store.st_nlink != 1:
            raise StoreSessionMismatch("The current session store is not isolated")
    except (OSError, ValueError, WorkspaceMismatch) as error:
        raise StoreSessionMismatch("The current session store cannot be bound") from error
    return _ActiveSessionRead(workspace, identity, path, (root.st_dev, root.st_ino), (store.st_dev, store.st_ino))


@contextmanager
def _read_current_session(lease, session, *, expected=None):
    """Read an exact closed-owner snapshot, without falling back to history."""
    binding = _active_read_binding(lease, session)
    if expected is not None and binding != expected:
        raise StoreSessionMismatch("The active store changed before opening")
    with VersionedStore._open(binding.store_path, read_only=True) as native:
        native.autocommit = False
        try:
            try:
                VersionedStore.check_workspace(native, binding.session_id, binding.workspace_id)
            except WorkspaceMismatch as error:
                raise StoreSessionMismatch("The native store belongs to another session or workspace") from error
            if _active_read_binding(lease, session) != binding:
                raise StoreSessionMismatch("The active store changed before the read")
            yield native, binding
        finally:
            native.rollback()
    if _active_read_binding(lease, session) != binding:
        raise StoreSessionMismatch("The active store changed while reading")
