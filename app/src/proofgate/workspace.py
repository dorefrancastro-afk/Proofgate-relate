"""Names and paths in the trusted local workspace boundary."""

import os
from pathlib import Path
import stat


def canonical_root(path: Path) -> Path:
    root = Path(os.path.abspath(path))
    if root.resolve(strict=False) != root:
        raise ValueError("A workspace path must not traverse symbolic links")
    return root


def require_private_root(root: Path) -> None:
    owner = os.geteuid()
    info = root.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
        raise ValueError("A workspace root must be an owner-controlled directory")
    # A child of an owner-only directory is private even if its own mode is 0755.
    for parent in (root, *root.parents):
        boundary = parent.stat()
        if boundary.st_uid == owner and boundary.st_mode & 0o077 == 0:
            return
    raise ValueError("A workspace requires an owner-only directory boundary")
