"""Fixed-format local evidence bundles and their validation boundary."""

from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from datetime import datetime
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat

SCHEMA = "proofgate.evidence.v1"
DOCUMENTS = (
    "decision.json", "sources.json", "events.json", "proposal.json", "approvals.json",
    "paths.json", "scope.json", "receipt.json", "agent_run.json",
)
STORE = "store.rl"
MANIFEST = "manifest.json"
FILES = frozenset((STORE, *DOCUMENTS))
ORIGIN_MODES = frozenset({"replay", "offline-double"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_EXPORT_ID = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MAX_JSON = 8 * 1024 * 1024
_MAX_STORE = 96 * 1024 * 1024
_SENSITIVE_FIELD = re.compile(
    rb'(?i)\\?"(?:api[_-]?key|authorization|password|private[_-]?reasoning|redacted[_-]?thinking|'
    rb'thinking|demo[_-]?control|demo[_-]?csrf|csrf[_-]?token|access[_-]?token|capabilities)\\?"\s*:'
)
_SENSITIVE_VALUE = re.compile(
    rb'(?i)\b(?:sk-ant-(?:api|admin)[A-Za-z0-9_-]{12,}|sk-(?:proj-)?[A-Za-z0-9_-]{24,}|'
    rb'gh[pousr]_[A-Za-z0-9_]{24,}|Bearer[ \t]+[A-Za-z0-9_.~-]{24,})\b'
    rb'|-----BEGIN [A-Z ]*PRIVATE KEY-----'
)


class EvidenceError(RuntimeError):
    def __init__(self, code, status=422):
        self.code = code
        self.status = status
        super().__init__(code)


def identifier(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def export_identifier(value):
    return isinstance(value, str) and _EXPORT_ID.fullmatch(value) is not None


def reject_sensitive(raw):
    if _SENSITIVE_FIELD.search(raw) or _SENSITIVE_VALUE.search(raw):
        raise EvidenceError("SENSITIVE_EVIDENCE")


def _raise_json(_):
    raise EvidenceError("INVALID_BUNDLE_JSON")


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _raise_json(key)
        result[key] = value
    return result


def decode_json(raw):
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_raise_json)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise EvidenceError("INVALID_BUNDLE_JSON") from error


def write_json(path, obj, *, replace=False):
    raw = (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    if len(raw) > _MAX_JSON:
        raise EvidenceError("FILE_SIZE_LIMIT")
    reject_sensitive(raw)
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
    flags |= os.O_TRUNC if replace else os.O_EXCL
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def _size_limit(name):
    return _MAX_STORE if name == STORE else _MAX_JSON


def _read_leaf(directory_fd, name, *, max_bytes=None, allow_empty=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with os.fdopen(os.open(name, flags, dir_fd=directory_fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise EvidenceError("INVALID_BUNDLE_PATH")
            limit = _size_limit(name)
            if max_bytes is not None:
                limit = min(limit, max_bytes)
            if not (0 if allow_empty else 1) <= info.st_size <= limit:
                raise EvidenceError("FILE_SIZE_LIMIT")
            raw = stream.read(limit + 1)
            if len(raw) != info.st_size:
                raise EvidenceError("BUNDLE_SIZE_MISMATCH")
            return raw
    except FileNotFoundError as error:
        raise EvidenceError("BUNDLE_ENTRY_MISSING", 404) from error
    except OSError as error:
        raise EvidenceError("INVALID_BUNDLE_PATH") from error


@contextmanager
def _directory(path):
    path = Path(path).absolute()
    try:
        if path.resolve(strict=True) != path:
            raise EvidenceError("INVALID_BUNDLE_PATH")
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError as error:
        raise EvidenceError("BUNDLE_NOT_FOUND", 404) from error
    except (OSError, RuntimeError) as error:
        if isinstance(error, EvidenceError):
            raise
        raise EvidenceError("INVALID_BUNDLE_PATH") from error
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _validate_files(descriptor, expected):
    actual = set(os.listdir(descriptor))
    if expected - actual:
        raise EvidenceError("BUNDLE_ENTRY_MISSING", 404)
    if actual - expected:
        raise EvidenceError("UNDECLARED_BUNDLE_ENTRY")


def _at(value):
    try:
        native = datetime.fromisoformat(value)
    except (TypeError, ValueError) as error:
        raise EvidenceError("INVALID_MANIFEST_CLOCK") from error
    if native.utcoffset() is None:
        raise EvidenceError("INVALID_MANIFEST_CLOCK")


def _known_cutoffs(manifest):
    historical = manifest.get("knowledge_cutoff_sequence")
    barrier = manifest.get("export_cutoff_sequence")
    return type(historical) is int and type(barrier) is int and 0 <= historical <= barrier


def _versions(manifest):
    versions = manifest.get("software_versions")
    if not isinstance(versions, dict) or not {"relate", "exporter"} <= set(versions):
        raise EvidenceError("INVALID_MANIFEST_VERSIONS")
    if not all(identifier(value) for value in versions.values()):
        raise EvidenceError("INVALID_MANIFEST_VERSIONS")


def _session_context(manifest):
    if "workspace_id" in manifest and not identifier(manifest["workspace_id"]):
        raise EvidenceError("INVALID_MANIFEST_IDENTITY")
    if not all(identifier(manifest.get(key)) for key in ("session_id", "decision_id", "evaluator_version")):
        raise EvidenceError("INVALID_MANIFEST_IDENTITY")
    if not export_identifier(manifest.get("export_id")):
        raise EvidenceError("INVALID_MANIFEST_IDENTITY")
    if not _known_cutoffs(manifest):
        raise EvidenceError("INVALID_MANIFEST_CUTOFF")
    origin = manifest.get("origin_mode")
    if not isinstance(origin, str) or origin not in ORIGIN_MODES:
        raise EvidenceError("UNSUPPORTED_ORIGIN_MODE")
    _at(manifest.get("effective_at"))
    _versions(manifest)
    _limitations(manifest.get("limitations"))


def _limitations(values):
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise EvidenceError("INVALID_MANIFEST_LIMITATIONS")


def _entry(entry):
    if not isinstance(entry, dict) or set(entry) != {"path", "size_bytes", "sha256"}:
        raise EvidenceError("INVALID_MANIFEST_ENTRY")
    name, size, digest = entry["path"], entry["size_bytes"], entry["sha256"]
    if not isinstance(name, str) or name not in FILES:
        raise EvidenceError("INVALID_BUNDLE_PATH")
    _entry_bytes(name, size, digest)
    return name


def _entry_bytes(name, size, digest):
    valid_size = type(size) is int and 0 < size <= _size_limit(name)
    valid_hash = isinstance(digest, str) and _DIGEST.fullmatch(digest) is not None
    if not valid_size or not valid_hash:
        raise EvidenceError("INVALID_MANIFEST_ENTRY")


def _entries(manifest):
    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise EvidenceError("INVALID_MANIFEST_ENTRY")
    named = {}
    for entry in entries:
        name = _entry(entry)
        if name in named:
            raise EvidenceError("DUPLICATE_BUNDLE_ENTRY")
        named[name] = entry
    if named.keys() != FILES:
        raise EvidenceError("BUNDLE_ENTRY_MISSING", 404)
    return named


@dataclass(frozen=True)
class V1DossierPins:
    """References retained independently by the local custodian."""

    manifest_sha256: str
    workspace_id: str
    session_id: str

    def __post_init__(self):
        if not isinstance(self.manifest_sha256, str) or not _DIGEST.fullmatch(self.manifest_sha256):
            raise EvidenceError("INVALID_BUNDLE_MANIFEST_SHA256")
        if not all(identifier(value) for value in (self.workspace_id, self.session_id)):
            raise EvidenceError("INVALID_MANIFEST_IDENTITY")


def _manifest(descriptor, pins: V1DossierPins | None = None):
    raw = _read_leaf(descriptor, MANIFEST)
    if pins is not None and sha256(raw) != pins.manifest_sha256:
        raise EvidenceError("BUNDLE_MANIFEST_HASH_MISMATCH")
    reject_sensitive(raw)
    manifest = decode_json(raw)
    if not isinstance(manifest, dict) or manifest.get("schema_version") != SCHEMA:
        raise EvidenceError("UNSUPPORTED_BUNDLE_SCHEMA")
    _session_context(manifest)
    context = (manifest.get("workspace_id"), manifest["session_id"])
    if pins is not None and context != (pins.workspace_id, pins.session_id):
        raise EvidenceError("BUNDLE_CONTEXT_MISMATCH")
    return raw, manifest, _entries(manifest)


def read_manifest(path):
    with _directory(path) as descriptor:
        raw, manifest, _ = _manifest(descriptor)
    return manifest, sha256(raw)


class ValidatedBundle:
    def __init__(self, descriptor, pins: V1DossierPins | None = None):
        self._descriptor = descriptor
        if pins is not None:
            info = os.fstat(descriptor)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise EvidenceError("BUNDLE_PRIVATE_DIRECTORY_REQUIRED")
        _validate_files(descriptor, FILES | {MANIFEST})
        self.manifest_bytes, self.manifest, self._entries = _manifest(descriptor, pins)
        for name in self._entries:
            self.read(name)

    def read(self, name):
        if not isinstance(name, str) or name not in self._entries:
            raise EvidenceError("INVALID_BUNDLE_PATH")
        raw = _read_leaf(self._descriptor, name)
        expected = self._entries[name]
        if len(raw) != expected["size_bytes"]:
            raise EvidenceError("BUNDLE_SIZE_MISMATCH")
        if sha256(raw) != expected["sha256"]:
            raise EvidenceError("BUNDLE_HASH_MISMATCH")
        reject_sensitive(raw)
        return raw

    def document(self, name):
        if name not in DOCUMENTS:
            raise EvidenceError("INVALID_BUNDLE_PATH")
        return decode_json(self.read(name))


@contextmanager
def open_bundle(path, *, pins: V1DossierPins | None = None):
    with _directory(path) as descriptor:
        yield ValidatedBundle(descriptor, pins)


def create_manifest(path, metadata):
    manifest = {**metadata, "schema_version": SCHEMA}
    _session_context(manifest)
    entries = []
    with _directory(path) as descriptor:
        _validate_files(descriptor, FILES)
        for name in sorted(FILES):
            raw = _read_leaf(descriptor, name)
            reject_sensitive(raw)
            entries.append({"path": name, "size_bytes": len(raw), "sha256": sha256(raw)})
    manifest["files"] = entries
    write_json(path / MANIFEST, manifest)
    return manifest


def output_path(path, *, protected=()):
    target = Path(path).absolute()
    if any(target.is_relative_to(base) or base.is_relative_to(target) for base in protected):
        raise EvidenceError("OUTPUT_OVERLAP", 409)
    try:
        direct = target.parent.resolve(strict=True) == target.parent and target.parent.is_dir()
    except (OSError, RuntimeError) as error:
        raise EvidenceError("INVALID_OUTPUT_PATH") from error
    if not direct or target.name in {"", ".", ".."}:
        raise EvidenceError("INVALID_OUTPUT_PATH")
    if os.path.lexists(target):
        raise EvidenceError("OUTPUT_EXISTS", 409)
    return target


def publish_directory(staging, final):
    """Linux atomic rename with no replacement, even for an empty target."""
    if staging.parent != final.parent:
        raise EvidenceError("INVALID_OUTPUT_PATH")
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    with _directory(staging) as descriptor:
        os.fsync(descriptor)
    with _directory(final.parent) as parent:
        status = rename(parent, os.fsencode(staging.name), parent, os.fsencode(final.name), 1)
        if status and ctypes.get_errno() == errno.EEXIST:
            raise EvidenceError("OUTPUT_EXISTS", 409)
        if status:
            raise EvidenceError("OUTPUT_PUBLISH_FAILED", 503)
        os.fsync(parent)
