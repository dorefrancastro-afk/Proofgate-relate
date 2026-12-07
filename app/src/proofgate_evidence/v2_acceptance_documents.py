"""Compare supplied QA references with pinned local documents, without a verdict."""

import csv
from dataclasses import dataclass
from io import StringIO
import os
import stat

from .integrity import EvidenceError, _DIGEST, _MAX_JSON, _read_leaf, decode_json, identifier, sha256
from .v2_acceptance import (
    AcceptanceResult, AcceptanceStatus, EvidenceKind, _AT_IDS, _matches, _nonblank, _relative_path,
    validate_acceptance_matrix,
)


_MAX_REFERENCES = 32
_MAX_ARTIFACTS_PER_MANIFEST = 512
_MAX_PATH_PARTS = 12
_MAX_TOTAL_BYTES = 128 * 1024 * 1024
_MAX_DEFECTS = 1024
_DEFECT_COLUMNS = ("candidate_sha", "dependency_lock_hash", "defect_id", "status", "severity")
_OBSERVED = (AcceptanceStatus.PASS, AcceptanceStatus.FAIL)
_CASE_FIELDS = (
    "local_case", "expected", "observed", "fixture_sha256", "oracle_sha256", "exit_code", "protocol_complete",
    "defect_id",
)


@dataclass(frozen=True)
class AcceptanceManifestReference:
    run_id: str
    relative_path: str
    sha256: str


@dataclass(frozen=True)
class AcceptanceCasePins:
    """Expected fixture and oracle digests supplied independently for one case."""

    at_id: str
    local_case: str
    fixture_sha256: str
    oracle_sha256: str


@dataclass(frozen=True)
class AcceptanceDefectLogReference:
    """Separately supplied digest and relative path of the authorized defect register."""

    relative_path: str
    sha256: str


@dataclass(frozen=True)
class AcceptanceDefect:
    defect_id: str
    status: str
    severity: str


@dataclass(frozen=True)
class AcceptanceDefectLogIntegrity:
    reference: AcceptanceDefectLogReference
    entries: tuple[AcceptanceDefect, ...]


@dataclass(frozen=True)
class AcceptanceDocumentIntegrity:
    """Only paths and bindings checked against the declared hashes."""

    candidate_sha: str
    candidate_lock_sha256: str
    manifest_refs: tuple[AcceptanceManifestReference, ...]
    case_paths: tuple[tuple[str, tuple[str, ...]], ...]
    case_pins: tuple[AcceptanceCasePins, ...] = ()
    defect_log: AcceptanceDefectLogIntegrity | None = None


def _parts(path):
    if (type(path) is not str or len(path) > _MAX_PATH_PARTS * 129
            or path.count("/") >= _MAX_PATH_PARTS or not _relative_path(path)):
        raise EvidenceError("INVALID_ACCEPTANCE_DOCUMENT_PATH")
    return path.split("/")


class _Reader:
    def __init__(self, root):
        self.root = root
        self.directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        self.remaining = _MAX_TOTAL_BYTES
        self.checked = {}

    def read(self, path, digest, *, size=None):
        parts = _parts(path)
        previous = self.checked.get(path)
        if previous is not None:
            if digest != previous[0] or (size is not None and size != previous[1]):
                raise EvidenceError("ACCEPTANCE_DOCUMENT_REFERENCE_CONFLICT")
            return None

        directory = os.dup(self.root)
        try:
            for part in parts[:-1]:
                child = os.open(part, self.directory_flags, dir_fd=directory)
                os.close(directory)
                directory = child
            raw = _read_leaf(directory, parts[-1], max_bytes=min(_MAX_JSON, self.remaining), allow_empty=True)
        except FileNotFoundError:
            raise EvidenceError("ACCEPTANCE_DOCUMENT_MISSING", 404) from None
        except OSError:
            raise EvidenceError("INVALID_ACCEPTANCE_DOCUMENT_PATH") from None
        except EvidenceError as error:
            codes = {
                "BUNDLE_ENTRY_MISSING": "ACCEPTANCE_DOCUMENT_MISSING",
                "FILE_SIZE_LIMIT": "ACCEPTANCE_DOCUMENT_LIMIT",
                "BUNDLE_SIZE_MISMATCH": "ACCEPTANCE_DOCUMENT_SIZE_MISMATCH",
                "INVALID_BUNDLE_PATH": "INVALID_ACCEPTANCE_DOCUMENT_PATH",
            }
            raise EvidenceError(codes[error.code], error.status) from None
        finally:
            os.close(directory)

        if size is not None and len(raw) != size:
            raise EvidenceError("ACCEPTANCE_DOCUMENT_SIZE_MISMATCH")
        if sha256(raw) != digest:
            raise EvidenceError("ACCEPTANCE_DOCUMENT_HASH_MISMATCH")
        self.remaining -= len(raw)
        self.checked[path] = (digest, len(raw))
        return raw


def _manifest_artifacts(entries):
    if type(entries) is not list or len(entries) > _MAX_ARTIFACTS_PER_MANIFEST:
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
    indexed = {}
    for entry in entries:
        if type(entry) is not dict or ("path" in entry) == ("relative_path" in entry):
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
        path = entry.get("relative_path", entry.get("path"))
        _parts(path)
        digest, size = entry.get("sha256"), entry.get("bytes")
        if (path in indexed or not _matches(_DIGEST, digest)
                or type(size) is not int or not 0 <= size <= _MAX_JSON):
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
        indexed[path] = (digest, size)
    return indexed


def _manifest_cases(entries):
    if type(entries) is not list or len(entries) > len(_AT_IDS):
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
    indexed = {}
    for entry in entries:
        if type(entry) is not dict:
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
        at_id, local_case = entry.get("id"), entry.get("local_case")
        if (type(at_id) is not str or at_id not in _AT_IDS
                or (local_case is not None and not identifier(local_case))
                or at_id in indexed):
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
        indexed[at_id] = {field: entry.get(field) for field in (*_CASE_FIELDS, "status", "evidence_refs")}
    return indexed


def _manifest_commands(entries):
    if entries is None:
        return {}
    if type(entries) is not list:
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_COMMAND")
    by_output = {}
    for entry in entries:
        if type(entry) is not dict:
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_COMMAND")
        output = entry.get("output_ref")
        if output is None:
            continue
        _parts(output)
        argv, exit_code = entry.get("argv"), entry.get("exit_code")
        signature = None
        if argv is not None and exit_code is not None:
            if (type(argv) is not list or not argv or not _nonblank(argv[0]) or type(exit_code) is not int
                    or any(type(arg) is not str or "\0" in arg for arg in argv)):
                raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_COMMAND")
            signature = (tuple(argv), exit_code)
        by_output.setdefault(output, []).append(signature)
    return by_output


def _read_manifest(reader, ref, candidate_sha, candidate_lock_sha256, *, observed):
    try:
        data = decode_json(reader.read(ref.relative_path, ref.sha256))
    except EvidenceError as error:
        if error.code == "INVALID_BUNDLE_JSON":
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST") from None
        raise
    if type(data) is not dict:
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
    if (data.get("result_sha"), data.get("run_id")) != (candidate_sha, ref.run_id):
        raise EvidenceError("ACCEPTANCE_MANIFEST_SUBJECT_MISMATCH")
    lock = data.get("dependency_lock_hash")
    if lock is None:
        raise EvidenceError("ACCEPTANCE_MANIFEST_LOCK_MISSING")
    if not _matches(_DIGEST, lock):
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_LOCK")
    if lock != candidate_lock_sha256:
        raise EvidenceError("ACCEPTANCE_MANIFEST_LOCK_MISMATCH")
    artifacts = _manifest_artifacts(data.get("artifacts"))
    cases = _manifest_cases(data.get("at_results"))
    commands = _manifest_commands(data.get("commands")) if observed else {}
    return artifacts, cases, commands


def _load_manifests(reader, manifests, required_runs, observed_runs, candidate_sha, candidate_lock_sha256):
    seen_paths = set()
    loaded = {}
    for ref in manifests:
        if (type(ref) is not AcceptanceManifestReference or not identifier(ref.run_id)
                or not _matches(_DIGEST, ref.sha256)):
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_REFERENCE")
        _parts(ref.relative_path)
        if ref.run_id in loaded or ref.relative_path in seen_paths or ref.run_id not in required_runs:
            raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_REFERENCE")
        loaded[ref.run_id] = _read_manifest(
            reader, ref, candidate_sha, candidate_lock_sha256, observed=ref.run_id in observed_runs,
        )
        seen_paths.add(ref.relative_path)
    if loaded.keys() != required_runs:
        raise EvidenceError("ACCEPTANCE_MANIFEST_MISSING", 404)
    return loaded


def _check_case_command(result, paths, commands):
    if not commands:
        raise EvidenceError("ACCEPTANCE_MANIFEST_COMMAND_MISSING")
    expected = result.argv, result.exit_code
    matches = [path for path in paths if expected in commands.get(path, ())]
    if not matches:
        raise EvidenceError("ACCEPTANCE_MANIFEST_COMMAND_MISMATCH")
    if len(matches) != 1 or len(commands[matches[0]]) != 1:
        raise EvidenceError("ACCEPTANCE_MANIFEST_COMMAND_AMBIGUOUS")


def _case_artifacts(result, primary, manifest):
    artifacts, cases, commands = manifest
    row = cases.get(result.at_id)
    if row is None or row["status"] != result.status.value:
        raise EvidenceError("ACCEPTANCE_MANIFEST_CASE_MISMATCH")
    for field in _CASE_FIELDS:
        expected = getattr(result, field)
        if type(row[field]) is not type(expected) or row[field] != expected:
            raise EvidenceError("ACCEPTANCE_MANIFEST_CASE_MISMATCH")
    paths = row.get("evidence_refs")
    if type(paths) is not list or not 0 < len(paths) <= _MAX_REFERENCES:
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST")
    for path in paths:
        _parts(path)
    if len(set(paths)) != len(paths) or set(paths) != {ref.relative_path for ref in primary}:
        raise EvidenceError("ACCEPTANCE_MANIFEST_CASE_MISMATCH")
    for ref in primary:
        entry = artifacts.get(ref.relative_path)
        if entry is None or entry[0] != ref.sha256:
            raise EvidenceError("ACCEPTANCE_MANIFEST_ARTIFACT_MISMATCH")
    if result.status in _OBSERVED:
        _check_case_command(result, paths, commands)
    return artifacts


def _primary_references(result):
    if len({ref.relative_path for ref in result.evidence_refs}) != len(result.evidence_refs):
        raise EvidenceError("DUPLICATE_ACCEPTANCE_DOCUMENT_REFERENCE")
    refs = tuple(ref for ref in result.evidence_refs if ref.kind is EvidenceKind.CANDIDATE_RUN)
    if refs and (not identifier(result.run_id) or any(ref.run_id != result.run_id for ref in refs)):
        raise EvidenceError("ACCEPTANCE_DOCUMENT_RUN_MISMATCH")
    return refs


def _check_case(reader, result, artifacts):
    paths = []
    for ref in result.evidence_refs:
        size = artifacts[ref.relative_path][1] if ref.kind is EvidenceKind.CANDIDATE_RUN else None
        reader.read(ref.relative_path, ref.sha256, size=size)
        paths.append(ref.relative_path)
    if result.scope_exception is not None:
        decision = result.scope_exception
        reader.read(decision.decision_path, decision.decision_sha256)
        paths.append(decision.decision_path)
    return result.at_id, tuple(dict.fromkeys(paths))


def _bind_case_pins(results, case_pins):
    if type(case_pins) is not tuple or len(case_pins) > len(_AT_IDS):
        raise EvidenceError("INVALID_ACCEPTANCE_CASE_PINS")
    indexed = {}
    for pin in case_pins:
        if (type(pin) is not AcceptanceCasePins or type(pin.at_id) is not str or pin.at_id not in _AT_IDS
                or not identifier(pin.local_case)
                or not _matches(_DIGEST, pin.fixture_sha256) or not _matches(_DIGEST, pin.oracle_sha256)):
            raise EvidenceError("INVALID_ACCEPTANCE_CASE_PINS")
        key = pin.at_id, pin.local_case
        if key in indexed:
            raise EvidenceError("DUPLICATE_ACCEPTANCE_CASE_PINS")
        indexed[key] = pin

    used = []
    for result in results:
        if result.status not in _OBSERVED:
            continue
        pin = indexed.get((result.at_id, result.local_case))
        if pin is None:
            raise EvidenceError("ACCEPTANCE_CASE_PINS_MISSING", 404)
        if (result.fixture_sha256, result.oracle_sha256) != (pin.fixture_sha256, pin.oracle_sha256):
            raise EvidenceError("ACCEPTANCE_CASE_PINS_MISMATCH")
        used.append(pin)
    return tuple(used)


def _parse_defect_log(raw, candidate_sha, lock_sha256):
    # The CSV can retain QA details in other columns. Only the pinned fields are projected.
    entries = {}
    if type(raw) is not bytes:
        raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_LOG")
    try:
        rows = csv.reader(StringIO(raw.decode("utf-8"), newline=""), strict=True)
        header = next(rows, ())
        if len(header) != len(set(header)) or not set(_DEFECT_COLUMNS) <= set(header):
            raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_LOG")
        indices = tuple(header.index(name) for name in _DEFECT_COLUMNS)
        for row in rows:
            if len(row) != len(header) or len(entries) >= _MAX_DEFECTS:
                raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_LOG")
            candidate, lock, defect_id, status, severity = (row[index] for index in indices)
            if candidate != candidate_sha:
                raise EvidenceError("ACCEPTANCE_DEFECT_LOG_CANDIDATE_MISMATCH")
            if lock != lock_sha256:
                raise EvidenceError("ACCEPTANCE_DEFECT_LOG_LOCK_MISMATCH")
            if not all(map(identifier, (defect_id, status, severity))):
                raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_LOG")
            if defect_id in entries:
                raise EvidenceError("DUPLICATE_ACCEPTANCE_DEFECT")
            entries[defect_id] = AcceptanceDefect(defect_id, status, severity)
    except (csv.Error, UnicodeError):
        raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_LOG") from None
    if not entries:
        # A header alone supplies neither the subject nor the defect state.
        raise EvidenceError("ACCEPTANCE_DEFECT_LOG_SUBJECT_MISSING")
    return entries


def _bind_defect_log(reader, reference, claims, ordered, candidate_sha, lock_sha256):
    if type(claims) is not tuple or len(claims) > _MAX_DEFECTS:
        raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_CLAIMS")
    if reference is None:
        if claims:
            raise EvidenceError("ACCEPTANCE_DEFECT_LOG_MISSING", 404)
        return None
    if type(reference) is not AcceptanceDefectLogReference or not _matches(_DIGEST, reference.sha256):
        raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_LOG_REFERENCE")
    expected = {}
    for claim in claims:
        if (type(claim) is not AcceptanceDefect or not identifier(claim.defect_id)
                or not identifier(claim.status) or not identifier(claim.severity) or claim.defect_id in expected):
            raise EvidenceError("INVALID_ACCEPTANCE_DEFECT_CLAIMS")
        expected[claim.defect_id] = claim

    entries = _parse_defect_log(reader.read(reference.relative_path, reference.sha256),
                                candidate_sha, lock_sha256)
    referenced = {result.defect_id for result in ordered if result.defect_id is not None}
    if not (referenced | expected.keys()) <= entries.keys():
        raise EvidenceError("ACCEPTANCE_DEFECT_MISSING", 404)
    if any(entries[defect_id] != claim for defect_id, claim in expected.items()):
        raise EvidenceError("ACCEPTANCE_DEFECT_STATE_MISMATCH")
    return AcceptanceDefectLogIntegrity(reference, tuple(entries[key] for key in sorted(entries)))


def check_acceptance_documents(
    candidate_sha, results, *, candidate_lock_sha256: str, evidence_root_fd, manifests=(),
    case_pins: tuple[AcceptanceCasePins, ...] = (),
    defect_log: AcceptanceDefectLogReference | None = None,
    defect_claims: tuple[AcceptanceDefect, ...] = (),
) -> AcceptanceDocumentIntegrity:
    """Check AT metadata and document bytes below a caller-owned directory descriptor.

    Run-manifest paths and artifact paths are relative to that root. Supply
    manifest pins, the candidate lock pin and per-case fixture/oracle pins
    from independent custody. Check observed cases against their pins before
    reading documents. Each run must declare the pinned lock, and every
    observed case must link its command and exit code to one primary output.
    When either side asserts a defect ID, both must name the same defect.
    For the optional defect CSV, pin its exact bytes separately. Each row must
    declare candidate_sha, dependency_lock_hash, defect_id, status and severity.
    Compare status and severity literally when a caller supplies defect_claims.
    A missing register leaves its integrity result absent, not an empty log.
    This check covers document integrity. Provenance, execution, reviewer
    authority and acceptance require separate evidence. It leaves all rows untouched.
    """
    if not _matches(_DIGEST, candidate_lock_sha256):
        raise EvidenceError("INVALID_ACCEPTANCE_CANDIDATE_LOCK")
    if type(manifests) is not tuple or len(manifests) > len(_AT_IDS):
        raise EvidenceError("INVALID_ACCEPTANCE_MANIFEST_REFERENCE")
    if type(results) is tuple and len(results) == len(_AT_IDS):
        for result in results:
            if (type(result) is AcceptanceResult and type(result.evidence_refs) is tuple
                    and len(result.evidence_refs) > _MAX_REFERENCES):
                raise EvidenceError("ACCEPTANCE_DOCUMENT_LIMIT")
    ordered = validate_acceptance_matrix(candidate_sha, results)
    bound_pins = _bind_case_pins(ordered, case_pins)
    primary = tuple(_primary_references(result) for result in ordered)
    runs = {result.run_id for result, refs in zip(ordered, primary, strict=True) if refs}
    observed_runs = {result.run_id for result in ordered if result.status in _OBSERVED}

    if os.open not in os.supports_dir_fd or not all(hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY")):
        raise EvidenceError("ACCEPTANCE_DOCUMENT_READER_UNAVAILABLE")
    try:
        if type(evidence_root_fd) is not int or evidence_root_fd < 0:
            raise EvidenceError("INVALID_ACCEPTANCE_DOCUMENT_ROOT")
        if not stat.S_ISDIR(os.fstat(evidence_root_fd).st_mode):
            raise EvidenceError("INVALID_ACCEPTANCE_DOCUMENT_ROOT")
        root = os.dup(evidence_root_fd)
    except OSError:
        raise EvidenceError("INVALID_ACCEPTANCE_DOCUMENT_ROOT") from None
    try:
        reader = _Reader(root)
        loaded = _load_manifests(reader, manifests, runs, observed_runs, candidate_sha, candidate_lock_sha256)
        artifacts_by_case = tuple(_case_artifacts(result, refs, loaded[result.run_id]) if refs else {}
                                  for result, refs in zip(ordered, primary, strict=True))
        checked_defects = _bind_defect_log(reader, defect_log, defect_claims, ordered,
                                          candidate_sha, candidate_lock_sha256)
        paths = tuple(_check_case(reader, result, artifacts)
                      for result, artifacts in zip(ordered, artifacts_by_case, strict=True))
        return AcceptanceDocumentIntegrity(candidate_sha, candidate_lock_sha256, manifests, paths,
                                           bound_pins, checked_defects)
    finally:
        os.close(root)
