"""Audit retained Trivy report bytes against the sealed PG-35 command profile."""

from dataclasses import asdict, dataclass
from hmac import compare_digest
import json
import re
from typing import Literal

from proofgate_evidence.integrity import EvidenceError, _DIGEST, decode_json, identifier, sha256

from .pg35_custody import CustodyError, _inventory
from .source_binding import RevisionBinding, _revision
from .validation import utc_time


_MAX_REPORT = 48 * 1024 * 1024
_LOCK_LINE = re.compile(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)")
_PROFILE_PREFIX = ("/trivy", "--cache-dir", "/cache", "--config", "/cache/runner.json", "fs", "--scanners")
_PROFILE_SUFFIX = (
    "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--offline-scan",
    "--skip-version-check", "--disable-telemetry", "--no-progress", "--exit-code", "0",
    "--format", "json", "--ignorefile", "/dev/null", "--secret-config", "", "/subject",
)
_SCOPES = {
    "tracked_source": (("misconfig", "secret"), "artifact_sha256", "files"),
    "lock_projection": (("vuln",), "lock_sha256", "analyzed_packages"),
}
Scope = Literal["tracked_source", "lock_projection"]


@dataclass(frozen=True)
class ScanProfilePins:
    """Independent pins retained for a specific report and its full subject."""

    report_sha256: str
    subject_sha256: str
    scope: Scope


@dataclass(frozen=True)
class ScanProfileAudit:
    scope: Scope
    report_sha256: str
    raw_sha256: str
    command_profile: Literal["MATCHED", "MISMATCH", "UNPROVEN"]
    declared_count: int
    observed_native_visited_files: None
    observed_lock_packages: int | None
    raw_results: Literal["PRESENT", "OMITTED"]
    origin: Literal["UNVERIFIED"] = "UNVERIFIED"
    evidence: Literal["UNKNOWN"] = "UNKNOWN"
    admission: Literal["NOT_ELIGIBLE"] = "NOT_ELIGIBLE"


def _digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _document_digest(body, code):
    try:
        raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return sha256(raw.encode("utf-8"))
    except (TypeError, ValueError, RecursionError) as error:
        raise EvidenceError(code) from error


def scan_argv(scope: Scope, *, source_trace=False) -> tuple[str, ...]:
    """Return the exact offline command for one PG-35 scope."""
    if source_trace and scope != "tracked_source":
        raise ValueError("PG35_SCAN_COMMAND_MISMATCH")
    scanners = _SCOPES[scope][0]
    prefix = (_PROFILE_PREFIX[0], "--debug", *_PROFILE_PREFIX[1:]) if source_trace else _PROFILE_PREFIX
    return (*prefix, ",".join(scanners), *_PROFILE_SUFFIX)


def _command_profile(command, scope):
    if type(command) is not list or not 0 < len(command) <= 64 or not all(type(token) is str for token in command):
        return "UNPROVEN"
    allowed = {scan_argv(scope)}
    if scope == "tracked_source":
        allowed.add(scan_argv(scope, source_trace=True))
    return "MATCHED" if tuple(command) in allowed else "MISMATCH"


def _package_inventory(results):
    if len(results) != 1:
        return None
    result = results[0]
    if (result.get("Class"), result.get("Type"), result.get("Target")) != (
        "lang-pkgs", "pip", "requirements.txt",
    ):
        return None
    entries = result.get("Packages")
    if type(entries) is not list or not entries:
        return None
    inventory = set()
    for entry in entries:
        if type(entry) is not dict:
            return None
        name, version = entry.get("Name"), entry.get("Version")
        if not all(type(part) is str and part and part.isprintable() for part in (name, version)):
            return None
        pin = re.sub(r"[-_.]+", "-", name).lower(), version
        if pin in inventory:
            return None
        inventory.add(pin)
    return frozenset(inventory)


def audit_scan_profile(report_bytes: bytes, pins: ScanProfilePins) -> ScanProfileAudit:
    """Return a documentary comparison, without reproducing or admitting the scan.

    The command is compared as data. Its equality cannot verify process
    provenance, the database, scanner results or actual source traversal.
    No report values or findings are included in the returned record.
    """
    observation, _, _, _ = _scan_profile(report_bytes, pins)
    return observation


def _scan_profile(report_bytes, pins):
    if (type(pins) is not ScanProfilePins or type(pins.scope) is not str or pins.scope not in _SCOPES
            or not _digest(pins.report_sha256) or not _digest(pins.subject_sha256)
            or type(report_bytes) is not bytes or not 0 < len(report_bytes) <= _MAX_REPORT):
        raise EvidenceError("PG35_SCAN_PROFILE_INPUT_INVALID")
    if sha256(report_bytes) != pins.report_sha256:
        raise EvidenceError("PG35_SCAN_REPORT_DIGEST_MISMATCH")
    report = decode_json(report_bytes)
    if type(report) is not dict or type(report.get("version")) is not int or report["version"] != 1:
        raise EvidenceError("PG35_SCAN_REPORT_INVALID")
    subject = report.get("subject")
    if type(subject) is not dict or _document_digest(subject, "PG35_SCAN_SUBJECT_INVALID") != pins.subject_sha256:
        raise EvidenceError("PG35_SCAN_SUBJECT_MISMATCH")

    scanners, binding, count = _SCOPES[pins.scope]
    scope = report.get("scope")
    if (type(scope) is not dict or scope.keys() != {"kind", "scanners", binding, count}
            or scope["kind"] != pins.scope or scope["scanners"] != list(scanners)
            or not _digest(scope[binding]) or scope[binding] != subject.get(binding)
            or type(scope[count]) is not int or not 0 < scope[count] <= 100_000):
        raise EvidenceError("PG35_SCAN_SCOPE_MISMATCH")

    raw, raw_sha = report.get("raw"), report.get("raw_sha256")
    if type(raw) is not str or not _digest(raw_sha):
        raise EvidenceError("PG35_SCAN_RAW_INVALID")
    try:
        raw_bytes = raw.encode("utf-8")
    except UnicodeError as error:
        raise EvidenceError("PG35_SCAN_RAW_INVALID") from error
    if sha256(raw_bytes) != raw_sha:
        raise EvidenceError("PG35_SCAN_RAW_DIGEST_MISMATCH")
    scan = decode_json(raw_bytes)
    if (type(scan) is not dict or type(scan.get("SchemaVersion")) is not int or scan["SchemaVersion"] != 2
            or scan.get("ArtifactType") != "filesystem"):
        raise EvidenceError("PG35_SCAN_RAW_INVALID")
    results = scan.get("Results", [])
    if type(results) is not list or not all(type(item) is dict for item in results):
        raise EvidenceError("PG35_SCAN_RESULTS_INVALID")
    profile = _command_profile(report.get("command"), pins.scope)
    if profile == "MATCHED" and scan.get("ArtifactName") != "/subject":
        profile = "MISMATCH"
    packages = _package_inventory(results) if pins.scope == "lock_projection" else None
    observation = ScanProfileAudit(
        pins.scope, pins.report_sha256, raw_sha, profile, scope[count], None,
        None if packages is None else len(packages),
        "PRESENT" if "Results" in scan else "OMITTED",
    )
    return observation, report, scan, packages


@dataclass(frozen=True)
class ScanPairPins:
    subject: RevisionBinding
    source_sha256: str
    lock_sha256: str
    scanner_version: str
    database_sha256: str
    database_updated_at: str
    database_next_update_at: str
    source_files: int


@dataclass(frozen=True)
class ScanPairAudit:
    subject: RevisionBinding
    lock_packages: int
    source_files_declared: int
    security_review_required: bool
    source_coverage: Literal["UNKNOWN"] = "UNKNOWN"
    evidence: Literal["UNKNOWN"] = "UNKNOWN"
    admission: Literal["NOT_ELIGIBLE"] = "NOT_ELIGIBLE"
    visit_binding: Literal["UNKNOWN", "REVIEW_PIN_MATCHED"] = "UNKNOWN"


def _lock_inventory(raw, expected_digest):
    code = "PG35_SCAN_LOCK_INPUT_MISMATCH"
    if type(raw) is not bytes or not 0 < len(raw) <= 1024 * 1024 or sha256(raw) != expected_digest:
        raise EvidenceError(code)
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError:
        raise EvidenceError(code) from None
    inventory = {}
    for line in lines:
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        match = _LOCK_LINE.fullmatch(value)
        if match is None:
            raise EvidenceError(code)
        name, version = match.groups()
        key = re.sub(r"[-_.]+", "-", name).lower()
        if key in inventory:
            raise EvidenceError(code)
        inventory[key] = version
    if not inventory:
        raise EvidenceError(code)
    return frozenset(inventory.items())


def _scan_run(report, scan, pins):
    expected = (pins.scanner_version, pins.database_sha256, pins.database_updated_at, pins.database_next_update_at)
    observed = tuple(report.get(key) for key in (
        "scanner_version", "db_sha256", "db_updated_at", "db_next_update_at",
    ))
    trivy = scan.get("Trivy")
    if (observed != expected or type(trivy) is not dict or trivy.get("Version") != pins.scanner_version
            or type(report.get("exit_code")) is not int or report["exit_code"] != 0):
        raise EvidenceError("PG35_SCAN_RUN_UNPROVEN")
    try:
        updated, started, finished, expiry = (
            utc_time(value) for value in (pins.database_updated_at, report["started_at"], report["finished_at"],
                                          pins.database_next_update_at)
        )
    except (KeyError, TypeError, ValueError):
        raise EvidenceError("PG35_SCAN_DB_WINDOW_UNPROVEN") from None
    if not updated <= started <= finished < expiry:
        raise EvidenceError("PG35_SCAN_DB_WINDOW_UNPROVEN")


def _security_findings(scans):
    review = False
    for scan in scans:
        for result in scan.get("Results", []):
            for key in ("Vulnerabilities", "Misconfigurations", "Secrets"):
                findings = result.get(key, [])
                if type(findings) is not list or any(type(item) is not dict for item in findings):
                    raise EvidenceError("PG35_SCAN_FINDINGS_INVALID")
                if key == "Secrets":
                    review |= bool(findings)
                else:
                    severities = [item.get("Severity") for item in findings]
                    if any(level not in ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL") for level in severities):
                        raise EvidenceError("PG35_SCAN_FINDINGS_INVALID")
                    review |= any(level in ("UNKNOWN", "HIGH", "CRITICAL") for level in severities)
    return review


@dataclass(frozen=True)
class ScanVisitOriginals:
    """Exact original bytes for technical review of the source invocation."""

    review: bytes
    run: bytes
    trace: bytes
    inventory: bytes
    visits: bytes


@dataclass(frozen=True)
class ScanVisitReviewPin:
    """Review expectations retained outside the producer's delivery."""

    reviewer_id: str
    collector_id: str
    review_sha256: str


def _visit_document(raw, code):
    try:
        body = decode_json(raw.decode("utf-8"))
    except (EvidenceError, UnicodeError):
        raise EvidenceError(code) from None
    if type(body) is not dict:
        raise EvidenceError(code)
    return body


def _bound_visit_review(originals, pin, subject, files, source, lock):
    if (type(pin) is not ScanVisitReviewPin or not identifier(pin.reviewer_id)
            or not identifier(pin.collector_id) or pin.reviewer_id == pin.collector_id
            or not _digest(pin.review_sha256)):
        raise EvidenceError("PG35_SCAN_VISIT_EXPECTATION_INVALID")
    if not compare_digest(sha256(originals.review), pin.review_sha256):
        raise EvidenceError("PG35_SCAN_VISIT_REVIEW_PIN_MISMATCH")
    code = "PG35_SCAN_VISIT_REVIEW_INVALID"
    body = _visit_document(originals.review, code)
    if (body.keys() != {"schema", "method", "scope", "subject", "reviewer_id", "collector_id", "observed_at", "files"}
            or body["schema"] != "proofgate.pg35.scan-visit-review.v1"
            or body["method"] != "local-byte-review" or body["scope"] != "source-invocation-and-lock-pair"
            or body["subject"] != subject or body["reviewer_id"] != pin.reviewer_id
            or body["collector_id"] != pin.collector_id):
        raise EvidenceError(code)
    try:
        observed = utc_time(body["observed_at"])
        if any(observed < utc_time(report["finished_at"]) for report in (source, lock)):
            raise ValueError
    except (TypeError, ValueError):
        raise EvidenceError(code) from None
    try:
        _inventory(body["files"], files, tuple(files))
    except CustodyError:
        raise EvidenceError("PG35_SCAN_VISIT_ORIGINAL_MISMATCH") from None


def _visit_capture(originals, subject, source, source_files):
    code = "PG35_SCAN_VISIT_INVOCATION_MISMATCH"
    run = _visit_document(originals.run, code)
    if (run.keys() != {"argv", "version", "binary_sha256", "started_at", "finished_at", "exit_code"}
            or not _digest(run["binary_sha256"]) or type(run["exit_code"]) is not int
            or (run["argv"], run["version"], run["started_at"], run["finished_at"], run["exit_code"])
            != (source["command"], source["scanner_version"], source["started_at"],
                source["finished_at"], source["exit_code"])):
        raise EvidenceError(code)

    code = "PG35_SCAN_VISIT_CAPTURE_MISMATCH"
    visits = _visit_document(originals.visits, code)
    links = {
        "report_sha256": source["raw_sha256"], "run_sha256": sha256(originals.run),
        "trace_sha256": sha256(originals.trace), "inventory_sha256": sha256(originals.inventory),
    }
    if (visits.get("schema") != "proofgate.pg35.source-visits.v1" or visits.get("subject") != subject
            or visits.get("technical_only") is not True or visits.get("admission") != "NOT_ELIGIBLE"
            or type(visits.get("tracked_count")) is not int or visits["tracked_count"] != source_files
            or any(visits.get(name) != expected for name, expected in links.items())):
        raise EvidenceError(code)
    scanners = visits.get("scanners")
    if (type(scanners) is not dict or scanners.keys() != {"secret", "misconfig"}
            or any(type(row) is not dict for row in scanners.values())
            or visits.get("observations_sha256") != _document_digest(scanners, code)):
        raise EvidenceError(code)
    inventory = _visit_document(originals.inventory, code)
    row_keys = {"git_blob", "mode", "bytes", "sha256"}
    if any(type(row) is not dict or row.keys() != row_keys or type(row["git_blob"]) is not str
           or re.fullmatch(r"[0-9a-f]{40}", row["git_blob"]) is None
           or row["mode"] not in ("100644", "100755") or type(row["bytes"]) is not int
           or not 0 <= row["bytes"] <= 64 * 1024 * 1024 or not _digest(row["sha256"])
           for row in inventory.values()):
        raise EvidenceError(code)
    lock = inventory.get("requirements.lock")
    if len(inventory) != source_files or type(lock) is not dict or lock.get("sha256") != subject["lock_sha256"]:
        raise EvidenceError(code)


def _visit_link(originals, review_pin, subject, source_report, lock_report, source, lock, source_files):
    if originals is None or review_pin is None:
        return "UNKNOWN"
    if type(originals) is not ScanVisitOriginals or not all(
        type(raw) is bytes and 0 < len(raw) <= limit
        for raw, limit in (
            (originals.review, 32 * 1024), (originals.run, 32 * 1024), (originals.trace, 64 * 1024 * 1024),
            (originals.inventory, _MAX_REPORT), (originals.visits, _MAX_REPORT),
        )
    ):
        raise EvidenceError("PG35_SCAN_VISIT_ORIGINALS_INVALID")
    files = {
        "source_envelope": source_report, "lock_envelope": lock_report,
        "source_raw": source["raw"].encode("utf-8"), "lock_raw": lock["raw"].encode("utf-8"),
        "source_run": originals.run, "source_trace": originals.trace, "source_inventory": originals.inventory,
        "source_visits": originals.visits,
    }
    _bound_visit_review(originals, review_pin, subject, files, source, lock)
    _visit_capture(originals, subject, source, source_files)
    return "REVIEW_PIN_MATCHED"


def audit_scan_pair(source_report: bytes, lock_report: bytes, *, lock_bytes: bytes,
                    pins: ScanPairPins, visit_originals: ScanVisitOriginals | None = None,
                    visit_review_pin: ScanVisitReviewPin | None = None) -> ScanPairAudit:
    """Match both scopes and optionally compare a separately pinned source capture review.

    The source and lock are separate scanner invocations in one scope pair.
    The review must be supplied from outside the producer's delivery. The
    comparison grants neither coverage, verified origin, nor admission.
    """
    if (type(pins) is not ScanPairPins or not _digest(pins.database_sha256)
            or type(pins.scanner_version) is not str or not pins.scanner_version
            or type(pins.source_files) is not int or not 0 < pins.source_files <= 100_000):
        raise EvidenceError("PG35_SCAN_PAIR_PINS_INVALID")
    try:
        _revision(pins.subject)
    except ValueError:
        raise EvidenceError("PG35_SCAN_PAIR_PINS_INVALID") from None
    subject = asdict(pins.subject)
    subject_digest = _document_digest(subject, "PG35_SCAN_SUBJECT_INVALID")
    source, source_envelope, source_raw, _ = _scan_profile(
        source_report, ScanProfilePins(pins.source_sha256, subject_digest, "tracked_source"),
    )
    lock, lock_envelope, lock_raw, packages = _scan_profile(
        lock_report, ScanProfilePins(pins.lock_sha256, subject_digest, "lock_projection"),
    )
    if source.command_profile != "MATCHED" or lock.command_profile != "MATCHED":
        raise EvidenceError("PG35_SCAN_COMMAND_MISMATCH")
    _scan_run(source_envelope, source_raw, pins)
    _scan_run(lock_envelope, lock_raw, pins)
    if source.declared_count != pins.source_files:
        raise EvidenceError("PG35_SCAN_SOURCE_INVENTORY_MISMATCH")
    expected = _lock_inventory(lock_bytes, pins.subject.lock_sha256)
    if packages != expected or lock.declared_count != len(expected):
        raise EvidenceError("PG35_SCAN_LOCK_COVERAGE_MISMATCH")
    review_required = _security_findings((source_raw, lock_raw))
    linked = _visit_link(visit_originals, visit_review_pin, subject, source_report, lock_report,
                         source_envelope, lock_envelope, pins.source_files)
    return ScanPairAudit(pins.subject, len(expected), source.declared_count, review_required, visit_binding=linked)
