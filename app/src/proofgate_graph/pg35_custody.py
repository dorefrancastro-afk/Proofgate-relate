"""Compare a covered delivery to independently observed CI coordinates.

The operator supplies original bytes and the coverage binder's independently
recomputed report. This comparison cannot authenticate the operator or provider.
"""

from dataclasses import asdict, dataclass
from hmac import compare_digest
import re

from proofgate_evidence.integrity import EvidenceError, decode_json, sha256

from .source_binding import RevisionBinding, _hex, _revision
from .validation import utc_time


_PROVIDER = "github_actions"
_ID = re.compile(r"[1-9][0-9]{0,30}")
_INNER = ("source.tar", "test-report.json", "test.log", "trivy-source.json", "trivy-lock.json")
_MEASUREMENT = ("measurement.json", "line-inventory.json", "run-summary.json")
_OUTER = (*_MEASUREMENT, "coverage-report.json", "bundle/manifest.json")
_FILES = (*_OUTER, "coverage-manifest.json", "run.json", *("bundle/" + name for name in _INNER))
_COUNTS = ("expected", "executed", "failed", "skipped", "exit_code")
_MAX_MEMBER = 8 * 1024**2
_MAX_ARCHIVE = 64 * 1024**2


class CustodyError(ValueError):
    """A fixed diagnostic suitable for local review."""


@dataclass(frozen=True)
class NativeCustodyRun:
    workflow_id: str
    workflow_ref: str
    run_id: str
    run_attempt: str
    job_id: str
    job_key: str
    head_sha: str
    started_at: str
    finished_at: str
    conclusion: str

    def delivery_fields(self):
        return {"provider": _PROVIDER, "head_sha": self.head_sha, "workflow_sha": self.head_sha,
                "workflow_ref": self.workflow_ref, "run_id": self.run_id,
                "run_attempt": self.run_attempt, "job_key": self.job_key}


@dataclass(frozen=True)
class CustodyExpectation:
    subject: RevisionBinding
    native_run: NativeCustodyRun
    run_sha256: str
    expected_tests: int
    expected_packages: int
    suite_sha256: str
    oracle_sha256: str


@dataclass(frozen=True)
class CustodyReview:
    subject: RevisionBinding
    native_run: NativeCustodyRun
    run_sha256: str
    coverage_manifest_sha256: str
    report_sha256: str
    measurement: bytes
    measurement_sha256: str
    coverage_pct: int

    @property
    def provenance(self):
        return "UNVERIFIED"

    @property
    def admission(self):
        return "NOT_ELIGIBLE"


def _require(condition, diagnostic):
    if not condition:
        raise CustodyError(diagnostic)


def _keys(document, keys, diagnostic="PG35_CUSTODY_DOCUMENT_INVALID"):
    _require(type(document) is dict and document.keys() == set(keys), diagnostic)


def _document(raw, keys):
    try:
        document = decode_json(raw.decode("utf-8"))
    except (EvidenceError, UnicodeError) as error:
        raise CustodyError("PG35_CUSTODY_DOCUMENT_INVALID") from error
    _keys(document, keys)
    if "version" in keys:
        _require(type(document["version"]) is int and document["version"] == 1, "PG35_CUSTODY_DOCUMENT_INVALID")
    return document


def _positive(number):
    return type(number) is int and 0 < number < 2**63


def _same_integers(observed, expected):
    return type(observed) is dict and observed == expected and all(type(value) is int for value in observed.values())



def _native_window(run):
    try:
        start, end = utc_time(run.started_at), utc_time(run.finished_at)
    except (TypeError, ValueError) as error:
        raise CustodyError("PG35_CUSTODY_NATIVE_RUN_MISMATCH") from error
    _require(start <= end and run.conclusion == "success", "PG35_CUSTODY_NATIVE_RUN_MISMATCH")
    return start, end


def _validate_native(subject, run):
    code = "PG35_CUSTODY_NATIVE_RUN_MISMATCH"
    _require(type(run) is NativeCustodyRun and run.head_sha == subject.commit_sha, code)
    ids = (subject.repo_id, run.workflow_id, run.run_id, run.run_attempt, run.job_id)
    _require(all(type(value) is str and _ID.fullmatch(value) for value in ids), code)
    _require(type(run.workflow_ref) is str and type(run.job_key) is str, code)
    path, marker, branch = run.workflow_ref.partition("@")
    prefix = subject.repository + "/.github/workflows/"
    _require(marker and path.startswith(prefix) and re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", path[len(prefix):])
             and re.fullmatch(r"refs/heads/[A-Za-z0-9_./-]+", branch)
             and re.fullmatch(r"[A-Za-z0-9_.-]+", run.job_key), code)
    _native_window(run)


def _expectation(expected):
    code = "PG35_CUSTODY_EXPECTATION_INVALID"
    _require(type(expected) is CustodyExpectation, code)
    try:
        _revision(expected.subject)
        for digest in (expected.run_sha256, expected.suite_sha256, expected.oracle_sha256):
            _hex(digest, 64)
    except ValueError as error:
        raise CustodyError(code) from error
    _require(_positive(expected.expected_tests) and _positive(expected.expected_packages), code)
    _validate_native(expected.subject, expected.native_run)


def _bounded(raw, limit):
    return type(raw) is bytes and 0 < len(raw) <= limit


def _snapshot(files):
    code = "PG35_CUSTODY_INVENTORY_INVALID"
    _require(type(files) is dict, code)
    snapshot = files.copy()
    _keys(snapshot, _FILES, code)
    for name, raw in snapshot.items():
        limit = _MAX_ARCHIVE if name == "bundle/source.tar" else _MAX_MEMBER
        _require(_bounded(raw, limit), code)
    return snapshot


def _pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw)}


def _inventory(declared, files, names, *, prefix=""):
    _keys(declared, names, "PG35_CUSTODY_INVENTORY_INVALID")
    for name in names:
        pin = declared[name]
        _keys(pin, ("bytes", "sha256"), "PG35_CUSTODY_FILE_PIN_MISMATCH")
        _require(type(pin["bytes"]) is int and pin == _pin(files[prefix + name]), "PG35_CUSTODY_FILE_PIN_MISMATCH")


def _completed_run(files, expected):
    raw = files["run.json"]
    _require(compare_digest(sha256(raw), expected.run_sha256), "PG35_CUSTODY_RUN_PIN_MISMATCH")
    run = _document(raw, ("status", "provider", "authenticated", "subject", "tests", "lock_packages",
                          "diagnostics", "manifest_sha256", "coverage_manifest_sha256"))
    code = "PG35_CUSTODY_RUN_INCOMPLETE"
    _require(run["status"] == "completed" and run["provider"] == _PROVIDER and run["authenticated"] is False, code)
    _require(_positive(run["tests"]) and run["tests"] == expected.expected_tests
             and _positive(run["lock_packages"]) and run["lock_packages"] == expected.expected_packages, code)
    _require(run["subject"] == asdict(expected.subject), "PG35_CUSTODY_SUBJECT_MISMATCH")
    _require(run["manifest_sha256"] == sha256(files["bundle/manifest.json"])
             and run["coverage_manifest_sha256"] == sha256(files["coverage-manifest.json"]),
             "PG35_CUSTODY_MANIFEST_PIN_MISMATCH")


def _manifests(files, expected):
    inner = _document(files["bundle/manifest.json"], ("version", "subject", "run", "files"))
    outer = _document(files["coverage-manifest.json"], ("version", "profile", "subject", "run", "authenticated", "files"))
    _require(outer["profile"] == "full_suite" and outer["authenticated"] is False, "PG35_CUSTODY_RUN_INCOMPLETE")
    subject = asdict(expected.subject)
    _require(outer["subject"] == inner["subject"] == subject, "PG35_CUSTODY_SUBJECT_MISMATCH")
    run = expected.native_run.delivery_fields()
    _require(outer["run"] == inner["run"] == run, "PG35_CUSTODY_NATIVE_RUN_MISMATCH")
    _inventory(outer["files"], files, _OUTER)
    _inventory(inner["files"], files, _INNER, prefix="bundle/")
    _require(inner["files"]["source.tar"]["sha256"] == expected.subject.artifact_sha256,
             "PG35_CUSTODY_SUBJECT_MISMATCH")
    return subject, run


def _test_report(files, expected, subject):
    report = _document(files["bundle/test-report.json"], (
        "version", "subject", "started_at", "finished_at", "command", "oracle_path",
        "suite_sha256", "oracle_sha256", "log_sha256", *_COUNTS,
    ))
    _require(report["subject"] == subject, "PG35_CUSTODY_SUBJECT_MISMATCH")
    _require((report["suite_sha256"], report["oracle_sha256"]) == (expected.suite_sha256, expected.oracle_sha256),
             "PG35_CUSTODY_SUITE_MISMATCH")
    counts = {key: report[key] for key in _COUNTS}
    target = dict(expected=expected.expected_tests, executed=expected.expected_tests, failed=0, skipped=0, exit_code=0)
    _require(_same_integers(counts, target),
             "PG35_CUSTODY_TEST_REPORT_INCOMPLETE")
    code = "PG35_CUSTODY_TEST_REPORT_MISMATCH"
    _require(report["log_sha256"] == sha256(files["bundle/test.log"]), code)
    try:
        started, finished = utc_time(report["started_at"]), utc_time(report["finished_at"])
    except (TypeError, ValueError) as error:
        raise CustodyError(code) from error
    earliest, latest = _native_window(expected.native_run)
    _require(earliest <= started <= finished <= latest, code)
    return counts


def _checked_measurement(raw):
    document = _document(raw, ("version", "covered_lines", "total_lines"))
    covered, total = document["covered_lines"], document["total_lines"]
    _require(_positive(total) and type(covered) is int and 0 <= covered <= total, "PG35_CUSTODY_COVERAGE_MISMATCH")
    return document, 100 * covered // total


def _coverage(files, recomputed, subject, run, counts, expected):
    code = "PG35_CUSTODY_COVERAGE_MISMATCH"
    raw = files["coverage-report.json"]
    _require(_bounded(recomputed, _MAX_MEMBER) and compare_digest(raw, recomputed),
             "PG35_CUSTODY_RECOMPUTED_REPORT_MISMATCH")
    report = _document(raw, ("version", "authenticated", "profile", "subject", "run", "files", "measurement",
                             "percent", "process_scope", "tool", "scheme", "oracle_sha256", "suite_sha256",
                             "test_counts", "selection", "test_report", "test_log"))
    _require(report["authenticated"] is False and report["profile"] == "full_suite"
             and report["subject"] == subject and report["run"] == run, code)
    _require((report["suite_sha256"], report["oracle_sha256"]) == (expected.suite_sha256, expected.oracle_sha256)
             and _same_integers(report["test_counts"], counts), code)
    _require(report["test_report"] == _pin(files["bundle/test-report.json"])
             and report["test_log"] == _pin(files["bundle/test.log"]), code)
    _inventory(report["files"], files, _MEASUREMENT)
    measurement, percent = _checked_measurement(files["measurement.json"])
    _require(_same_integers(report["measurement"], measurement) and type(report["percent"]) is int
             and report["percent"] == percent, code)
    return percent


def verify_custody(files: dict[str, bytes], expected: CustodyExpectation, *,
                   recomputed_coverage_report: bytes) -> CustodyReview:
    """Review stable bytes with privately configured coordinates from a separate observation.

    The caller reads the original run.json and covered-evidence leaves and passes
    their bytes as a flat inventory. Coverage must be recomputed by the existing
    independent coverage binder against those originals, outside this comparison.
    """
    _expectation(expected)
    files = _snapshot(files)
    _completed_run(files, expected)
    subject, run = _manifests(files, expected)
    counts = _test_report(files, expected, subject)
    percent = _coverage(files, recomputed_coverage_report, subject, run, counts, expected)
    measurement = files["measurement.json"]
    return CustodyReview(expected.subject, expected.native_run, expected.run_sha256,
                         sha256(files["coverage-manifest.json"]), sha256(files["bundle/test-report.json"]),
                         measurement, sha256(measurement), percent)
