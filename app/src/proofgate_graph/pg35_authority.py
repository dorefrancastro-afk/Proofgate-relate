"""Verify a detached native provenance claim against owner-installed custody pins.

This boundary authenticates a reviewed evidence's identity and audit findings.
Pins are provisioned outside request data. No signing, network, trust-root
discovery, publication, or permission to execute is provided by this module.
"""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
import json
import re

from .pg35_split_capture import LANES, PreparationError, verify_capture, worker_argv
from .source_binding import (
    EvidenceBinding, RevisionBinding, _hex, _reject_constant, _text, _unique_keys, encode_binding,
)
from .validation import utc_time


_ID = re.compile(r"[1-9][0-9]{0,30}")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_WORKFLOW = re.compile(r"[A-Za-z0-9_.-]+\.ya?ml")
_SOURCE_FIELDS = ("source_id", "source_version_id", "kind", "content_hash", "valid_from", "valid_to", "supersedes")
_CI_FIELDS = ("workflow_id", "workflow_ref", "workflow_sha", "run_id", "run_attempt", "job_id", "head_sha",
              "started_at", "finished_at", "conclusion")
_MAX_DETACHED = 32 * 1024
_MAX_MANUAL_REPORT = 128 * 1024
_MAX_MANUAL_LOG = 16 * 1024 * 1024
_TEST_FIELDS = ("expected", "executed", "failed", "skipped", "exit_code")
_LOCAL_RUN_FIELDS = ("head_sha", "workflow_ref", "workflow_sha", "run_id", "run_attempt", "job_key")
_ORIGINAL_FILES = ("source.tar", "test-report.json", "test.log", "trivy-source.json", "trivy-lock.json")
_MAX_INTEGER = 2**63 - 1


class AdmissionError(ValueError):
    """Stable diagnostic for an unproven detached claim."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class AdmissionPin:
    authority_id: str
    attestation_id: str
    sha256: str


@dataclass(frozen=True)
class ManualTestPolicy:
    """Owner-supplied authority and suite expectations, outside the delivery."""

    workspace_id: str
    session_id: str
    scope_id: str
    revision: RevisionBinding
    reviewer_id: str
    authority_version_id: str
    valid_from: str
    valid_to: str
    suite_sha256: str
    oracle_sha256: str
    expected_tests: int
    runner_id: str
    command: tuple[str, ...]
    oracle_path: str


@dataclass(frozen=True)
class ManualTestOriginals:
    manifest: bytes
    report: bytes
    log: bytes
    coverage: bytes


@dataclass(frozen=True)
class SplitTestPolicy:
    """Externally reviewed inputs for one subject in the split test profile."""

    workspace_id: str
    session_id: str
    scope_id: str
    revision: RevisionBinding
    reviewer_id: str
    authority_version_id: str
    valid_from: str
    valid_to: str
    suite_sha256: str
    oracle_sha256: str
    expected_tests: int
    runner_id: str
    slot: str
    plan_sha256: str
    portable_manifest_sha256: str
    producer_commit: str
    producer_tree: str
    base_python: str
    python_binary_sha256: str


@dataclass(frozen=True)
class SplitTestOriginals:
    plan: bytes
    collection: bytes
    capture: bytes
    coverage: bytes
    base_lane: bytes
    venv_lane: bytes
    base_log: bytes
    venv_log: bytes
    base_observation: bytes
    venv_observation: bytes

    def by_name(self):
        return {
            "plan.json": self.plan, "run.json": self.collection, "capture.json": self.capture,
            "coverage.json": self.coverage, "base/lane.json": self.base_lane, "venv/lane.json": self.venv_lane,
            "base.log": self.base_log, "venv.log": self.venv_log,
            "base/observation.json": self.base_observation, "venv/observation.json": self.venv_observation,
        }


@dataclass(frozen=True)
class Publication:
    event_id: str
    actor_id: str
    authority_version_id: str
    recorded_at: datetime | str
    effective_at: datetime | str
    recorded_sequence: int


@dataclass(frozen=True)
class VerifiedAdmission:
    attestation_id: str
    authority_id: str
    sha256: str
    source_version_id: str
    event_id: str
    result: str
    coverage_pct: int


def _require(condition, code):
    if not condition:
        raise AdmissionError(code)


def _keys(value, keys, code):
    _require(type(value) is dict and value.keys() == set(keys), code)


def _digest(value):
    return sha256(value.encode("utf-8")).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _document(value):
    return json.loads(value, object_pairs_hook=_unique_keys, parse_constant=_reject_constant)


def _canonical_document(value, *, limit, code):
    _require(type(value) is str and 0 < len(value.encode("utf-8")) <= limit, code)
    parsed = _document(value)
    _require(_canonical(parsed) == value, code)
    return parsed


def _integer(value, minimum, maximum=_MAX_INTEGER):
    return type(value) is int and minimum <= value <= maximum


def _version_one(value):
    return type(value) is int and value == 1


def _instant(value):
    if type(value) is datetime and value.utcoffset() == timedelta(0):
        return value
    return utc_time(value)


def _pin_digest(pins, claim, detached):
    _require(type(pins) is tuple, "PG35_TRUST_PIN_INVALID")
    available = {}
    for item in pins:
        _require(type(item) is AdmissionPin, "PG35_TRUST_PIN_INVALID")
        _text(item.authority_id)
        _text(item.attestation_id)
        _hex(item.sha256, 64)
        identity = (item.authority_id, item.attestation_id)
        _require(identity not in available, "PG35_TRUST_PIN_DUPLICATE")
        available[identity] = item.sha256
    digest = _digest(detached)
    selected = available.get((claim["authority_id"], claim["attestation_id"]))
    _require(selected is not None and compare_digest(digest, selected), "PG35_ATTESTATION_UNTRUSTED")
    return digest


def _bound_subject(claim, binding, record, producer):
    code = "PG35_SOURCE_BINDING_MISMATCH"
    _require(type(binding) is EvidenceBinding and type(record) is dict, code)
    _require(record.get("kind") == "TEST_REPORT" and binding.origin.method == producer,
             "PG35_SOURCE_KIND_UNSUPPORTED")
    _require(record.get("workspace_id", binding.workspace_id) == binding.workspace_id, code)
    _require(claim["binding"] == asdict(binding), code)
    native = {key: record.get(key) for key in _SOURCE_FIELDS}
    _require(claim["source"] == native, code)
    for key in ("source_id", "source_version_id"):
        _text(native[key])
    if native["supersedes"] is not None:
        _text(native["supersedes"])
    raw = record["raw_content"]
    _require(type(raw) is str and _digest(raw) == binding.evidence_sha256, code)
    encode_binding(binding, record, workspace_id=binding.workspace_id)
    return _document(raw)


def _publication(claim, publication, at, cutoff, record):
    code = "PG35_PUBLICATION_MISMATCH"
    _require(type(publication) is Publication and type(at) is datetime, code)
    for item in (publication.event_id, publication.actor_id, publication.authority_version_id):
        _text(item)
    owner = {"actor_id": publication.actor_id, "authority_version_id": publication.authority_version_id}
    _require(claim["publisher"] == owner, code)
    metadata = "PG35_PUBLICATION_CUT_MISMATCH"
    _require(_integer(cutoff, 0) and _integer(publication.recorded_sequence, 1)
             and publication.recorded_sequence <= cutoff, metadata)
    issued, recorded, effective = map(_instant, (claim["issued_at"], publication.recorded_at, publication.effective_at))
    _require(issued <= recorded <= effective <= _instant(at), metadata)
    validity = "PG35_SOURCE_OUTSIDE_VALIDITY"
    _require(utc_time(record["valid_from"]) <= effective, validity)
    if record.get("valid_to") is not None:
        end = utc_time(record["valid_to"])
        _require(effective < end, validity)
    return issued


def _ci_observation(ci, binding, issued):
    code = "PG35_CI_OBSERVATION_MISMATCH"
    _keys(ci, _CI_FIELDS, code)
    revision, origin = binding.revision, binding.origin
    for key in ("workflow_id", "run_id", "run_attempt", "job_id"):
        _require(type(ci[key]) is str and _ID.fullmatch(ci[key]) is not None, code)
    _require(_ID.fullmatch(revision.repo_id) and _REPO.fullmatch(revision.repository), code)
    _text(ci["workflow_ref"])
    workflow, marker, branch = ci["workflow_ref"].partition("@")
    prefix = revision.repository + "/.github/workflows/"
    _require(marker and workflow.startswith(prefix) and _WORKFLOW.fullmatch(workflow[len(prefix):])
             and branch.startswith("refs/heads/") and len(branch) > len("refs/heads/"), code)
    ids = tuple(ci[key] for key in ("workflow_id", "run_id", "job_id", "head_sha"))
    _require(ids == (origin.workflow_id, origin.run_id, origin.job_id, origin.head_sha), code)
    _require(ci["head_sha"] == ci["workflow_sha"] == revision.commit_sha, code)
    _require(utc_time(ci["started_at"]) <= utc_time(ci["finished_at"]) <= utc_time(origin.observed_at) <= issued,
             "PG35_CI_TIME_MISMATCH")


def _test_results(tests, result, conclusion):
    code = "PG35_TEST_RESULT_UNPROVEN"
    _keys(tests, _TEST_FIELDS, code)
    _require(all(_integer(value, 0) for value in tests.values()), code)
    expected, executed, failed, skipped, exit_code = (tests[name] for name in (
        "expected", "executed", "failed", "skipped", "exit_code",
    ))
    _require(0 < expected == executed and skipped == 0 and failed <= executed and exit_code <= 255, code)
    if result == "PASS":
        _require(conclusion == "success" and exit_code == 0 and failed == 0, code)
    else:
        _require(conclusion == "failure" and exit_code > 0 and failed > 0, code)


def _coverage(coverage, payload):
    code = "PG35_COVERAGE_UNPROVEN"
    _keys(coverage, ("raw", "sha256", "percent"), code)
    _hex(coverage["sha256"], 64)
    measured = _canonical_document(coverage["raw"], limit=2048, code=code)
    _keys(measured, ("version", "covered_lines", "total_lines"), code)
    _require(_version_one(measured["version"]) and _digest(coverage["raw"]) == coverage["sha256"], code)
    covered, total = measured["covered_lines"], measured["total_lines"]
    _require(_integer(total, 1) and _integer(covered, 0, total), code)
    expected, stored = coverage["percent"], payload.get("coverage_pct")
    _require(_integer(expected, 0, 100) and _integer(stored, 0, 100)
             and (100 * covered) // total == expected == stored, code)
    return expected


def _review(claim, document, conclusion):
    code = "PG35_TEST_RESULT_UNPROVEN"
    review = claim["review"]
    _keys(review, ("complete", "result", "report_sha256", "tests", "coverage"), code)
    result = review["result"]
    _require(review["complete"] is True and result in ("PASS", "FAIL"), code)
    payload = document.get("payload")
    _require(type(payload) is dict and payload.get("result") == result, code)
    _hex(review["report_sha256"], 64)
    _require(review["report_sha256"] == document.get("report_sha256"), code)
    _test_results(review["tests"], result, conclusion)
    return result, _coverage(review["coverage"], payload)


def _manual_policy(claim, binding, policy, issued, at, *, extra_fields=()):
    code = "PG35_MANUAL_REVIEWER_MISMATCH"
    review = claim["manual"]
    _keys(review, ("method", "reference", "authority_version_id", "runner_id", *extra_fields), code)
    _require(review["method"] == "manual_verified" and review["reference"] == binding.origin.reference, code)
    _text(policy.authority_version_id)
    _text(policy.runner_id)
    _require((claim["authority_id"], review["authority_version_id"], review["runner_id"]) ==
             (policy.reviewer_id, policy.authority_version_id, policy.runner_id)
             and policy.runner_id != policy.reviewer_id, code)
    _require((binding.workspace_id, binding.session_id, binding.scope_id, binding.revision) ==
             (policy.workspace_id, policy.session_id, policy.scope_id, policy.revision),
             "PG35_MANUAL_POLICY_SCOPE_MISMATCH")
    _require(utc_time(policy.valid_from) <= issued <= at < utc_time(policy.valid_to),
             "PG35_MANUAL_AUTHORITY_OUTSIDE_VALIDITY")
    _hex(policy.suite_sha256, 64)
    _hex(policy.oracle_sha256, 64)
    _require(_integer(policy.expected_tests, 1), "PG35_MANUAL_SUITE_MISMATCH")


def _manual_originals(originals, binding, review):
    code = "PG35_MANUAL_ORIGINAL_MISMATCH"
    for raw, limit in ((originals.manifest, 4096), (originals.report, _MAX_MANUAL_REPORT),
                       (originals.log, _MAX_MANUAL_LOG), (originals.coverage, 2048)):
        _require(type(raw) is bytes and 0 < len(raw) <= limit, code)
    _require(compare_digest(sha256(originals.manifest).hexdigest(), binding.origin.manifest_sha256), code)
    manifest = _document(originals.manifest)
    _keys(manifest, ("version", "subject", "files", "run"), code)
    _require(_version_one(manifest["version"]) and manifest["subject"] == asdict(binding.revision), code)
    local_run = {"provider": "local", **dict.fromkeys(_LOCAL_RUN_FIELDS)}
    _require(manifest["run"] == local_run, code)
    inventory = manifest["files"]
    _keys(inventory, _ORIGINAL_FILES, code)
    for entry in inventory.values():
        _keys(entry, ("bytes", "sha256"), code)
        _hex(entry["sha256"], 64)
        _require(_integer(entry["bytes"], 1), code)
    report_hash = sha256(originals.report).hexdigest()
    log_hash = sha256(originals.log).hexdigest()
    _require(inventory["test-report.json"] == {"bytes": len(originals.report), "sha256": report_hash}
             and inventory["test.log"] == {"bytes": len(originals.log), "sha256": log_hash}
             and inventory["source.tar"]["sha256"] == binding.revision.artifact_sha256
             and review["report_sha256"] == report_hash
             and review["coverage"]["raw"].encode("utf-8") == originals.coverage, code)
    return _document(originals.report), log_hash


def _manual_observation(claim, binding, record, originals, policy, issued, at):
    _require(type(originals) is ManualTestOriginals and type(policy) is ManualTestPolicy,
             "PG35_MANUAL_INPUT_MISSING")
    _require(record.get("workspace_id") == binding.workspace_id, "PG35_SOURCE_BINDING_MISMATCH")
    if record.get("valid_to") is not None:
        _require(at < utc_time(record["valid_to"]), "PG35_SOURCE_OUTSIDE_VALIDITY")
    _manual_policy(claim, binding, policy, issued, at)
    review = claim["review"]
    report, log_hash = _manual_originals(originals, binding, review)
    code = "PG35_MANUAL_REPORT_MISMATCH"
    _keys(report, ("version", "subject", "started_at", "finished_at", "command", "oracle_path",
                   "suite_sha256", "oracle_sha256", "log_sha256", *_TEST_FIELDS), code)
    _require(_version_one(report["version"]) and report["subject"] == asdict(binding.revision)
             and report["log_sha256"] == log_hash, code)
    command = report["command"]
    _require(type(command) is list and 0 < len(command) <= 64 and type(policy.command) is tuple, code)
    for token in command:
        _text(token)
    _text(policy.oracle_path)
    _require(tuple(command) == policy.command and report["oracle_path"] == policy.oracle_path, code)
    _require(utc_time(report["started_at"]) <= utc_time(report["finished_at"])
             <= utc_time(binding.origin.observed_at) <= issued, "PG35_MANUAL_REPORT_TIME_MISMATCH")
    _require((report["suite_sha256"], report["oracle_sha256"], report["expected"]) ==
             (policy.suite_sha256, policy.oracle_sha256, policy.expected_tests), "PG35_MANUAL_SUITE_MISMATCH")
    counts = {key: report[key] for key in _TEST_FIELDS}
    _require(all(_integer(value, 0) for value in counts.values()) and counts == review["tests"], code)
    return "success" if report["exit_code"] == 0 else "failure"


def _split_inputs(claim, binding, policy, originals):
    code = "PG35_SPLIT_ORIGINAL_MISMATCH"
    raw = originals.by_name()
    _require(all(type(value) is bytes and 0 < len(value) <= _MAX_MANUAL_LOG for value in raw.values()), code)
    hashes = {name: sha256(value).hexdigest() for name, value in raw.items()}
    _require(claim["manual"]["originals"] == hashes
             and binding.origin.manifest_sha256 == hashes["run.json"]
             and policy.plan_sha256 == hashes["plan.json"]
             and claim["review"]["report_sha256"] == hashes["capture.json"]
             and claim["review"]["coverage"]["raw"].encode("utf-8") == originals.coverage, code)
    docs = {name: _canonical_document(value.decode("utf-8"), limit=_MAX_MANUAL_LOG, code=code)
            for name, value in raw.items() if name.endswith(".json")}
    return docs


def _split_subject(docs, policy, binding, issued):
    code = "PG35_SPLIT_SUBJECT_MISMATCH"
    plan, collection, capture = docs["plan.json"], docs["run.json"], docs["capture.json"]
    _require(policy.slot in ("C0", "C1") and capture["slot"] == policy.slot, code)
    planned, summary = plan["subjects"][policy.slot], collection["subjects"][policy.slot]
    revision = asdict(binding.revision)
    coordinates = planned["subject"]
    _require(type(coordinates) is dict and set(coordinates) == set(revision) | {"git_files", "executable_files"}
             and {key: coordinates[key] for key in revision} == revision
             and _integer(coordinates["git_files"], 1, 100_000)
             and _integer(coordinates["executable_files"], 0, coordinates["git_files"])
             and summary["subject"] == coordinates and summary["status"] == "CAPTURE_VERIFIED", code)
    _require(collection["schema"] == "pg35.split-producer-run/v1"
             and collection["status"] in ("COMPLETE", "INCOMPLETE")
             and collection["producer_execution"] == "OBSERVED" and collection["provenance"] == "UNVERIFIED"
             and collection["admission"] == "NOT_EVALUATED", code)
    for value in (policy.plan_sha256, policy.portable_manifest_sha256, policy.python_binary_sha256):
        _hex(value, 64)
    for value in (policy.producer_commit, policy.producer_tree):
        _hex(value, 40)
    producer = collection["producer"]
    _require((producer["commit_sha"], producer["tree_sha"], collection["plan_sha256"],
              collection["portable_manifest_sha256"], collection["runtime_inputs"]["python_binary_sha256"])
             == (policy.producer_commit, policy.producer_tree, policy.plan_sha256,
                 policy.portable_manifest_sha256, policy.python_binary_sha256),
             "PG35_SPLIT_PRODUCER_MISMATCH")
    _require(planned["suite_sha256"] == policy.suite_sha256
             and plan["retained_sha256"]["specs/oraculo-C04-A1-propuesto.json"] == policy.oracle_sha256
             and summary["proposed_c04_oracle_sha256"] == policy.oracle_sha256
             and summary["regression_oracle"] == planned["retained_regression_oracle"],
             "PG35_SPLIT_SUITE_MISMATCH")
    _hex(planned["retained_regression_oracle"]["sha256"], 64)
    _text(planned["retained_regression_oracle"]["path"])
    completion = utc_time(collection["finished_at"])
    _require(completion <= utc_time(binding.origin.observed_at) <= issued, "PG35_SPLIT_TIME_MISMATCH")
    return planned, summary, completion


def _split_lanes(docs, capture, planned, summary, policy, completion):
    executables = {"base": policy.base_python, "venv": "/retained-runtime/ci-local-001/venv/bin/python"}
    _text(policy.base_python)
    _require(policy.base_python.startswith("/"), "PG35_SPLIT_COMMAND_MISMATCH")
    for name in LANES:
        lane = capture["lanes"][name]
        record = docs[f"{name}/lane.json"]
        observation = docs[f"{name}/observation.json"]
        partition = planned["lanes"][name]
        header = {key: value for key, value in lane.items() if key not in ("case_results", "line_inventory")}
        _require(record == header | {"actual_argv": worker_argv(name, partition, executables[name]),
                                     "observation": observation, "diagnostic": None},
                 "PG35_SPLIT_COMMAND_MISMATCH")
        _require(type(observation["tests_run"]) is int and type(partition["expected"]) is int
                 and partition["expected"] == len(partition["case_ids"])
                 and observation == {"complete": True, "tests_run": partition["expected"],
                                     "case_results": lane["case_results"], "line_inventory": lane["line_inventory"]}
                 and observation["complete"] is True, "PG35_SPLIT_OBSERVATION_MISMATCH")
        _require(utc_time(lane["finished_at"]) <= completion and lane["run_id"] == summary["run_id"],
                 "PG35_SPLIT_RUN_MISMATCH")


def _split_observation(claim, binding, record, originals, policy, issued, at):
    _require(type(originals) is SplitTestOriginals and type(policy) is SplitTestPolicy,
             "PG35_SPLIT_INPUT_MISSING")
    if record.get("valid_to") is not None:
        _require(at < utc_time(record["valid_to"]), "PG35_SOURCE_OUTSIDE_VALIDITY")
    _manual_policy(claim, binding, policy, issued, at, extra_fields=("originals",))
    docs = _split_inputs(claim, binding, policy, originals)
    capture = docs["capture.json"]
    planned, summary, completion = _split_subject(docs, policy, binding, issued)
    try:
        measured = verify_capture(docs["plan.json"], capture, {"base": originals.base_log, "venv": originals.venv_log})
        _split_lanes(docs, capture, planned, summary, policy, completion)
    except PreparationError as error:
        raise AdmissionError(str(error)) from None
    _require(summary["capture_sha256"] == sha256(originals.capture).hexdigest()
             and summary["coverage_sha256"] == sha256(originals.coverage).hexdigest()
             and _canonical({"version": 1, **measured["coverage"]}).encode() == originals.coverage
             and _canonical(summary["coverage"]) == _canonical(measured["coverage"]),
             "PG35_SPLIT_COVERAGE_MISMATCH")
    count = measured["case_count"]
    _require(_integer(summary["case_count"], 1) and summary["case_count"] == count == policy.expected_tests
             and claim["review"]["tests"] == {"expected": count, "executed": count,
                                               "failed": 0, "skipped": 0, "exit_code": 0},
             "PG35_SPLIT_SUITE_MISMATCH")
    return "success"


def verify_admission(detached: str, *, pins: tuple[AdmissionPin, ...], binding: EvidenceBinding,
                     record: dict, publication: Publication, at: datetime, cutoff: int,
                     manual_policy: ManualTestPolicy | SplitTestPolicy | None = None,
                     originals: ManualTestOriginals | SplitTestOriginals | None = None) -> VerifiedAdmission:
    """Verify origin using exact native source and authority publication coordinates."""
    try:
        claim = _canonical_document(detached, limit=_MAX_DETACHED, code="PG35_ATTESTATION_INVALID")
        code = "PG35_ATTESTATION_INVALID"
        _require(type(claim) is dict and type(claim.get("version")) is int, code)
        version = claim["version"]
        _require(version in (1, 2, 3), code)
        observation = "ci" if version == 1 else "manual"
        _keys(claim, ("version", "authority_id", "attestation_id", "issued_at", "publisher",
                      "source", "binding", observation, "review"), code)
        for key in ("authority_id", "attestation_id"):
            _text(claim[key])
        stamp = _pin_digest(pins, claim, detached)
        producer = "github_actions" if version == 1 else "local_runner"
        document = _bound_subject(claim, binding, record, producer)
        issued = _publication(claim, publication, at, cutoff, record)
        if version == 1:
            _require(manual_policy is None and originals is None, "PG35_ATTESTATION_INVALID")
            _ci_observation(claim["ci"], binding, issued)
            conclusion = claim["ci"]["conclusion"]
        elif version == 2:
            conclusion = _manual_observation(claim, binding, record, originals, manual_policy, issued, _instant(at))
        else:
            conclusion = _split_observation(claim, binding, record, originals, manual_policy, issued, _instant(at))
        result, coverage = _review(claim, document, conclusion)
    except AdmissionError:
        raise
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise AdmissionError("PG35_ATTESTATION_INVALID") from None

    return VerifiedAdmission(claim["attestation_id"], claim["authority_id"], stamp, record["source_version_id"],
                             publication.event_id, result, coverage)
