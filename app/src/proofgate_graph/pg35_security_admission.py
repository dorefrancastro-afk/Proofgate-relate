"""C-02 check of a security decision and its exact, separately reviewed originals."""
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import PurePosixPath
import re
from typing import Literal

from proofgate_evidence.integrity import EvidenceError, sha256

from .pg35_authority import (
    AdmissionError, AdmissionPin, Publication, _SOURCE_FIELDS, _canonical_document,
    _document, _instant, _integer, _keys, _pin_digest, _publication, _require,
)
from .pg35_scan_audit import ScanPairPins, ScanVisitOriginals, ScanVisitReviewPin, audit_scan_pair, scan_argv
from .source_binding import EvidenceBinding, _hex, _text, encode_binding


@dataclass(frozen=True)
class SecurityFindingRef:
    """One native finding in one exact Trivy JSON original."""

    scan_scope: Literal["tracked_source", "lock_projection"]
    raw_sha256: str
    target: str
    result_index: int
    finding_kind: Literal["Vulnerabilities", "Misconfigurations"]
    finding_index: int
    native_id: str | None


@dataclass(frozen=True)
class HighSecurityException:
    """Written exception inside the independently pinned security opinion."""

    exception_id: str
    finding: SecurityFindingRef
    justification: str
    valid_from: str
    valid_to: str


@dataclass(frozen=True)
class SecurityExceptionRevocation:
    """Owner-resolved revocation at the policy's exact subject, scope and authority."""

    attestation_id: str
    exception_id: str
    effective_at: str
    recorded_sequence: int


@dataclass(frozen=True)
class SecurityReviewPolicy:
    """Scope and positive requirements held by the owner, outside the delivery."""

    workspace_id: str
    session_id: str
    scope_id: str
    authority_id: str
    authority_version_id: str
    valid_from: str
    valid_to: str
    scan_pins: ScanPairPins
    visit_review_pin: ScanVisitReviewPin
    scanner_sha256: str
    configuration_paths: tuple[str, ...]
    exception_revocations: tuple[SecurityExceptionRevocation, ...] = ()


@dataclass(frozen=True)
class SecurityReviewOriginals:
    source_report: bytes
    lock_report: bytes
    lock_bytes: bytes
    source_visits: ScanVisitOriginals
    lock_run: bytes
    lock_trace: bytes
    source_archive: bytes


@dataclass(frozen=True)
class VerifiedSecurityAdmission:
    attestation_id: str
    authority_id: str
    sha256: str
    source_version_id: str
    event_id: str
    result: Literal["APPROVED", "REJECTED"]


_CLAIM = "PG35_SECURITY_REVIEW_INVALID"
_POLICY = "PG35_SECURITY_POLICY_MISMATCH"
_ORIGINALS = "PG35_SECURITY_ORIGINALS_UNPROVEN"
_SCOPE = "PG35_SECURITY_SOURCE_COVERAGE_UNPROVEN"
_VALIDITY = "PG35_SECURITY_REVIEW_OUTSIDE_VALIDITY"
_EXCEPTION = "PG35_SECURITY_EXCEPTION_INVALID"
_FINDINGS = "PG35_SECURITY_FINDINGS_UNRESOLVED"
_FINDING_TYPES = {"tracked_source": "Misconfigurations", "lock_projection": "Vulnerabilities"}
_LIMIT = 64 * 1024**2
_PATH_VALUE = r'("(?:[^"\\]|\\.)*")'
_SECRET = re.compile(r"file_path=" + _PATH_VALUE + r" content_len=([0-9]+) num_rules=([0-9]+)")
_CONFIG = re.compile(r"file_path=" + _PATH_VALUE)
_COUNT = re.compile(r"num=([0-9]+)")
_SECRET_VISIT = ("DEBUG", "[secret] scanChunk called")
_CONFIG_VISIT = ("DEBUG", "Scanned config file")
_CONFIG_COUNT = ("INFO", "Detected config files")
_VISIT_FORMATS = {_SECRET_VISIT: _SECRET, _CONFIG_VISIT: _CONFIG, _CONFIG_COUNT: _COUNT}


def _subject(claim, binding, record, policy):
    code = "PG35_SOURCE_BINDING_MISMATCH"
    _require(type(binding) is EvidenceBinding and type(record) is dict, code)
    _require(record.get("kind") == "SECURITY_REVIEW" and binding.origin.method == "trivy",
             "PG35_SOURCE_KIND_UNSUPPORTED")
    _require(record.get("workspace_id") == policy.workspace_id and claim["binding"] == asdict(binding), code)
    native = {field: record.get(field) for field in _SOURCE_FIELDS}
    _require(claim["source"] == native, code)
    for field in ("source_id", "source_version_id"):
        _text(native[field])
    if native["supersedes"] is not None:
        _text(native["supersedes"])
    raw = record["raw_content"]
    _require(type(raw) is str and len(raw) <= 65536 and sha256(raw.encode()) == binding.evidence_sha256, code)
    encode_binding(binding, record, workspace_id=policy.workspace_id)
    return _document(raw)


def _path(value):
    _require(type(value) is str and bool(value) and value.isprintable() and "\\" not in value, _SCOPE)
    path = PurePosixPath(value)
    _require(not path.is_absolute() and path.as_posix() == value and bool(path.parts)
             and not {".", "..", ".git"}.intersection(path.parts), _SCOPE)
    return value


def _policy(claim, binding, policy):
    _require(type(policy.scan_pins) is ScanPairPins and type(policy.visit_review_pin) is ScanVisitReviewPin,
             _POLICY)
    _require((binding.workspace_id, binding.session_id, binding.scope_id, binding.revision)
             == (policy.workspace_id, policy.session_id, policy.scope_id, policy.scan_pins.subject), _POLICY)
    review_pin = policy.visit_review_pin
    _require(claim["authority_id"] == policy.authority_id
             and policy.authority_id not in (review_pin.reviewer_id, review_pin.collector_id), _POLICY)
    _text(policy.authority_version_id)
    _hex(policy.scanner_sha256, 64)
    paths = policy.configuration_paths
    _require(type(paths) is tuple and 0 < len(paths) <= policy.scan_pins.source_files
             and len({_path(path) for path in paths}) == len(paths), _POLICY)


def _opinion(claim, binding, policy, record, document, issued, at):
    review = claim["review"]
    fields = ("authority_version_id", "decision", "valid_from", "valid_to", "visit_review_sha256",
              "lock_run_sha256", "lock_trace_sha256")
    _keys(review, fields + ("exceptions",) if claim["version"] == 2 else fields, _CLAIM)
    _require(review["authority_version_id"] == policy.authority_version_id, _POLICY)
    since, until = _instant(review["valid_from"]), _instant(review["valid_to"])
    effective = _instant(at)
    _require(_instant(policy.valid_from) <= since <= issued <= effective < until <= _instant(policy.valid_to),
             _VALIDITY)
    _require((review["valid_from"], review["valid_to"]) == (record["valid_from"], record["valid_to"]), _VALIDITY)
    _require(review["visit_review_sha256"] == binding.origin.manifest_sha256
             == policy.visit_review_pin.review_sha256, _ORIGINALS)
    result = review["decision"]
    _require(result in ("APPROVED", "REJECTED"), _CLAIM)
    target = binding.revision
    payload = document["payload"]
    expected = {
        "review_id": claim["attestation_id"], "target": target.target, "approved_target": target.target,
        "commit": target.commit_sha, "artifact_digest": target.artifact_sha256,
        "config_revision": target.config_revision, "environment": target.environment,
        "approved": result == "APPROVED", "valid_from": review["valid_from"], "valid_to": review["valid_to"],
    }
    _keys(payload, expected, _CLAIM)
    _require(payload == expected and type(payload["approved"]) is bool, _CLAIM)
    return result


def _bytes(raw, max_bytes, *, minimum=1):
    _require(type(raw) is bytes and minimum <= len(raw) <= max_bytes, _ORIGINALS)
    return raw


def _run(report, raw, binary_sha256):
    run = _document(_bytes(raw, 32768))
    _keys(run, ("argv", "version", "binary_sha256", "started_at", "finished_at", "exit_code"), _ORIGINALS)
    expected = (report["command"], report["scanner_version"], binary_sha256,
                report["started_at"], report["finished_at"], 0)
    observed = tuple(run[field] for field in ("argv", "version", "binary_sha256", "started_at",
                                             "finished_at", "exit_code"))
    _require(observed == expected and type(run["exit_code"]) is int, _ORIGINALS)


def _visit_path(quoted, inventory):
    path = _path(_document(quoted).removeprefix("/subject/"))
    _require(path in inventory, _SCOPE)
    return path


def _trace_coverage(trace, inventory):
    secrets, configuration, counts = set(), set(), []
    for line in trace.decode().splitlines():
        fields = line.split("\t", 3)
        event = tuple(fields[1:3])
        pattern = _VISIT_FORMATS.get(event)
        if pattern is None:
            continue
        match = pattern.fullmatch(fields[3]) if len(fields) == 4 else None
        _require(match is not None, _SCOPE)
        if event == _CONFIG_COUNT:
            counts.append(int(match[1]))
        elif event == _CONFIG_VISIT:
            configuration.add(_visit_path(match[1], inventory))
        elif int(match[2]) > 0 and int(match[3]) > 0:
            secrets.add(_visit_path(match[1], inventory))
    return secrets, configuration, counts


def _paths_row(paths, inventory):
    return {"status": "OBSERVED", "observed_count": len(paths), "observed_paths": sorted(paths),
            "unobserved_paths": sorted(inventory.keys() - paths)}


def _coverage(originals, source, configuration_paths):
    # These witnesses establish visited file targets, not per-byte or per-rule coverage.
    visits = _document(originals.visits)
    inventory = _document(originals.inventory)
    for path in inventory:
        _path(path)
    secrets, configuration, counts = _trace_coverage(originals.trace, inventory)
    report_paths = {_path(row["Target"].removeprefix("/subject/")) for row in _document(source["raw"])["Results"]
                    if row.get("Class") == "config"}
    needed_secrets = {path for path, row in inventory.items() if row["bytes"] > 0}
    _require(bool(secrets) and needed_secrets <= secrets and configuration == set(configuration_paths)
             and counts == [len(configuration)] and report_paths == configuration, _SCOPE)
    expected = {
        "secret": _paths_row(secrets, inventory),
        "misconfig": _paths_row(configuration, inventory) | {
            "native_target_counts": counts, "report_paths": sorted(report_paths),
        },
    }
    supplied = visits["scanners"]
    _require(supplied == expected and all(type(row["observed_count"]) is int for row in supplied.values())
             and all(type(count) is int for count in supplied["misconfig"]["native_target_counts"]), _SCOPE)


def _finding_ref(raw):
    fields = ("scan_scope", "raw_sha256", "target", "result_index", "finding_kind", "finding_index", "native_id")
    _keys(raw, fields, _EXCEPTION)
    ref = SecurityFindingRef(**raw)
    _require(type(ref.scan_scope) is str and ref.scan_scope in _FINDING_TYPES
             and _FINDING_TYPES[ref.scan_scope] == ref.finding_kind
             and _integer(ref.result_index, 0) and _integer(ref.finding_index, 0), _EXCEPTION)
    _hex(ref.raw_sha256, 64)
    _text(ref.target)
    if ref.native_id is not None:
        _text(ref.native_id)
    return ref


def _exception(raw):
    _keys(raw, ("exception_id", "finding", "justification", "valid_from", "valid_to"), _EXCEPTION)
    _text(raw["exception_id"])
    _text(raw["justification"])
    _require(type(raw["valid_from"]) is str and type(raw["valid_to"]) is str
             and _instant(raw["valid_from"]) < _instant(raw["valid_to"]), _EXCEPTION)
    return HighSecurityException(**(raw | {"finding": _finding_ref(raw["finding"])}))


def _revoked_exceptions(policy, attestation_id, at, cutoff):
    _require(type(policy.exception_revocations) is tuple, _EXCEPTION)
    seen, revoked = set(), set()
    for entry in policy.exception_revocations:
        _require(type(entry) is SecurityExceptionRevocation and _integer(entry.recorded_sequence, 1)
                 and type(entry.effective_at) is str, _EXCEPTION)
        _text(entry.attestation_id)
        _text(entry.exception_id)
        identity = entry.attestation_id, entry.exception_id
        _require(identity not in seen, _EXCEPTION)
        seen.add(identity)
        effective = _instant(entry.effective_at)
        if entry.attestation_id == attestation_id and entry.recorded_sequence <= cutoff and effective <= at:
            revoked.add(entry.exception_id)
    return revoked


def _native_finding_id(finding, kind):
    key = "VulnerabilityID" if kind == "Vulnerabilities" else "ID"
    value = finding.get(key)
    if kind == "Misconfigurations" and value in (None, ""):
        value = finding.get("AVDID")
    if value not in (None, ""):
        _text(value)
        return value
    return None


def _high_findings(report, scope):
    # The caller has checked the exact report digest, scope, schema and finding shapes.
    required = set()
    other_blocker = False
    for result_index, row in enumerate(_document(report["raw"]).get("Results", [])):
        other_blocker |= bool(row.get("Secrets"))
        for kind in ("Vulnerabilities", "Misconfigurations"):
            for finding_index, finding in enumerate(row.get(kind, [])):
                severity = finding["Severity"]
                if severity in ("CRITICAL", "UNKNOWN") or (severity == "HIGH" and kind != _FINDING_TYPES[scope]):
                    other_blocker = True
                if severity == "HIGH" and kind == _FINDING_TYPES[scope]:
                    target = row.get("Target")
                    _text(target)
                    required.add(SecurityFindingRef(scope, report["raw_sha256"], target, result_index, kind,
                                                    finding_index, _native_finding_id(finding, kind)))
    return required, other_blocker


def _review_findings(claim, policy, source, lock, audit, at, cutoff):
    review = claim["review"]
    if claim["version"] == 1:
        _require(review["decision"] == "REJECTED" or not audit.security_review_required, _FINDINGS)
        return
    _require(type(review["exceptions"]) is list, _EXCEPTION)
    exceptions = tuple(_exception(raw) for raw in review["exceptions"])
    _require(len({item.exception_id for item in exceptions}) == len(exceptions)
             and len({item.finding for item in exceptions}) == len(exceptions), _EXCEPTION)
    revoked = _revoked_exceptions(policy, claim["attestation_id"], at, cutoff)
    source_high, source_blocker = _high_findings(source, "tracked_source")
    lock_high, lock_blocker = _high_findings(lock, "lock_projection")
    required = source_high | lock_high
    _require(all(item.finding in required for item in exceptions), _EXCEPTION)
    excepted = {item.finding for item in exceptions if item.exception_id not in revoked
                and _instant(item.valid_from) <= at < _instant(item.valid_to)}
    _require(review["decision"] == "REJECTED" or (not source_blocker and not lock_blocker and excepted == required),
             _FINDINGS)


def _originals(claim, binding, policy, originals, issued, at, cutoff):
    audit = audit_scan_pair(originals.source_report, originals.lock_report, lock_bytes=originals.lock_bytes,
                            pins=policy.scan_pins, visit_originals=originals.source_visits,
                            visit_review_pin=policy.visit_review_pin)
    _require(audit.visit_binding == "REVIEW_PIN_MATCHED", _ORIGINALS)
    _require(sha256(_bytes(originals.source_archive, _LIMIT)) == binding.revision.artifact_sha256, _ORIGINALS)
    review = claim["review"]
    lock_run = _bytes(originals.lock_run, 32768)
    lock_trace = _bytes(originals.lock_trace, _LIMIT, minimum=0)
    _require((sha256(lock_run), sha256(lock_trace)) == (review["lock_run_sha256"], review["lock_trace_sha256"]),
             _ORIGINALS)
    source, lock = (_document(raw) for raw in (originals.source_report, originals.lock_report))
    _require(tuple(source["command"]) == scan_argv("tracked_source", source_trace=True),
             "PG35_SCAN_COMMAND_MISMATCH")
    _run(source, originals.source_visits.run, policy.scanner_sha256)
    _run(lock, lock_run, policy.scanner_sha256)
    scan_time = _instant(binding.origin.observed_at)
    review_time = _instant(_document(originals.source_visits.review)["observed_at"])
    _require(_instant(source["finished_at"]) <= _instant(lock["started_at"]) <= _instant(lock["finished_at"])
             <= scan_time <= review_time <= issued, _ORIGINALS)
    _coverage(originals.source_visits, source, policy.configuration_paths)
    _review_findings(claim, policy, source, lock, audit, at, cutoff)


def verify_security_admission(detached: str, *, pins: tuple[AdmissionPin, ...], binding: EvidenceBinding,
                              record: dict, publication: Publication, at: datetime, cutoff: int,
                              policy: SecurityReviewPolicy | None = None,
                              originals: SecurityReviewOriginals | None = None) -> VerifiedSecurityAdmission:
    """Check a separate security opinion against inputs held by the current owner.

    The caller supplies the independently resolved authority policy and the
    authorized native publication at this cut. This check grants no scope.
    """
    try:
        _require(type(policy) is SecurityReviewPolicy, _POLICY)
        _require(type(originals) is SecurityReviewOriginals, _ORIGINALS)
        claim = _canonical_document(detached, limit=32768, code=_CLAIM)
        _keys(claim, ("version", "authority_id", "attestation_id", "issued_at", "publisher",
                      "source", "binding", "review"), _CLAIM)
        _require(type(claim["version"]) is int and claim["version"] in (1, 2), _CLAIM)
        digest = _pin_digest(pins, claim, detached)
        _text(claim["attestation_id"])
        _policy(claim, binding, policy)
        document = _subject(claim, binding, record, policy)
        issued = _publication(claim, publication, at, cutoff, record)
        result = _opinion(claim, binding, policy, record, document, issued, at)
        _originals(claim, binding, policy, originals, issued, _instant(at), cutoff)
    except EvidenceError as error:
        raise AdmissionError(error.code) from None
    except AdmissionError:
        raise
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise AdmissionError(_CLAIM) from None
    return VerifiedSecurityAdmission(claim["attestation_id"], claim["authority_id"], digest,
                                     record["source_version_id"], publication.event_id, result)
