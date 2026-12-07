"""Validate supplied v2 acceptance metadata without executing tests or opening artifacts."""

from dataclasses import dataclass
from enum import StrEnum
import re

from .integrity import EvidenceError, _DIGEST, identifier


_AT_IDS = frozenset(f"AT{number:02d}" for number in range(1, 51))
# AT46/47 cover optional sandbox delivery. The mandatory PS1 spike is distinct.
_OPTIONAL_ATS = frozenset({"AT43", "AT46", "AT47"})
_GIT_SHA = re.compile(r"[0-9a-f]{40}")


class AcceptanceStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    NOT_RUN = "NOT_RUN"
    NOT_APPLICABLE = "N/A"


class EvidenceKind(StrEnum):
    CANDIDATE_RUN = "candidate_run"
    HISTORICAL = "historical"
    CONTEXT = "context"


@dataclass(frozen=True)
class EvidenceReference:
    relative_path: str
    sha256: str
    subject_sha: str
    kind: EvidenceKind
    run_id: str | None = None


@dataclass(frozen=True)
class ScopeException:
    at_id: str
    candidate_sha: str
    decision_id: str
    authority_id: str
    decision_path: str
    decision_sha256: str
    reason: str


@dataclass(frozen=True)
class AcceptanceResult:
    at_id: str
    candidate_sha: str
    status: AcceptanceStatus
    expected: str
    local_case: str | None = None
    observed: str | None = None
    run_id: str | None = None
    fixture_sha256: str | None = None
    oracle_sha256: str | None = None
    argv: tuple[str, ...] = ()
    exit_code: int | None = None
    protocol_complete: bool = False
    evidence_refs: tuple[EvidenceReference, ...] = ()
    defect_id: str | None = None
    reason: str | None = None
    scope_exception: ScopeException | None = None


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _nonblank(value):
    return type(value) is str and bool(value.strip())


def _relative_path(value):
    return type(value) is str and all(identifier(part) for part in value.split("/"))


def _validate_reference(ref, candidate_sha):
    if type(ref) is not EvidenceReference or type(ref.kind) is not EvidenceKind:
        raise EvidenceError("INVALID_ACCEPTANCE_EVIDENCE")
    if not _relative_path(ref.relative_path) or not _matches(_DIGEST, ref.sha256):
        raise EvidenceError("INVALID_ACCEPTANCE_EVIDENCE")
    if not _matches(_GIT_SHA, ref.subject_sha) or (ref.run_id is not None and not identifier(ref.run_id)):
        raise EvidenceError("INVALID_ACCEPTANCE_EVIDENCE")
    if ref.kind is EvidenceKind.CANDIDATE_RUN and (ref.subject_sha != candidate_sha or ref.run_id is None):
        raise EvidenceError("ACCEPTANCE_EVIDENCE_SUBJECT_MISMATCH")


def _validate_exception(result):
    exception = result.scope_exception
    if exception is None and result.status is not AcceptanceStatus.NOT_APPLICABLE:
        return
    outstanding = (AcceptanceStatus.NOT_RUN, AcceptanceStatus.NOT_APPLICABLE)
    if type(exception) is not ScopeException or result.at_id not in _OPTIONAL_ATS or result.status not in outstanding:
        raise EvidenceError("INVALID_ACCEPTANCE_SCOPE_EXCEPTION")
    if (exception.at_id, exception.candidate_sha) != (result.at_id, result.candidate_sha):
        raise EvidenceError("ACCEPTANCE_SCOPE_EXCEPTION_SUBJECT_MISMATCH")
    if not identifier(exception.decision_id) or not identifier(exception.authority_id) or not _nonblank(exception.reason):
        raise EvidenceError("INVALID_ACCEPTANCE_SCOPE_EXCEPTION")
    if not _relative_path(exception.decision_path) or not _matches(_DIGEST, exception.decision_sha256):
        raise EvidenceError("INVALID_ACCEPTANCE_SCOPE_EXCEPTION")


def _validate_observation(result):
    if not identifier(result.local_case) or not identifier(result.run_id) or not _nonblank(result.observed):
        raise EvidenceError("MISSING_ACCEPTANCE_OBSERVATION")
    if not _matches(_DIGEST, result.fixture_sha256) or not _matches(_DIGEST, result.oracle_sha256):
        raise EvidenceError("MISSING_ACCEPTANCE_OBSERVATION")
    if not result.argv or not _nonblank(result.argv[0]) or type(result.exit_code) is not int:
        raise EvidenceError("MISSING_ACCEPTANCE_COMMAND")
    if not any(ref.kind is EvidenceKind.CANDIDATE_RUN and ref.run_id == result.run_id for ref in result.evidence_refs):
        raise EvidenceError("MISSING_CANDIDATE_RUN_EVIDENCE")
    if result.status is AcceptanceStatus.PASS:
        if not result.protocol_complete or result.exit_code != 0:
            raise EvidenceError("INCOMPLETE_ACCEPTANCE_PASS")
        if any(ref.kind is EvidenceKind.HISTORICAL for ref in result.evidence_refs):
            raise EvidenceError("HISTORICAL_EVIDENCE_IN_ACCEPTANCE_PASS")


def _validate_result(result, candidate_sha):
    if type(result) is not AcceptanceResult or type(result.at_id) is not str or result.at_id not in _AT_IDS:
        raise EvidenceError("INVALID_ACCEPTANCE_PROTOCOL")
    if result.candidate_sha != candidate_sha:
        raise EvidenceError("ACCEPTANCE_CANDIDATE_MISMATCH")
    if type(result.status) is not AcceptanceStatus or not _nonblank(result.expected):
        raise EvidenceError("INVALID_ACCEPTANCE_RESULT")
    if type(result.protocol_complete) is not bool or type(result.evidence_refs) is not tuple:
        raise EvidenceError("INVALID_ACCEPTANCE_RESULT")
    if result.defect_id is not None and not _nonblank(result.defect_id):
        raise EvidenceError("INVALID_ACCEPTANCE_RESULT")
    if type(result.argv) is not tuple or any(type(arg) is not str or "\0" in arg for arg in result.argv):
        raise EvidenceError("INVALID_ACCEPTANCE_COMMAND")
    for ref in result.evidence_refs:
        _validate_reference(ref, candidate_sha)
    _validate_exception(result)
    if result.status in (AcceptanceStatus.PASS, AcceptanceStatus.FAIL):
        _validate_observation(result)
    elif result.protocol_complete or not _nonblank(result.reason):
        raise EvidenceError("INVALID_UNEXECUTED_ACCEPTANCE")


def validate_acceptance_matrix(candidate_sha: str, results: tuple[AcceptanceResult, ...]) -> tuple[AcceptanceResult, ...]:
    """Require one supplied record per AT and return them in protocol order.

    The validator checks metadata consistency. It does not verify the bytes,
    authenticity or authority of evidence and decisions, or issue a QA verdict.
    Optional NOT_RUN without a scope exception remains pending.
    """
    if not _matches(_GIT_SHA, candidate_sha):
        raise EvidenceError("INVALID_ACCEPTANCE_CANDIDATE")
    if type(results) is not tuple or len(results) != len(_AT_IDS):
        raise EvidenceError("INCOMPLETE_ACCEPTANCE_MATRIX")
    indexed = {}
    for result in results:
        _validate_result(result, candidate_sha)
        if result.at_id in indexed:
            raise EvidenceError("DUPLICATE_ACCEPTANCE_PROTOCOL")
        indexed[result.at_id] = result
    return tuple(indexed[at_id] for at_id in sorted(_AT_IDS))
