"""Typed evaluation commands and the decision disposition."""
from dataclasses import dataclass

from proofgate_graph.outcomes import CheckResultRecord, DecisionRecord
from proofgate_provenance.model import CoverageReport


EVALUATOR_VERSION = "proofgate.evaluator.v1"


@dataclass(frozen=True)
class VerifyAction:
    action_id: str
    action_revision: int
    payload_hash: str


@dataclass(frozen=True)
class EvaluateExecutionContext:
    """Evaluate the caller's execution permission without creating an effect."""
    action_id: str
    action_revision: int
    payload_hash: str


@dataclass(frozen=True)
class ReadEvaluation:
    decision_id: str


@dataclass(frozen=True)
class EvaluationResult:
    decision: DecisionRecord
    checks: tuple[CheckResultRecord, ...]
    coverage: CoverageReport
    policy_versions: tuple[str, ...]
    evidence_version_ids: tuple[str, ...]

    @property
    def status(self) -> str:
        if self.decision.status == "VALIDATED" and not self.coverage.complete:
            return "REVIEW_REQUIRED"
        return self.decision.status


def decision_status(checks, coverage_complete) -> str:
    outcomes = {check.outcome for check in checks}
    if "FAIL" in outcomes:
        return "BLOCKED"
    if outcomes == {"PASS"} and coverage_complete:
        return "VALIDATED"
    return "REVIEW_REQUIRED"
