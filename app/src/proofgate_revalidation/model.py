"""Private revalidation commands and traceable result contracts."""
from dataclasses import dataclass

from proofgate_evaluation import EvaluationResult


@dataclass(frozen=True)
class RevalidateAction:
    action_id: str
    action_revision: int
    payload_hash: str


@dataclass(frozen=True)
class RevalidateImpact:
    change_id: str


@dataclass(frozen=True)
class ReadRevalidation:
    decision_id: str


@dataclass(frozen=True)
class RevalidationReport:
    evaluation: EvaluationResult
    previous_decision_id: str | None
    reused_check_ids: tuple[str, ...]
    recomputed_check_ids: tuple[str, ...]
    reuse_rejections: tuple[tuple[str, str], ...]
    retired_rules: tuple[str, ...] = ()

    @property
    def new_decision_id(self):
        return self.evaluation.decision.decision_id

    @property
    def action_id(self):
        return self.evaluation.decision.action_id

    @property
    def status(self):
        return self.evaluation.status


@dataclass(frozen=True)
class BatchRevalidation:
    change_id: str
    mode: str
    reports: tuple[RevalidationReport, ...]
    retained: tuple[EvaluationResult, ...]
    independent_action_ids: tuple[str, ...]
    terminal_action_ids: tuple[str, ...]
    effective_at: str
    knowledge_cutoff_sequence: int
    fallback_reasons: tuple[str, ...] = ()
