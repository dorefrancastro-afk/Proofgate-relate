"""Commands and outcomes of the isolated simulated purchase ledger."""
from dataclasses import dataclass

from proofgate_evaluation import EvaluationResult


@dataclass(frozen=True)
class ExecuteActionCommand:
    action_id: str
    action_revision: int
    payload_hash: str
    idempotency_key: str


@dataclass(frozen=True)
class RecoverExecution:
    action_id: str
    action_revision: int
    payload_hash: str
    idempotency_key: str


@dataclass(frozen=True)
class SimulatedReceipt:
    receipt_id: str
    effect_id: str
    action_id: str
    proposal_id: str
    action_revision: int
    payload_hash: str
    decision_id: str
    effective_at: str
    recorded_sequence: int
    commit_observed_at: str | None = None


@dataclass(frozen=True)
class ExecutionOutcome:
    effect_outcome: str
    action_state: str | None = None
    decision: EvaluationResult | None = None
    receipt: SimulatedReceipt | None = None
    error: str | None = None
