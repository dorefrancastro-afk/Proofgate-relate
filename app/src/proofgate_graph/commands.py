"""Commands accepted by the private persistent graph coordinator."""
from dataclasses import dataclass

from proofgate.commands import CommandEnvelope, GetValue, PutValues, ResetScenario

from .context import AgentRun, ChangeEvent, ReadChangeEvents, ReadScopeRevision, ScopeRegistry, ToolRead
from .history import ReadGraphLinks, ReadGraphRecord
from .outcomes import (
    ReadCheckResult, ReadCurrentDecision, ReadDecisionHistory, ReadExecutionReceipt,
    RecordCheckResult, RecordDecision, RecordExecutionReceipt, RepairDecisionIndex,
)
from .procurement import Action, Approval, ApprovalsForAction, ProposalByRevision, ProposalRevisions, PurchaseProposal
from .source_binding import EvidenceBinding


@dataclass(frozen=True)
class PublishSourceVersion:
    source_id: str
    source_version_id: str
    raw_content: str
    content_hash: str
    kind: str
    scope_id: str | None
    valid_from: str
    valid_to: str | None
    origin: str
    supersedes: str | None = None


@dataclass(frozen=True, kw_only=True)
class SourceVersionRecord(PublishSourceVersion):
    session_id: str


@dataclass(frozen=True, kw_only=True)
class PublishBoundSourceVersion(PublishSourceVersion):
    evidence_binding: EvidenceBinding


@dataclass(frozen=True, kw_only=True)
class BoundSourceVersionRecord(SourceVersionRecord):
    evidence_binding: EvidenceBinding


@dataclass(frozen=True)
class ReadSourceHistory:
    source_id: str


@dataclass(frozen=True)
class ReadSourceVersion:
    source_version_id: str


@dataclass(frozen=True)
class SchemaVersion:
    pass


@dataclass(frozen=True)
class GraphEnvelope(CommandEnvelope):
    payload: (
        PublishSourceVersion | ReadSourceHistory | ReadSourceVersion | SchemaVersion
        | ScopeRegistry | ReadScopeRevision | AgentRun | ToolRead | ChangeEvent | ReadChangeEvents
        | ReadGraphRecord | ReadGraphLinks | PurchaseProposal | ProposalByRevision | ProposalRevisions
        | Action | Approval | ApprovalsForAction | RecordCheckResult | ReadCheckResult
        | RecordDecision | ReadDecisionHistory | ReadCurrentDecision | RepairDecisionIndex
        | RecordExecutionReceipt | ReadExecutionReceipt | GetValue | PutValues | ResetScenario
    )
