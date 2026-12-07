"""Immutable boundary types for bitemporal evidence resolution."""
from dataclasses import dataclass, field
from datetime import datetime

from proofgate_graph.history import Ref
from proofgate_graph.source_binding import RevisionBinding


@dataclass(frozen=True)
class EvidenceEvent:
    event_id: str
    event_type: str
    target: Ref
    actor_id: str
    effective_at: datetime
    recorded_at: datetime
    recorded_sequence: int
    details: dict
    target_scope: str | None = None


@dataclass(frozen=True)
class ReviewedEvent:
    event: EvidenceEvent
    verdict: str
    reason: str
    authority_version_id: str | None = None
    authority_content_hash: str | None = field(default=None, compare=False, repr=False)


@dataclass(frozen=True)
class SourceAuthorityObservation:
    """An authority digest checked for a particular event at its original act."""

    event_id: str
    event_type: str
    target: Ref
    recorded_sequence: int
    authority_version_id: str
    authority_content_hash: str


@dataclass(frozen=True)
class AuthorityAnchor:
    version_id: str
    content_hash: str


@dataclass(frozen=True)
class Requirement:
    rule_id: str
    kind: str
    binding: str = "SOURCE"
    source_id: str | None = None
    alternative_source_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScopeRevision:
    scope_revision_id: str
    scope_id: str
    requirements: tuple[Requirement, ...]


@dataclass(frozen=True)
class ScopeSelection:
    status: str
    revision: ScopeRevision | None = None
    event_ids: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class Exclusion:
    version_id: str
    reason: str
    event_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceResolution:
    source_id: str | None
    status: str
    selected_version_id: str | None = None
    candidate_ids: tuple[str, ...] = ()
    exclusions: tuple[Exclusion, ...] = ()
    event_ids: tuple[str, ...] = ()
    authority_version_ids: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    logical_source_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ObservedBinding:
    version_id: str
    revision: RevisionBinding
    origin_method: str
    content_hash: str
    valid_from: str
    valid_to: str | None


@dataclass(frozen=True, kw_only=True)
class BoundSourceResolution(SourceResolution):
    required_binding: RevisionBinding
    observed_bindings: tuple[ObservedBinding, ...] = ()


@dataclass(frozen=True)
class ResolvedRequirement:
    rule_id: str
    resolution: SourceResolution


@dataclass(frozen=True)
class ResolutionBundle:
    effective_at: str | None
    knowledge_cutoff_sequence: int | None
    coverage_status: str
    scope_revision_id: str | None = None
    requirements: tuple[ResolvedRequirement, ...] = ()
    reasons: tuple[str, ...] = ()
    scope_event_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ResolveRequirements:
    action_id: str
    action_revision: int
    scope_id: str


@dataclass(frozen=True)
class ResolveSource:
    source_id: str
    scope_id: str | None
    kind: str
    pinned_version_id: str | None = None


@dataclass(frozen=True)
class ResolveBoundSource:
    source_id: str
    scope_id: str
    kind: str
    required_binding: RevisionBinding
    pinned_version_id: str | None = None


@dataclass(frozen=True)
class ResolveAuthority:
    source_id: str
    actor_id: str
    operation: str
    scope_id: str | None = None
