"""Typed input and audit records for dependency-based impact."""
from dataclasses import dataclass

from proofgate_graph.history import Ref
from proofgate_provenance.routes import RouteEdge


@dataclass(frozen=True)
class AssessImpact:
    change_id: str


@dataclass(frozen=True)
class ReadImpact:
    change_id: str


@dataclass(frozen=True)
class ImpactPath:
    path_id: str
    action_id: str
    cause: str
    origin: Ref
    edges: tuple[RouteEdge, ...]


@dataclass(frozen=True)
class ImpactReport:
    change_id: str
    session_id: str
    evaluated_at: str
    recorded_sequence: int
    coverage_status: str
    candidate_action_ids: tuple[str, ...] = ()
    uncertain_action_ids: tuple[str, ...] = ()
    independent_action_ids: tuple[str, ...] = ()
    terminal_observation_ids: tuple[str, ...] = ()
    path_records: tuple[ImpactPath, ...] = ()
    affected_scope_revisions: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    analyzed_action_ids: tuple[str, ...] = ()
    report_id: str | None = None
    report_recorded_sequence: int | None = None
    durable: bool = False

    @property
    def paths(self):
        return self.path_records
