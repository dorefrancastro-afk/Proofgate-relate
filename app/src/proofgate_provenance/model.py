"""Typed tool and coverage contracts for the private Relate worker."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.history import Ref

if TYPE_CHECKING:
    from .routes import RouteEdge


@dataclass(frozen=True)
class CaptureToolRead:
    read_id: str
    run_id: str
    tool_name: str
    source_id: str
    scope_id: str | None = None
    pinned_version_id: str | None = None


@dataclass(frozen=True)
class ToolReadCapture:
    read_id: str
    run_id: str
    tool_name: str
    session_id: str
    requested_refs: tuple[Ref, ...]
    returned_source_version_ids: tuple[str, ...]
    observed_at: str
    outcome: str
    durable: bool
    reasons: tuple[str, ...] = ()
    returned_versions: tuple[SourceVersionRecord, ...] = ()


@dataclass(frozen=True)
class InstrumentCheck:
    action_id: str
    action_revision: int
    payload_hash: str
    check_id: str
    rule_id: str
    rule_revision: str
    evaluator_version: str
    outcome: str
    observed_inputs: tuple[Ref, ...]
    observed_value: object = None
    required_value: object = None


@dataclass(frozen=True)
class AssessCoverage:
    action_id: str
    action_revision: int
    payload_hash: str
    check_ids: tuple[str, ...]


@dataclass(frozen=True)
class InputSpec:
    selector: str
    value: str | Ref


@dataclass(frozen=True)
class RequiredInputContract:
    rule_id: str
    rule_revision: str
    evaluator_version: str
    inputs: tuple[InputSpec, ...]


@dataclass(frozen=True)
class CoveragePlan:
    action_id: str
    action_revision: int
    payload_hash: str
    session_id: str
    effective_at: str | None
    knowledge_cutoff_sequence: int | None
    scope_revisions: tuple[str, ...]
    roots: tuple[Ref, ...]
    expected_edges: tuple[RouteEdge, ...]
    decision_id: str | None = None
    limitations: tuple[str, ...] = ()
    rule_versions: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class CoverageReport:
    action_id: str
    action_revision: int
    payload_hash: str
    session_id: str
    effective_at: str | None
    knowledge_cutoff_sequence: int | None
    scope_revisions: tuple[str, ...]
    expected_edges: tuple[RouteEdge, ...]
    observed_edges: tuple[RouteEdge, ...]
    missing_edges: tuple[RouteEdge, ...]
    mismatched_refs: tuple[RouteEdge, ...]
    validated_paths: tuple[tuple[RouteEdge, ...], ...]
    limitations: tuple[str, ...]
    complete: bool
    checker_version: str = "proofgate.coverage.v1"
    rule_versions: tuple[tuple[str, str, str], ...] = ()
    durable: bool = False

    @property
    def coverage_status(self) -> str:
        return "COMPLETE" if self.complete else "INCOMPLETE"

    @property
    def outcome(self) -> str:
        return "EVIDENCE_COMPLETE" if self.complete else "UNKNOWN"
