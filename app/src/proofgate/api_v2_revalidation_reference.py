"""Allowlisted projection for a private owner reference, outside HTTP dispatch."""

from typing import Annotated, Literal, Self

from pydantic import AfterValidator, Field, StringConstraints, model_validator

from proofgate_evaluation.pack_decisions import _check_contract
from proofgate_evidence.integrity import EvidenceError, reject_sensitive
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_impact.pack_impact import PackImpactRequest
from proofgate_impact.publication_record import prepare_publication_record
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan, PlannedCheck
from proofgate_revalidation.pack_shadow import (
    PackRevalidationShadow, ReferenceEvaluation, _matches_reference_cut, _publication_fallback_ids,
    _reference_decision_id,
)
from proofgate_resolution.work_unit import WorkCut

from .api_schemas import Digest, Identifier, NonnegativeInteger, PositiveInteger, StrictBody, UtcTimestamp


_MAX_REFERENCE_ACTIONS = 100


def _int64_sequence(value: str) -> str:
    if int(value) >= 2**63:
        raise ValueError("Invalid cutoff sequence")
    return value


# Keep native int64 cuts exact in JavaScript readers.
_Sequence = Annotated[str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,18})$"), AfterValidator(_int64_sequence)]
_CoverageReason = Literal[
    "HISTORICAL_COVERAGE_UNPROVEN", "CURRENT_PLAN_COVERAGE_UNPROVEN",
    "RULE_COVERAGE_COMPARISON_UNBOUND", "RULE_VERSION_CHANGED",
]


class _ReferenceCut(StrictBody):
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: _Sequence


class _ExpectedRuleCoverage(StrictBody):
    coverage_sha256: Digest
    rule_version: PositiveInteger
    cut: _ReferenceCut


class _HistoricalRuleCoverage(_ExpectedRuleCoverage):
    decision_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
    check_id: Digest


class V2PrivateRuleCoverage(StrictBody):
    """Wire shape for documentary evidence already bound by the private projector."""

    status: Literal["STABLE", "CHANGED", "INCOMPLETE"]
    historical: _HistoricalRuleCoverage | None
    expected_current: _ExpectedRuleCoverage | None
    reasons: Annotated[list[_CoverageReason], Field(max_length=3)]

    @model_validator(mode="after")
    def _consistent_claim(self) -> Self:
        historical, current = self.historical, self.expected_current
        if historical is not None and current is not None:
            if (utc_time(historical.cut.effective_at) > utc_time(current.cut.effective_at)
                    or int(historical.cut.knowledge_cutoff_sequence) > int(current.cut.knowledge_cutoff_sequence)):
                raise ValueError("Historical coverage is outside the comparison cut")
        if self.status == "INCOMPLETE":
            if not self.reasons:
                raise ValueError("Incomplete coverage requires a reason")
            return self
        if historical is None or current is None:
            raise ValueError("Coverage comparison requires both witnesses")
        stable = (historical.coverage_sha256, historical.rule_version) == (
            current.coverage_sha256, current.rule_version,
        )
        reasons = ["RULE_VERSION_CHANGED"] if historical.rule_version != current.rule_version else []
        if (self.status == "STABLE") != stable or self.reasons != reasons:
            raise ValueError("Coverage comparison contradicts the witnesses")
        return self


class V2RevalidationReference(StrictBody):
    kind: Literal["REVALIDATION_REFERENCE"] = "REVALIDATION_REFERENCE"
    change_id: Identifier
    session_id: Identifier
    scope_id: Identifier
    pack_id: Identifier
    effective_at: UtcTimestamp
    knowledge_cutoff_sequence: _Sequence
    status: Literal["REVIEW_REQUIRED", "FULL_FALLBACK_REFERENCE_INCOMPLETE", "FULL_FALLBACK_REFERENCE_PREPARED"]
    impact_coverage: Literal["INCOMPLETE"] = "INCOMPLETE"
    reference_action_count: Annotated[NonnegativeInteger, Field(le=_MAX_REFERENCE_ACTIONS)]
    reference_check_count: NonnegativeInteger
    reference_predicate_calls: NonnegativeInteger | None = None

    @model_validator(mode="after")
    def _consistent_predicate_calls(self) -> Self:
        calls = self.reference_predicate_calls
        if calls is not None and (self.status == "REVIEW_REQUIRED" or calls > self.reference_check_count):
            raise ValueError("Predicate calls require a completed reference")
        return self


def _counts(shadow, context, request):
    if shadow.mode == "REVIEW_REQUIRED":
        return (0, 0) if not (shadow.reference or shadow.fallback_review_ids or shadow.recomputed_check_ids) else None
    impact = shadow.impact
    if (len(shadow.reference) > _MAX_REFERENCE_ACTIONS
            or shadow.publication_record_sha256 != prepare_publication_record(impact).sha256):
        return None
    census = {row.action_id: row for row in impact.publication_census}
    observed = []
    recomputed = []
    scope = (context.workspace_id, context.session_id, request.scope_id, request.pack_id)
    for item in shadow.reference:
        if type(item) is not ReferenceEvaluation:
            return None
        prepared = item.prepared
        action, plan = prepared.action, prepared.plan
        cut = request.expected_cut
        row = census.get(action.action_id)
        if (row is None or row.action_coordinates() != (
                action.action_id, action.revision_id, action.action_revision, action.payload_hash, action.state,
        )):
            return None
        if ((action.workspace_id, action.session_id, action.scope_id, action.pack_id) != scope
                or (plan.workspace_id, plan.session_id, plan.scope_id, plan.pack_id) != scope
                or prepared.cut != cut or type(prepared.cut.recorded_sequence) is not int
                or type(plan.knowledge_cutoff_sequence) is not int
                or WorkCut(utc_time(plan.effective_at), plan.knowledge_cutoff_sequence) != cut):
            return None
        root_id = _reference_decision_id(context, request, action, plan, cut)
        expected = item.expected_coverage
        evidence_cut = EvidenceCut(*scope[:3], plan.effective_at, cut.recorded_sequence)
        if (type(expected) is not PackCoveragePlan
                or expected.decision != Ref("Decision", root_id) or type(expected.cut) is not EvidenceCut
                or expected.cut != evidence_cut or type(expected.cut.knowledge_cutoff_sequence) is not int
                or type(expected.action_revision) is not int or type(expected.pack_version) is not int
                or type(expected.checks) is not tuple
                or any(type(row) is not PlannedCheck or type(row.rule_version) is not int for row in expected.checks)):
            return None
        ids = _check_contract(prepared, expected, root_id)
        if len(ids) != len(expected.checks):
            return None
        observed.append(action.action_id)
        recomputed.extend(ids[row.rule_id, row.rule_version] for row in expected.checks)

    if tuple(observed) != shadow.fallback_review_ids or tuple(recomputed) != shadow.recomputed_check_ids:
        return None
    if tuple(observed) != _publication_fallback_ids(impact, request):
        return None
    expected_mode = ("FULL_FALLBACK_REFERENCE_PREPARED"
                     if all(item.expected_coverage.complete for item in shadow.reference)
                     else "FULL_FALLBACK_REFERENCE_INCOMPLETE")
    if shadow.mode != expected_mode:
        return None
    return len(observed), len(recomputed)


def project_v2_revalidation_reference(shadow, request, context):
    """Project a same-call observation supplied inside the trusted owner boundary."""
    if (type(shadow) is not PackRevalidationShadow or type(request) is not PackImpactRequest
            or request.change_kind != "SOURCE_PUBLICATION"):
        return None
    impact = shadow.impact
    if not _matches_reference_cut(impact, request, context):
        return None
    if (impact.complete or impact.coverage_status != "INCOMPLETE" or impact.independent_ids
            or shadow.reused_check_ids or shadow.candidate_ids or shadow.independent_to_compare_ids):
        return None
    try:
        counts = _counts(shadow, context, request)
        if counts is None:
            return None
        projection = V2RevalidationReference(
            change_id=impact.change_id, session_id=context.session_id, scope_id=request.scope_id,
            pack_id=request.pack_id, effective_at=impact.effective_at,
            knowledge_cutoff_sequence=str(impact.cutoff), status=shadow.mode,
            reference_action_count=counts[0], reference_check_count=counts[1],
            reference_predicate_calls=shadow.predicate_calls,
        )
        reject_sensitive(projection.model_dump_json().encode("utf-8"))
    except (AttributeError, EvidenceError, KeyError, TypeError, ValueError):
        return None
    return projection
