"""Closed v2 revalidation assembly for an owner-held read snapshot."""

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from time import monotonic
from typing import Literal

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.declarative import ApprovalTarget
from proofgate_evaluation.pack_decisions import _EVALUATOR, _json, pack_check_ids
from proofgate_evaluation.pack_preparation import PreparedPackEvaluation, prepare_pack_evaluation
from proofgate_evaluation.pack_rule_coverage import VerifyRuleCoverage, _rule_coverage_for_plan
from proofgate_evaluation.pack_temporal_evidence import OriginalValidityBound
from proofgate_evaluation.pack_witness import OriginalCheckAnchor
from proofgate_evidence.integrity import EvidenceError
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex, _text
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_impact.pack_impact import (
    PackImpactLimits, PackImpactReport, PackImpactRequest, _QueryPhases, _READ_ERRORS, _ReadBudget,
    _SnapshotEvidenceReader, _query_phase, _require, assess_pack_impact,
)
from proofgate_impact.publication_record import PublicationCensusRow, prepare_publication_record
from proofgate_packs.catalog import CompileCatalogPlan, _resolve_catalog, _stored_pack
from proofgate_proposals.operations import _identity, _require_open_action
from proofgate_proposals.pack_actions import _canonical_body, read_action
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan, build_pack_coverage_plan
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.work_unit import WorkCut

from .pack_coverage_comparison import RuleCoverageComparison, _compare_rule_coverage
from .pack_original_verify import PriorVerifyObservation, _inspect_prior_verify, _native_grant_digests
from .pack_planning import RuleRevalidationPlan, prepare_rule_revalidation
from .pack_selective import corroborated_checks
from .pack_semantics import VersionWitness, _cut


_PUBLICATION_FALLBACK_GAPS = frozenset({
    "SOURCE_PUBLICATION_INVERSE_UNPROVEN", "SOURCE_PUBLICATION_INDEPENDENCE_UNPROVEN",
})
_PUBLICATION_FALLBACK_SUPPORTED_GAPS = _PUBLICATION_FALLBACK_GAPS | {
    "PUBLICATION_ACTION_VERSION_UNPROVEN", "PUBLICATION_DOCUMENTARY_SELECTOR_UNSUPPORTED",
    "PUBLICATION_PRIOR_VERIFY_INCOMPLETE",
}


@dataclass(frozen=True)
class OriginalInputValidityReview:
    rule_id: str
    rule_version: int
    status: Literal["INCOMPLETE", "BEFORE_OBSERVED_BOUND", "RECHECK_DUE"]
    original: OriginalValidityBound | None = None


@dataclass(frozen=True)
class ReferenceEvaluation:
    prepared: PreparedPackEvaluation
    expected_coverage: PackCoveragePlan
    prior_verify: PriorVerifyObservation
    rule_schedule: RuleRevalidationPlan
    coverage_comparison: tuple[RuleCoverageComparison, ...]
    validity_reviews: tuple[OriginalInputValidityReview, ...] = ()
    current_rule_coverage: VerifyRuleCoverage | None = None


@dataclass(frozen=True)
class PackRevalidationShadow:
    impact: PackImpactReport
    mode: str
    reference: tuple[ReferenceEvaluation, ...] = ()
    candidate_ids: tuple[str, ...] = ()
    independent_to_compare_ids: tuple[str, ...] = ()
    terminal_ids: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    recomputed_check_ids: tuple[str, ...] = ()
    reused_check_ids: tuple[str, ...] = ()
    native_queries: int = 0
    fallback_review_ids: tuple[str, ...] = ()
    publication_record_sha256: str | None = None
    queries_by_phase: tuple[tuple[str, int], ...] = ()
    reused_event_projections: int = 0

    @property
    def predicate_calls(self) -> int | None:
        """Aggregate actual invocations in a completed arm."""
        if self.mode not in (
            "FULL_REFERENCE_PREPARED", "FULL_REFERENCE_INCOMPLETE",
            "FULL_FALLBACK_REFERENCE_PREPARED", "FULL_FALLBACK_REFERENCE_INCOMPLETE",
            "SELECTIVE_SHADOW_PREPARED", "SELECTIVE_SHADOW_INCOMPLETE",
        ) or (self.mode.startswith("FULL_") and self.reused_check_ids):
            return None
        count = 0
        for item in self.reference:
            measured = item.prepared.predicate_calls
            if type(measured) is not int or not 0 <= measured <= len(item.prepared.evaluation.checks):
                return None
            count += measured
        return count


class _ShadowReadBudget(_ReadBudget):
    read_failed = False

    def _execute(self, statement, parameters=None):
        try:
            return super()._execute(statement, parameters)
        except CommandRejected:
            raise
        except _READ_ERRORS:
            # A historical projector may turn a failed query into a partial
            # observation. The shadow still owes an explicit abstention.
            self.read_failed = True
            raise


def _validity_review(rule, candidates, prior, cut):
    missing = OriginalInputValidityReview(rule.rule_id, rule.version, "INCOMPLETE")
    coverage = prior.rule_coverage
    if (len(candidates) != 1 or prior.status != "MATCHED_INCOMPLETE" or prior.temporal_status != "MATCHED"
            or type(prior.cut) is not WorkCut or coverage is None or coverage.reason is not None):
        return missing
    (bound,) = candidates
    anchor, source = bound.anchor, bound.source
    if (bound.status != "OBSERVED_INPUT_BOUND" or bound.reason is not None or bound.rule_sha256 != rule.rule_sha256
            or type(anchor) is not OriginalCheckAnchor or anchor.cut != coverage.cut
            or anchor.decision != Ref("Decision", prior.decision_id) or type(anchor.check) is not Ref
            or anchor.check.label != "CheckResult" or prior.check_ids.count(anchor.check.id) != 1
            or type(source) is not VersionWitness or type(source.reference) is not Ref
            or source.reference.label != "SourceVersion"):
        return missing
    observed = [item for item in coverage.rules if (item.rule_id, item.rule_version) == (rule.rule_id, rule.version)]
    if len(observed) != 1 or observed[0].check_id != anchor.check.id or observed[0].coverage_sha256 is None:
        return missing

    try:
        original_at, original_sequence = _cut(anchor.cut)
        current_at, current_sequence = _cut(cut)
        _hex(anchor.row_sha256, 64)
        _hex(observed[0].coverage_sha256, 64)
        _hex(source.sha256, 64)
        _text(source.reference.id)
        boundary = utc_time(bound.valid_until)
    except ValueError:
        return missing
    if ((anchor.cut.workspace_id, anchor.cut.session_id, anchor.cut.scope_id)
            != (cut.workspace_id, cut.session_id, cut.scope_id)
            or (original_at, original_sequence) != (prior.cut.effective_at, prior.cut.recorded_sequence)
            or current_at < original_at or current_sequence < original_sequence or boundary <= original_at):
        return missing
    status = "RECHECK_DUE" if current_at >= boundary else "BEFORE_OBSERVED_BOUND"
    return OriginalInputValidityReview(rule.rule_id, rule.version, status, bound)


def _schedule_validity(plan, schedule, prior):
    by_rule = defaultdict(list)
    for item in prior.validity_bounds:
        if type(item) is OriginalValidityBound and type(item.rule_version) is int:
            by_rule[item.rule_id, item.rule_version].append(item)
    reviews = tuple(
        _validity_review(rule, by_rule[rule.rule_id, rule.version], prior, schedule.cut)
        for rule in plan.rules if rule.operator == ("valid_at", 1)
    )
    expired = {(review.rule_id, review.rule_version) for review in reviews if review.status == "RECHECK_DUE"}
    if expired:
        # Keep a blocking prerequisite as the primary reason, with expiry
        # available in the separate historical review.
        schedule = replace(schedule, steps=tuple(
            replace(step, reason="ORIGINAL_VALID_AT_EXPIRED")
            if step.rule in expired and step.reason == "PROOF_MISSING" else step
            for step in schedule.steps
        ))
    return schedule, reviews


def _reference_decision_id(context, request, action, plan, cut):
    # The synthetic root names only a potential reference. It is never written.
    return _identity(
        "pack-revalidation-shadow", context.workspace_id, context.session_id, request.change_id,
        action.action_id, action.revision_id, plan.effective_at, cut.recorded_sequence,
    )


def _reference_check_plan(context, request, action, plan, cut):
    root_id = _reference_decision_id(context, request, action, plan, cut)
    return root_id, pack_check_ids(plan, root_id)


def _reference(catalog, reader, anchors, context, cut, request, action_id, limits, verify_authority, *,
               census_row: PublicationCensusRow | None = None, selective=False):
    with _query_phase(catalog, "census"):
        action = read_action(catalog, action_id, request.scope_id)
    _require(action is not None and action.pack_id == request.pack_id, "ACTION_CONTEXT_MISMATCH")
    if census_row is not None:
        _require(census_row.action_coordinates() == (
            action.action_id, action.revision_id, action.action_revision, action.payload_hash, action.state,
        ), "PUBLICATION_CENSUS_MISMATCH")
    with _query_phase(catalog, "census"):
        _require_open_action(reader.history, {"action_id": action.action_id, "state": action.state})
    fields = _canonical_body(action)
    command = CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, fields.get("environment"))
    with _query_phase(catalog, "resolution"):
        plan = _resolve_catalog(catalog, command, cut, reader, anchors)
    evidence_cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id,
                               plan.effective_at, cut.recorded_sequence)
    with _query_phase(catalog, "historical"):
        prior = _inspect_prior_verify(catalog, reader, action, cut, anchors, limits)
    if census_row is not None:
        _require(prior.decision_id == census_row.decision_id, "PUBLICATION_CENSUS_MISMATCH")
    with _query_phase(catalog, "resolution"):
        pack = _stored_pack(catalog, {"pack_id": plan.pack_id, "version": plan.pack_version, "digest": plan.pack_digest})
    target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
    # An original record can corroborate its bytes. It still supplies no
    # semantic horizon or current coverage proof to the reuse planner.
    schedule = prepare_rule_revalidation(pack, plan, target, cut=evidence_cut, evaluator_version=_EVALUATOR,
                                         evidence={})
    _require(schedule.status == "PREPARED" and all(step.status == "RECOMPUTE" for step in schedule.steps),
             "FRESH_RULE_SCHEDULE_UNPROVEN")
    schedule, validity = _schedule_validity(plan, schedule, prior)
    root_id, checks = _reference_check_plan(context, request, action, plan, cut)

    def coverage(evidence, approvals, grants, requests, links):
        expected = build_pack_coverage_plan(
            action, plan, root_id, checks, evidence=evidence, evidence_cut=evidence_cut,
            approvals=approvals, approval_grants=dict(grants), selector_links=tuple(links),
            evidence_requests=tuple(requests),
        )
        with _query_phase(catalog, "coverage_comparison"):
            current = _rule_coverage_for_plan(catalog, action, plan, evidence, expected,
                                              verify_authority=verify_authority, strict_reads=True)
        return expected, current

    observed_coverage = None

    def reuse(evidence, approvals, grants, requests, links):
        nonlocal observed_coverage
        observed_coverage = coverage(evidence, approvals, grants, requests, links)
        expected, current = observed_coverage
        return corroborated_checks(plan, context.principal_id, cut, expected, prior, current)

    options = {"_check_cache": reuse} if selective else {}
    if isinstance(reader, _SnapshotEvidenceReader):
        options["_reader"] = reader
    with _query_phase(catalog, "resolution"):
        prepared = prepare_pack_evaluation(catalog, action, plan, cut, anchors, **options)
    expected, current = observed_coverage or coverage(
        dict(prepared.evidence), prepared.approval_snapshot, prepared.approval_grants,
        prepared.evidence_requests, prepared.selector_links,
    )
    observed_keys = tuple((item.rule_id, item.version) for item in prepared.evaluation.checks)
    _require(observed_keys == tuple(step.rule for step in schedule.steps)
             and len(observed_keys) == len(checks) and set(observed_keys) == set(checks),
             "REFERENCE_CHECK_SET_UNPROVEN")
    compared = _compare_rule_coverage(expected, prior.rule_coverage, current)
    reference = ReferenceEvaluation(prepared, expected, prior, schedule, compared, validity,
                                    current_rule_coverage=current)
    return reference, tuple(checks[key] for key in observed_keys)


def _matches_reference_cut(impact, request, context, *, operation="ASSESS_IMPACT"):
    """Correlate the native report with the same already admitted read."""
    if (type(impact) is not PackImpactReport or type(request) is not PackImpactRequest
            or type(context) is not TrustedContext or context.operation != operation
            or type(request.scope_id) is not str or type(context.scopes) is not frozenset
            or context.scopes != frozenset({request.scope_id})
            or type(request.expected_cut) is not WorkCut
            or type(impact.cutoff) is not int or not 0 <= impact.cutoff < 2**63
            or type(request.expected_cut.recorded_sequence) is not int):
        return False
    try:
        _text(context.principal_id)
        return ((impact.workspace_id, impact.session_id, impact.scopes, impact.change_id, impact.pack_id)
                == (context.workspace_id, context.session_id, (request.scope_id,), request.change_id, request.pack_id)
                and WorkCut(utc_time(impact.effective_at), impact.cutoff) == request.expected_cut)
    except ValueError:
        return False


def _exact_census(impact, request, *groups):
    if (type(impact.action_count) is not int or not 0 <= impact.action_count < 2**63
            or any(type(group) is not tuple or len(group) > impact.action_count for group in groups)):
        return False
    if request.expected_watermark is not None and request.expected_watermark != impact.universe_digest:
        return False
    try:
        _hex(impact.universe_digest, 64)
        identities = tuple(identity for group in groups for identity in group)
        for identity in identities:
            _text(identity)
    except ValueError:
        return False
    return len(identities) == len(set(identities)) == impact.action_count


def _complete_reference_ids(impact, request):
    if (impact.complete is not True or impact.coverage_status != "COMPLETE"
            or impact.limitations != () or impact.uncertain_ids != ()):
        return None
    if request.change_kind == "CATALOG_PUBLICATION":
        candidates = impact.catalog_candidates
    elif request.change_kind == "SOURCE_REVOCATION":
        candidates = impact.native_source_candidates
    elif request.change_kind == "SOURCE_PUBLICATION" and impact.publication_inverse_checked:
        candidates = impact.native_source_candidates
    else:
        return None
    independent = impact.independent_ids
    if (not _exact_census(impact, request, candidates, independent, impact.terminal_ids)
            or impact.full_candidates != tuple(sorted(candidates))):
        return None
    return candidates, independent


def _publication_fallback_ids(impact, request):
    # Missing selector or historical coverage leaves impact uncertain. A
    # corroborated scoped census still permits fresh review of every pending
    # action, with neither independence nor reuse claimed.
    limitations = impact.limitations
    if (request.change_kind != "SOURCE_PUBLICATION" or impact.complete is not False
            or impact.coverage_status != "INCOMPLETE" or type(limitations) is not tuple
            or any(type(code) is not str for code in limitations)
            or impact.independent_ids != ()
            or not _exact_census(impact, request, impact.native_source_candidates,
                                 impact.uncertain_ids, impact.terminal_ids)):
        return None
    gaps = set(limitations)
    if len(gaps) != len(limitations) or not _PUBLICATION_FALLBACK_GAPS <= gaps <= _PUBLICATION_FALLBACK_SUPPORTED_GAPS:
        return None
    try:
        _text(impact.source_version_id)
        _hex(impact.publication_digest, 64)
    except ValueError:
        return None
    expected_target = RouteEdge(
        Ref("ChangeEvent", request.change_id), "TARGETS", Ref("SourceVersion", impact.source_version_id),
    )
    if impact.publication_target_path != (expected_target,):
        return None
    return tuple(sorted((*impact.native_source_candidates, *impact.uncertain_ids)))


def prepare_pack_revalidation_shadow(catalog, request, context, *, anchors, clock, verify_sources,
                                     limits=PackImpactLimits(), _selective=False):
    """Build a same-cut exhaustive reference beside v2 impact in bounded reads.

    The owner must already have admitted ASSESS_IMPACT. A separate current
    VERIFY grant is required before preparing checks. Both arms remain read-only.
    """
    phases = _QueryPhases()
    result = _prepare_shadow(catalog, request, context, anchors, clock, verify_sources, limits, _selective, phases)
    return replace(result, queries_by_phase=tuple(sorted(phases.native.items())))


def _prepare_shadow(catalog, request, context, anchors, clock, verify_sources, limits, selective, phases):
    started = monotonic()
    impact = assess_pack_impact(catalog, request, context, anchors=anchors, clock=clock, limits=limits,
                                _phases=phases)
    return _evaluate_reference(catalog, request, context, impact, anchors, verify_sources, limits, selective,
                               phases, started)


def _evaluate_reference(catalog, request, context, impact, anchors, verify_sources, limits, selective,
                        phases, started, *, transition_cut=None, corroboration_queries=None):
    queries = impact.native_queries if corroboration_queries is None else corroboration_queries
    base = PackRevalidationShadow(impact, "REVIEW_REQUIRED", terminal_ids=impact.terminal_ids,
                                  native_queries=queries)
    # Until the cross-scope batch authority contract exists, only the exact
    # scope bound to the request may participate.
    if impact.scopes != (request.scope_id,):
        return replace(base, limitations=("BATCH_SCOPE_UNPROVEN",))
    transitioned = transition_cut is not None
    if not _matches_reference_cut(impact, request, context,
                                  operation="REVALIDATE_IMPACT" if transitioned else "ASSESS_IMPACT"):
        return replace(base, limitations=tuple(sorted({*impact.limitations, "BATCH_CONTEXT_UNPROVEN"})))
    fallback_ids = None
    census_rows = None
    if impact.complete:
        partition = _complete_reference_ids(impact, request)
        if partition is None:
            return replace(base, limitations=("BATCH_UNIVERSE_UNPROVEN",))
        candidates, independent = partition
        ids = (*candidates, *independent)
    else:
        fallback_ids = _publication_fallback_ids(impact, request)
        if fallback_ids is None:
            return replace(base, limitations=tuple(sorted({*impact.limitations, "FULL_FALLBACK_REQUIRED"})))
        candidates, independent, ids = (), (), fallback_ids
    if request.change_kind == "SOURCE_PUBLICATION":
        try:
            record = prepare_publication_record(impact)
        except EvidenceError as error:
            return replace(base, limitations=tuple(sorted({*impact.limitations, error.code})))
        census_rows = {row.action_id: row for row in impact.publication_census}
        base = replace(base, publication_record_sha256=record.sha256)

    time_left = limits.seconds - (monotonic() - started)
    queries_left = limits.max_queries - queries
    if time_left <= 0 or queries_left <= 0:
        return replace(base, limitations=("REVALIDATION_BUDGET_EXHAUSTED",))
    budget = _ShadowReadBudget(catalog._store, replace(limits, seconds=time_left, max_queries=queries_left),
                               phases=phases, prewrite=transitioned)
    if impact.publication_source_kind == "POLICY":
        budget.reuse_snapshot_reads()
    view = VersionedCatalog(budget, context.workspace_id)
    analyzed = WorkCut(utc_time(impact.effective_at), impact.cutoff)
    cut = transition_cut if transitioned else analyzed
    expected_sequence = analyzed.recorded_sequence + 1 if transitioned else analyzed.recorded_sequence
    reader = _SnapshotEvidenceReader(budget, cut, writable=transitioned)
    evaluations, recomputed, reused = [], [], []
    try:
        _require(analyzed == request.expected_cut and reader.cutoff() == cut.recorded_sequence
                 and cut.effective_at == analyzed.effective_at
                 and cut.recorded_sequence == expected_sequence, "STALE_REVALIDATION_CUT")
        _require(isinstance(verify_sources, Mapping), "VERIFY_AUTHORITY_MISSING")
        grant_source = verify_sources.get((context.principal_id, request.scope_id))
        _require(grant_source is not None, "VERIFY_AUTHORITY_MISSING")
        with _query_phase(view, "authority"):
            authority_ids = _grant(reader, grant_source, context.principal_id, "VERIFY", request.scope_id,
                                   cut.effective_at, cut.recorded_sequence, anchors)
            authority_refs = tuple(Ref("SourceVersion", identity) for identity in authority_ids)
            verify_authority = _native_grant_digests(view, authority_refs, request.scope_id) if ids else ()
        for action_id in sorted(ids):
            census_row = census_rows[action_id] if census_rows is not None else None
            observation, check_ids = _reference(view, reader, anchors, context, cut, request, action_id,
                                                limits, verify_authority, census_row=census_row,
                                                selective=selective and impact.complete)
            evaluations.append(observation)
            reused_rules = frozenset(observation.prepared.reused_rules)
            for check_id, result in zip(check_ids, observation.prepared.evaluation.checks, strict=True):
                (reused if (result.rule_id, result.version) in reused_rules else recomputed).append(check_id)
        _require(reader.cutoff() == cut.recorded_sequence, "STALE_REVALIDATION_CUT")
        _require(not budget.denied, "QUERY_BUDGET_EXHAUSTED")
        _require(not budget.read_failed, "REVALIDATION_SHADOW_READ_ERROR")
        budget._check_time()
    except CommandRejected as error:
        code = ("QUERY_BUDGET_EXHAUSTED" if budget.denied else
                "REVALIDATION_SHADOW_READ_ERROR" if budget.read_failed else error.code)
        return replace(base, limitations=(code,), native_queries=queries + budget.dispatched)
    except TimeoutError:
        return replace(base, limitations=("REVALIDATION_SHADOW_TIMEOUT",),
                       native_queries=queries + budget.dispatched)
    except _READ_ERRORS:
        return replace(base, limitations=("REVALIDATION_SHADOW_READ_ERROR",),
                       native_queries=queries + budget.dispatched)

    selective_run = selective and impact.complete
    gaps = {"SELECTIVE_SHADOW_ONLY" if selective_run else "SELECTIVE_REUSE_NOT_ACTIVATED", *impact.limitations}
    prefix = ("SELECTIVE_SHADOW" if selective_run else
              "FULL_FALLBACK_REFERENCE" if fallback_ids is not None else "FULL_REFERENCE")
    if any(not item.expected_coverage.complete for item in evaluations):
        gaps.add("REFERENCE_EVIDENCE_INCOMPLETE")
        mode = f"{prefix}_INCOMPLETE"
    else:
        mode = f"{prefix}_PREPARED"
    return replace(base, mode=mode, reference=tuple(evaluations),
                   candidate_ids=candidates, independent_to_compare_ids=independent,
                   limitations=tuple(sorted(gaps)), recomputed_check_ids=tuple(recomputed),
                   reused_check_ids=tuple(reused),
                   native_queries=queries + budget.dispatched,
                   fallback_review_ids=fallback_ids or (), reused_event_projections=reader.reused_event_projections)


@dataclass(frozen=True)
class PackRevalidationComparison:
    status: Literal["MATCH", "DIVERGENCE", "REVIEW_REQUIRED"]
    exhaustive: PackRevalidationShadow
    selective: PackRevalidationShadow
    exhaustive_ms: float
    selective_ms: float
    discrepancies: tuple[str, ...] | None


def compare_pack_revalidation(catalog, request, context, *, anchors, clock, verify_sources, limits=PackImpactLimits()):
    """Run the independent exhaustive arm and selective arm in one owner transaction."""
    instant = clock()
    options = dict(anchors=anchors, clock=lambda: instant, verify_sources=verify_sources, limits=limits)
    return _compare_arms(lambda selective: prepare_pack_revalidation_shadow(
        catalog, request, context, _selective=selective, **options,
    ))


def _compare_arms(evaluate):
    start = monotonic()
    full = evaluate(False)
    split = monotonic()
    selective = evaluate(True)
    end = monotonic()
    discrepancies = None
    status = "REVIEW_REQUIRED"
    if full.reference and selective.reference and full.impact == selective.impact:
        full_rows = {item.prepared.action.action_id: item for item in full.reference}
        selected_rows = {item.prepared.action.action_id: item for item in selective.reference}
        differences = full_rows.keys() ^ selected_rows.keys()
        for identity in full_rows.keys() & selected_rows.keys():
            baseline, candidate = full_rows[identity], selected_rows[identity]
            if ((_json(asdict(baseline.prepared.evaluation)), baseline.expected_coverage, baseline.prepared.cut)
                    != (_json(asdict(candidate.prepared.evaluation)), candidate.expected_coverage, candidate.prepared.cut)):
                differences.add(identity)
        discrepancies = tuple(sorted(differences))
        status = "DIVERGENCE" if discrepancies else "MATCH"
    return PackRevalidationComparison(status, full, selective, (split - start) * 1000,
                                      (end - split) * 1000, discrepancies)
