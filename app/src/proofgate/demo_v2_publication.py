"""Project the documentary fixture's publication and same-call private reference."""

from dataclasses import asdict, replace

from proofgate_evaluation.declarative import ApprovalTarget
from proofgate_evaluation.pack_rule_coverage import RuleCoverageDigest, VerifyRuleCoverage
from proofgate_evaluation.pack_temporal_evidence import OriginalValidityBound, _source_types
from proofgate_evaluation.pack_witness import OriginalCheckAnchor
from proofgate_evidence.integrity import EvidenceError, identifier, reject_sensitive
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex
from proofgate_graph.validation import utc_time
from proofgate_provenance.pack_contract import EvidenceCut, SelectorDependency
from proofgate_provenance.routes import RouteEdge
from proofgate_revalidation.pack_coverage_comparison import RuleCoverageComparison, _compare_rule_coverage
from proofgate_revalidation.pack_original_verify import (
    PriorSelectorChainReview, PriorSelectorRoutes, PriorSelectorRuleBinding, PriorVerifyObservation,
)
from proofgate_revalidation.pack_semantics import VersionWitness, _cut
from proofgate_revalidation.pack_shadow import OriginalInputValidityReview, _validity_review
from proofgate_resolution.work_unit import WorkCut

from .api_v2_revalidation_reference import V2PrivateRuleCoverage, project_v2_revalidation_reference
from .demo_v2 import DocumentScenario, _ACTION, _PACK, _SCOPE, _canonical


_MAX_SELECTOR_REPORT_ITEMS = 128


def _withheld(*reasons):
    return {
        "kind": "DOCUMENT_PUBLICATION_REFERENCE", "evidence_origin": "fictional_fixture",
        "status": "REVIEW_REQUIRED", "cut": None, "publication": None, "reference": None, "actions": [],
        "abstentions": sorted(set(reasons)), "execution": "NOT_EVALUATED",
    }


def _publication_binding(receipt, impact, request, review):
    edge = RouteEdge(Ref("ChangeEvent", request.change_id), "TARGETS", Ref("SourceVersion", review.source_version_id))
    if (impact.publication_target_path != (edge,) or len(impact.authority_ids) != 1
            or not identifier(impact.authority_ids[0])
            or (impact.source_version_id, impact.publication_digest) != (review.source_version_id, review.content_hash)):
        return None
    event, requested = receipt["observed"], receipt["requested"]
    if (type(event["recorded_sequence"]) is not int
            or (event["event_id"], event["event_type"], event["effective_at"], event["recorded_sequence"])
            != (impact.change_id, "PUBLISH_SOURCE", impact.effective_at, impact.cutoff)
            or (requested["source_id"], requested["source_version_id"], requested["source_sha256"], requested["origin"])
            != (review.source_id, review.source_version_id, review.content_hash, review.origin)):
        return None
    return {
        "event_id": impact.change_id, "event_type": "PUBLISH_SOURCE",
        "source_version_id": impact.source_version_id, "source_sha256": impact.publication_digest,
        "native_target": asdict(edge), "authority_version_ids": list(impact.authority_ids),
    }


def _historical_verify(prior):
    cut = prior.cut
    return {
        "status": prior.status, "decision_id": prior.decision_id,
        "cut": None if cut is None else {
            "effective_at": cut.effective_at.isoformat().replace("+00:00", "Z"),
            "knowledge_cutoff_sequence": str(cut.recorded_sequence),
        },
        "temporal_evidence_status": prior.temporal_status,
        "rechecks": [
            {"rule_id": item.rule_id, "rule_version": item.rule_version, "check_id": item.check_id,
             "status": item.status, "recheck_at": item.recheck_at, "reasons": list(item.reasons)}
            for item in prior.temporal_rules
        ],
    }


def _historical_validity(prior, validity_reviews, rule, cut):
    missing = {"status": "INCOMPLETE", "original_verify": None}
    identity = rule.rule_id, rule.version
    reviews = tuple(
        review for review in validity_reviews
        if type(review) is OriginalInputValidityReview and type(review.rule_version) is int
        and (review.rule_id, review.rule_version) == identity
    )
    if len(reviews) != 1:
        return missing
    candidates = tuple(
        bound for bound in prior.validity_bounds
        if type(bound) is OriginalValidityBound and type(bound.rule_version) is int
        and (bound.rule_id, bound.rule_version) == identity
    )
    # Use the same pure binding check as the owner. A report can retain a
    # same-call observation or withhold it, but cannot supply a new one.
    observed = _validity_review(rule, candidates, prior, cut)
    if reviews[0] != observed or observed.original is None:
        return missing
    bound = observed.original
    anchor = bound.anchor
    return {
        "status": observed.status,
        "original_verify": {
            "decision_id": anchor.decision.id, "check_id": anchor.check.id,
            "check_row_sha256": anchor.row_sha256, "rule_sha256": bound.rule_sha256,
            "cut": {"effective_at": anchor.cut.effective_at,
                    "knowledge_cutoff_sequence": str(anchor.cut.knowledge_cutoff_sequence)},
            "source_version_id": bound.source.reference.id, "source_sha256": bound.source.sha256,
            "valid_until_exclusive": bound.valid_until,
        },
    }


def _bound_rule_coverage(coverage, cut, check_ids):
    if (type(coverage) is not VerifyRuleCoverage or coverage.cut != cut or coverage.reason is not None
            or type(coverage.version) is not int or coverage.version != 1 or coverage.reuse_evidence != "INCOMPLETE"
            or type(coverage.rules) is not tuple or not coverage.rules or type(check_ids) is not tuple):
        return None
    try:
        _cut(coverage.cut)
        if (not all(type(row) is RuleCoverageDigest for row in coverage.rules)
                or tuple(row.check_id for row in coverage.rules) != check_ids
                or len(set(check_ids)) != len(check_ids)
                or len({row.rule_id for row in coverage.rules}) != len(check_ids)):
            return None
        for row in coverage.rules:
            if not identifier(row.rule_id) or type(row.rule_version) is not int or not 1 <= row.rule_version < 2**63:
                return None
            _hex(row.check_id, 64)
            if row.coverage_sha256 is not None:
                _hex(row.coverage_sha256, 64)
                if row.reason is not None:
                    return None
    except (TypeError, ValueError):
        return None
    return coverage


def _historical_rule_coverage(prior, cut):
    if prior.status != "MATCHED_INCOMPLETE" or type(prior.cut) is not WorkCut:
        return None
    try:
        _hex(prior.decision_id, 32)
        original_cut = replace(cut, effective_at=prior.cut.effective_at.isoformat().replace("+00:00", "Z"),
                               knowledge_cutoff_sequence=prior.cut.recorded_sequence)
        old_at, old_sequence = _cut(original_cut)
        at, sequence = _cut(cut)
    except (AttributeError, TypeError, ValueError):
        return None
    if old_at > at or old_sequence > sequence:
        return None
    return _bound_rule_coverage(prior.rule_coverage, original_cut, prior.check_ids)


def _historical_selector_chains(prior, rule, plan, cut, historical):
    """Project only the original rule's checked diagnostic, apart from the fresh result."""
    missing = {"status": "INCOMPLETE", "original_verify": None, "chains": []}
    if (historical is None or prior.temporal_status != "MATCHED" or prior.selector_chain_status != "MATCHED"
            or type(prior.selector_chains) is not tuple
            or not all(type(row) is PriorSelectorChainReview for row in prior.selector_chains)):
        return missing
    eligible = frozenset(_source_types(rule))
    candidates = [row for row in prior.selector_chains if row.evidence_type in eligible]
    if not candidates or len({row.evidence_type for row in candidates}) != len(candidates):
        return missing

    original_cut = prior.rule_coverage.cut
    anchor = None
    projected = []
    for chain in candidates:
        if type(chain.rule_bindings) is not tuple:
            return missing
        matches = [binding for binding in chain.rule_bindings if type(binding) is PriorSelectorRuleBinding
                   and binding.rule_id == rule.rule_id and binding.rule_version == rule.version]
        if len(matches) != 1:
            return missing
        (binding,) = matches
        bound = binding.anchor
        if (type(bound) is not OriginalCheckAnchor or bound.cut != original_cut
                or bound.decision != Ref("Decision", historical.decision_id)
                or bound.check != Ref("CheckResult", historical.check_id)
                or type(binding.rule_version) is not int
                or (binding.rule_sha256, binding.coverage_sha256, binding.pack_digest)
                != (rule.rule_sha256, historical.coverage_sha256, plan.pack_digest)
                or (anchor is not None and anchor != bound)
                or not identifier(chain.evidence_type) or chain.reason is not None
                or type(chain.sources) is not tuple or len(chain.sources) < 2):
            return missing
        try:
            _hex(bound.row_sha256, 64)
            references = set()
            for source in chain.sources:
                if (type(source) is not VersionWitness or type(source.reference) is not Ref
                        or source.reference.label != "SourceVersion" or not identifier(source.reference.id)):
                    return missing
                _hex(source.sha256, 64)
                references.add(source.reference)
            deadline = utc_time(chain.recheck_at)
            now, _ = _cut(cut)
        except (TypeError, ValueError):
            return missing
        status = "RECHECK_DUE" if now >= deadline else "BEFORE_OBSERVED_BOUND"
        if (len(references) != len(chain.sources) or deadline <= prior.cut.effective_at
                or chain.status != status):
            return missing
        anchor = bound
        projected.append({"evidence_type": chain.evidence_type, "status": status,
                          "recheck_at_exclusive": chain.recheck_at, "source_count": len(chain.sources)})

    return {
        "status": "OBSERVED",
        "original_verify": {
            "decision_id": anchor.decision.id, "check_id": anchor.check.id,
            "rule_sha256": rule.rule_sha256, "cut": historical.cut.model_dump(mode="json"),
        },
        "chains": projected,
    }


def _selector_route_targets(dependencies, check):
    if type(dependencies) is not tuple or not 0 < len(dependencies) <= _MAX_SELECTOR_REPORT_ITEMS:
        raise ValueError("Selector routes outside report limits")
    targets, previous = {}, {}
    for item in dependencies:
        if (type(item) is not SelectorDependency or item.check != check or type(item.depth) is not int
                or not all(map(identifier, (item.input_slot, item.child_type, item.parent_type, item.selector_field)))):
            raise ValueError("Selector dependency unbound")
        upstream = previous.get(item.input_slot)
        if upstream is None:
            if item.depth != 0:
                raise ValueError("Selector proof lacks its first dependency")
        elif (item.depth, item.child, item.child_type) != (upstream.depth + 1, upstream.parent, upstream.parent_type):
            raise ValueError("Selector dependency sequence disagrees")
        for ref, digest in ((item.child, item.child_sha256), (item.parent, item.parent_sha256)):
            if (type(ref) is not Ref or ref.label != "SourceVersion" or not identifier(ref.id)
                    or targets.setdefault(ref, digest) != digest):
                raise ValueError("Selector evidence reference disagrees")
            _hex(digest, 64)
        previous[item.input_slot] = item
    return targets.keys()


def _historical_selector_routes(prior, rule, historical):
    missing = {"status": "INCOMPLETE", "original_verify": None, "dependencies": [], "paths": []}
    if (historical is None or type(prior.selector_routes) is not tuple
            or not all(type(row) is PriorSelectorRoutes and type(row.binding) is PriorSelectorRuleBinding
                       for row in prior.selector_routes)):
        return missing
    candidates = [row for row in prior.selector_routes if row.binding.rule_id == rule.rule_id]
    if len(candidates) != 1:
        return missing
    (routes,) = candidates
    binding, paths = routes.binding, routes.paths
    anchor = binding.anchor
    if (type(anchor) is not OriginalCheckAnchor or anchor.cut != prior.rule_coverage.cut
            or anchor.decision != Ref("Decision", historical.decision_id)
            or anchor.check != Ref("CheckResult", historical.check_id)
            or type(binding.rule_version) is not int or binding.rule_version != historical.rule_version
            or binding.coverage_sha256 != historical.coverage_sha256
            or (binding.rule_version == rule.version and binding.rule_sha256 != rule.rule_sha256)
            or type(paths) is not tuple or not 0 < len(paths) <= _MAX_SELECTOR_REPORT_ITEMS):
        return missing
    try:
        for digest in (anchor.row_sha256, binding.rule_sha256, binding.pack_digest, routes.verify_paths_sha256):
            _hex(digest, 64)
        targets = _selector_route_targets(routes.dependencies, anchor.check)
        prefix = (RouteEdge(Ref("Action", prior.target.action_id), "VERIFIED_BY", anchor.decision),
                  RouteEdge(anchor.decision, "DEPENDS_ON", anchor.check))
        if any(type(path) is not tuple or len(path) != 3 or path[:2] != prefix
               or type(path[-1]) is not RouteEdge or path[-1].source != anchor.check
               or path[-1].relation != "DEPENDS_ON" for path in paths):
            return missing
        if len(paths) != len(targets) or {path[-1].target for path in paths} != targets:
            return missing
    except (AttributeError, TypeError, ValueError):
        return missing

    return {
        "status": "OBSERVED",
        "original_verify": {
            "decision_id": anchor.decision.id, "check_id": anchor.check.id,
            "check_row_sha256": anchor.row_sha256, "rule_sha256": binding.rule_sha256,
            "rule_version": binding.rule_version, "pack_digest": binding.pack_digest,
            "coverage_sha256": binding.coverage_sha256, "verify_paths_sha256": routes.verify_paths_sha256,
            "cut": historical.cut.model_dump(mode="json"),
        },
        "dependencies": [asdict(item) for item in routes.dependencies],
        "paths": [[asdict(edge) for edge in path] for path in paths],
    }


def _coverage_side(cut, row):
    if row is None or row.coverage_sha256 is None:
        return None
    return {"coverage_sha256": row.coverage_sha256, "rule_version": row.rule_version,
            "cut": {"effective_at": cut.effective_at, "knowledge_cutoff_sequence": str(cut.knowledge_cutoff_sequence)}}


def _project_rule_coverages(item, prior, plan, cut):
    contract = item.expected_coverage
    history = _historical_rule_coverage(prior, cut)
    current = None
    planned = tuple((row.rule_id, row.rule_version, row.rule_sha256) for row in contract.checks)
    compiled = tuple((rule.rule_id, rule.version, rule.rule_sha256) for rule in plan.rules)
    if (contract.complete and planned == compiled
            and (contract.pack_id, contract.pack_version, contract.pack_digest, contract.scope_revision)
            == (plan.pack_id, plan.pack_version, plan.pack_digest, plan.scope_revision)):
        current = _bound_rule_coverage(item.current_rule_coverage, cut, tuple(row.check.id for row in contract.checks))
        if current is not None and tuple((row.rule_id, row.rule_version) for row in current.rules) != tuple(
            (rule.rule_id, rule.version) for rule in plan.rules
        ):
            current = None

    compared = _compare_rule_coverage(contract, history, current or VerifyRuleCoverage())
    originals = {row.rule_id: row for row in history.rules} if history is not None else {}
    expectations = {row.rule_id: row for row in current.rules} if current is not None else {}
    claims = item.coverage_comparison
    claims_bound = type(claims) is tuple and len(claims) == len(compared)
    result = {}
    for index, row in enumerate(compared):
        original = originals.get(row.rule_id)
        historical = _coverage_side(history.cut, original) if original is not None else None
        expected = _coverage_side(cut, expectations.get(row.rule_id))
        reasons = []
        if historical is None:
            reasons.append("HISTORICAL_COVERAGE_UNPROVEN")
        else:
            historical.update(decision_id=prior.decision_id, check_id=original.check_id)
        if expected is None:
            reasons.append("CURRENT_PLAN_COVERAGE_UNPROVEN")
        if not reasons and (not claims_bound or type(claims[index]) is not RuleCoverageComparison or claims[index] != row):
            reasons.append("RULE_COVERAGE_COMPARISON_UNBOUND")
        result[row.rule_id, row.rule_version] = {
            "status": "INCOMPLETE" if reasons else row.status,
            "historical": historical, "expected_current": expected,
            "reasons": reasons or ([row.reason] if row.reason is not None else []),
        }
    return result


def _reference_action(item, pack, cut):
    prepared, expected = item.prepared, item.expected_coverage
    action, plan = prepared.action, prepared.plan
    target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
    if (action.action_type != _ACTION or expected.cut != cut or item.rule_schedule.cut != cut
            or item.rule_schedule.target != target
            or (plan.pack_id, plan.pack_version, plan.pack_digest) != (pack.pack_id, pack.version, pack.digest)
            or expected.root != Ref("Action", action.action_id) or expected.revision != Ref("ActionRevision", action.revision_id)
            or (expected.action_revision, expected.payload_hash) != (action.action_revision, action.payload_hash)):
        raise ValueError("The reference does not belong to this fixture and cut")
    prior = item.prior_verify
    if type(prior.target) is not ApprovalTarget or prior.target != target:
        prior = PriorVerifyObservation("ANCHOR_UNPROVEN", temporal_status="UNPROVEN")
    coverage = _project_rule_coverages(item, prior, plan, cut)
    checks = []
    for rule, check, step in zip(plan.rules, prepared.evaluation.checks, item.rule_schedule.steps, strict=True):
        if ((rule.rule_id, rule.version) != step.rule or (check.rule_id, check.version) != step.rule
                or check.rule_sha256 != rule.rule_sha256 or step.status != "RECOMPUTE"):
            raise ValueError("Unexpected rule disposition in a full reference")
        rule_coverage = V2PrivateRuleCoverage.model_validate(coverage.get(step.rule, {
            "status": "INCOMPLETE", "historical": None, "expected_current": None,
            "reasons": ["RULE_COVERAGE_COMPARISON_UNBOUND"],
        }))
        row = {
            "rule_id": check.rule_id, "rule_version": check.version, "outcome": check.check.outcome,
            "reasons": list(check.check.reason_codes), "schedule": step.status,
            "rule_coverage": rule_coverage.model_dump(mode="json"),
            "historical_selector_chains": _historical_selector_chains(
                prior, rule, plan, cut, rule_coverage.historical,
            ),
            "historical_selector_routes": _historical_selector_routes(prior, rule, rule_coverage.historical),
        }
        if rule.operator == ("valid_at", 1):
            history = _historical_validity(prior, item.validity_reviews, rule, cut)
            reason = None
            if step.reason in ("PROOF_MISSING", "PREREQUISITE_RECOMPUTE_REQUIRED"):
                reason = step.reason
            elif step.reason == "ORIGINAL_VALID_AT_EXPIRED" and history["status"] == "RECHECK_DUE":
                reason = step.reason
            row.update(historical_validity=history, recompute_reason=reason)
        checks.append(row)
    return {
        "action_id": action.action_id, "revision_id": action.revision_id, "action_revision": action.action_revision,
        "payload_hash": action.payload_hash, "expected_coverage": "COMPLETE" if expected.complete else "INCOMPLETE",
        "prior_verify": _historical_verify(prior), "checks": checks,
    }


def _present_document_routes(report, *, max_display_paths):
    """Limit the visible path of an already bound private report."""
    if type(max_display_paths) is not int or max_display_paths < 0:
        raise ValueError("Invalid impact presentation budget")
    publication = report["publication"]
    # This projector binds exactly one event-to-version path. Counts describe
    # what the admitted report retained, even if discovery was incomplete.
    retained = int(publication is not None and publication["native_target"] is not None)
    displayed = min(retained, max_display_paths)
    truncated = displayed < retained
    return report | {
        "publication": publication | {"native_target": None} if truncated else publication,
        "route_presentation": {
            "retained_path_count": retained, "displayed_path_count": displayed, "truncated": truncated,
        },
    }


def _report_document_publication(scenario, receipt, shadow, request, context, *, max_display_paths=1):
    """Use the owner's same-call values. The projection provides no admission or storage access."""
    try:
        summary = project_v2_revalidation_reference(shadow, request, context)
        if (summary is None or type(scenario) is not DocumentScenario
                or (summary.pack_id, summary.scope_id) != (_PACK, _SCOPE)
                or scenario.pack.pack_id != summary.pack_id):
            return _withheld("PG16_PUBLICATION_REFERENCE_UNBOUND")
        impact = shadow.impact
        reasons = sorted({*impact.limitations, *shadow.limitations})
        publication = _publication_binding(receipt, impact, request, scenario.review(2))
        if publication is None:
            report = _withheld("PG16_NATIVE_PUBLICATION_UNPROVEN", *reasons)
        else:
            cut = EvidenceCut(context.workspace_id, summary.session_id, summary.scope_id,
                              summary.effective_at, request.expected_cut.recorded_sequence)
            report = _withheld(*reasons)
            report.update(
                status="REVIEW_REQUIRED" if summary.status == "REVIEW_REQUIRED" else "REFERENCE_OBSERVED",
                cut=asdict(cut) | {"knowledge_cutoff_sequence": summary.knowledge_cutoff_sequence},
                publication=publication, reference=summary.model_dump(),
                actions=[_reference_action(item, scenario.pack, cut) for item in shadow.reference],
            )
        reject_sensitive(_canonical(report))
    except (AttributeError, EvidenceError, KeyError, TypeError, ValueError):
        return _withheld("PG16_PUBLICATION_REFERENCE_UNBOUND")
    return _present_document_routes(report, max_display_paths=max_display_paths)
