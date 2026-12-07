"""Build the deterministic checks and independent native provenance contract."""

from dataclasses import dataclass, replace
from graphlib import TopologicalSorter
import json

import relate

from proofgate_approvals.validation import ValidateApprovals, validate_approvals
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import RecordCheckResult, _check_index, _history_rows
from proofgate_proposals.operations import _identity
from proofgate_provenance.contracts import _source_ref, action_target
from proofgate_provenance.model import CoveragePlan
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.model import ResolveRequirements, ResolutionBundle, SourceResolution
from proofgate_resolution.resolution import Resolution

from .model import EVALUATOR_VERSION
from .rules import RuleCheck, check_amount, check_certificate, check_policy, check_quote, check_supplier


_SOURCE_CHECKS = {
    "policy": check_policy,
    "quote": check_quote,
    "supplier": check_supplier,
    "certificate": check_certificate,
}
_CHECK_LINKS = {
    "quote": ("supplier",),
    "supplier": ("certificate",),
    "distinct_approvals": ("policy",),
}
_MISSING_SOURCE = SourceResolution(None, "MISSING", reasons=("EVIDENCE_MISSING",))
_READ_FAILURES = (KeyError, TypeError, ValueError, relate.Error, TimeoutError)


@dataclass(frozen=True)
class EvaluationPlan:
    checks: tuple[RecordCheckResult, ...]
    coverage_plan: CoveragePlan
    scope_revisions: tuple[str, ...]
    policy_versions: tuple[str, ...]
    evidence_version_ids: tuple[str, ...]


@dataclass(frozen=True)
class _ResolvedInputs:
    bundle: ResolutionBundle
    by_rule: dict
    limitations: tuple[str, ...] = ()


def _requirements(reader, action, scope, now, cutoff, anchors, historical):
    try:
        resolution = Resolution(reader, now, cutoff, anchors, historical=historical)
        bundle = resolution.requirements(ResolveRequirements(
            action["action_id"], action["action_revision"], scope,
        ))
    except _READ_FAILURES:
        return _ResolvedInputs(
            ResolutionBundle(None, None, "UNKNOWN"), {}, ("REQUIREMENTS_UNAVAILABLE",),
        )
    resolved = {item.rule_id: item.resolution for item in bundle.requirements}
    return _ResolvedInputs(bundle, resolved)


def _history_limits(history, action):
    try:
        rows = _history_rows(history, action)
        _check_index(action, rows)
    except _READ_FAILURES:
        return ("DECISION_INDEX_OR_HISTORY_INCONSISTENT",)
    return ()


def _source_version(reader, identity):
    if identity is None:
        return None
    try:
        return reader.version(identity.id)
    except _READ_FAILURES:
        return None


def _conflict_candidates(reader, resolution, kind, scope):
    references = tuple(sorted({Ref("SourceVersion", identity) for identity in resolution.candidate_ids}))
    sources = set(resolution.logical_source_ids) | {resolution.source_id}
    observed = []
    for ref in references:
        version = _source_version(reader, ref)
        if version is not None and version.kind == kind and version.scope_id in (None, scope):
            if version.source_id in sources:
                observed.append(ref)
    return tuple(observed), references


def _source_checks(reader, payload, resolved):
    actual = {}
    expected = {}
    for rule, check in _SOURCE_CHECKS.items():
        resolution = resolved.get(rule, _MISSING_SOURCE)
        reference = _source_ref(resolution)
        version = _source_version(reader, reference)
        result = check(payload, resolution, version)
        required = () if reference is None else (reference,)
        if resolution.status == "CONFLICT":
            observed, required = _conflict_candidates(reader, resolution, rule.upper(), payload["scope_id"])
            result = replace(result, input_refs=tuple(sorted(set((*result.input_refs, *observed)))))
        actual[rule], expected[rule] = result, required
    return actual, expected


def _bound_approval(row, action):
    fields = ("action_id", "proposal_id", "action_revision", "payload_hash")
    return row is not None and all(row.get(field) == action.get(field) for field in fields)


def _approval_refs(history, action, report):
    approvals = {*report.valid_approval_ids, *(item.approval_id for item in report.excluded_approvals)}
    refs = []
    for identifier in sorted(approvals):
        ref = Ref("Approval", identifier)
        if _bound_approval(history.get(ref), action):
            refs.append(ref)
    for identifier in report.authority_version_ids:
        ref = Ref("SourceVersion", identifier)
        row = history.get(ref)
        if row is not None and row.get("kind") == "AUTHORITY":
            refs.append(ref)
    return tuple(sorted(set(refs)))


def _approval_check(reader, action, policy, now, cutoff, anchors):
    if policy.outcome != "PASS":
        return RuleCheck("UNKNOWN", reason_codes=("APPROVAL_POLICY_UNAVAILABLE",)), ()
    command = ValidateApprovals(
        action["action_id"], action["action_revision"], action["payload_hash"], policy.required_value,
    )
    report = validate_approvals(reader, command, now, cutoff, anchors)
    try:
        references = _approval_refs(reader.history, action, report)
    except _READ_FAILURES:
        return RuleCheck("UNKNOWN", required_value=report.required_count,
                         reason_codes=("EVIDENCE_UNAVAILABLE",)), ()
    observed = {
        "count": len(report.distinct_valid_actor_ids),
        "actor_ids": list(report.distinct_valid_actor_ids),
        "record_coverage": report.record_coverage,
    }
    result = RuleCheck(
        report.outcome, observed_value=observed, required_value=report.required_count,
        input_refs=references, reason_codes=report.reasons,
    )
    return result, references


def _operation_check(history, authority_ids):
    expected = tuple(sorted({Ref("SourceVersion", identifier) for identifier in authority_ids}))
    found = []
    for ref in expected:
        try:
            row = history.get(ref)
        except _READ_FAILURES:
            row = None
        if row is not None and row.get("kind") == "AUTHORITY":
            found.append(ref)
    if not expected or tuple(found) != expected:
        return RuleCheck("UNKNOWN", input_refs=tuple(found),
                         reason_codes=("AUTHORITY_UNAVAILABLE",)), expected
    return RuleCheck("PASS", input_refs=tuple(found)), expected


def _unknown_rules(resolved):
    return resolved.keys() - _SOURCE_CHECKS.keys()


def _evaluate_inputs(reader, action, proposal, payload, resolved, now, cutoff, anchors, authority_ids):
    actual, expected = _source_checks(reader, payload, resolved)
    actual["payload"] = check_amount(payload, proposal["amount_cents"])
    actual["distinct_approvals"], expected["distinct_approvals"] = _approval_check(
        reader, action, actual["policy"], now, cutoff, anchors,
    )
    actual["operation"], expected["operation"] = _operation_check(reader.history, authority_ids)
    for rule in sorted(_unknown_rules(resolved)):
        identifier = rule
        while identifier in actual:
            identifier = "scope:" + identifier
        actual[identifier] = RuleCheck("UNKNOWN", reason_codes=("RULE_UNKNOWN",))
    return actual, expected


def _references(rule, identities, target):
    additional = tuple(identities[dependency] for dependency in _CHECK_LINKS.get(rule, ()))
    return (target, *additional)


def _materialize_checks(actual, expected, session, target, decision_id, scope, stamp, cutoff):
    identities = {
        rule: Ref("CheckResult", _identity("evaluation-check", session, decision_id, rule))
        for rule in actual
    }
    checks = []
    edges = set()
    ordering = TopologicalSorter({rule: _CHECK_LINKS.get(rule, ()) for rule in sorted(actual)})
    for rule in ordering.static_order():
        result = actual[rule]
        common = _references(rule, identities, target)
        origin = identities[rule]
        dependencies = tuple(sorted(set((*common, *result.input_refs))))
        required = set((*common, *expected.get(rule, ())))
        edges.update(RouteEdge(origin, "DEPENDS_ON", ref) for ref in required)
        checks.append(RecordCheckResult(
            origin.id, rule, scope or "unresolved-scope", EVALUATOR_VERSION, result.outcome,
            stamp, stamp, cutoff, dependencies, tuple(sorted(set(result.reason_codes))),
            result.observed_value, result.required_value,
        ))
    return tuple(checks), tuple(sorted(identities.values())), tuple(sorted(edges))


def _planning_limits(inputs, checks, initial):
    limits = set((*initial, *inputs.limitations, *inputs.bundle.reasons))
    if inputs.bundle.scope_revision_id is None or inputs.bundle.coverage_status != "COMPLETE":
        limits.add("REQUIREMENTS_UNKNOWN")
    if _SOURCE_CHECKS.keys() - inputs.by_rule.keys():
        limits.add("SCOPE_RULE_REQUIRED")
    if _unknown_rules(inputs.by_rule):
        limits.add("RULE_CONTRACT_MISSING")
    if any(check.outcome == "UNKNOWN" for check in checks):
        limits.add("CHECK_INPUT_UNAVAILABLE")
    return tuple(sorted(limits))


def _policy_versions(resolved):
    policy = resolved.get("policy", _MISSING_SOURCE)
    ref = _source_ref(policy)
    if ref is not None:
        return (ref.id,)
    return tuple(sorted(policy.candidate_ids)) if policy.status == "CONFLICT" else ()


def plan_evaluation(
    reader, action_id, action_revision, payload_hash, now, cutoff, anchors,
    evaluation_authority_ids, decision_id, *, historical=False,
):
    """Plan inside the coordinator's transaction without storing any results yet."""
    history = reader.history
    action, target, proposal = action_target(history, action_id, action_revision, payload_hash)
    payload = json.loads(proposal["canonical_payload"])
    inputs = _requirements(reader, action, proposal["scope_id"], now, cutoff, anchors, historical)
    actual, expected = _evaluate_inputs(
        reader, action, proposal, payload, inputs.by_rule, now, cutoff, anchors, evaluation_authority_ids,
    )
    stamp = _iso(now)
    scope = inputs.bundle.scope_revision_id
    scopes = (scope,) if scope is not None else ()
    checks, roots, edges = _materialize_checks(
        actual, expected, history.session_id, target, decision_id, scope, stamp, cutoff,
    )
    limitations = _planning_limits(inputs, checks, _history_limits(history, action))
    coverage = CoveragePlan(
        action_id, action_revision, payload_hash, history.session_id, stamp, cutoff, scopes, roots,
        edges, limitations=limitations,
        rule_versions=tuple((check.rule_id, check.rule_revision, check.evaluator_version) for check in checks),
    )
    evidence = {
        ref.id for check in checks for ref in check.dependencies if ref.label == "SourceVersion"
    }
    return EvaluationPlan(checks, coverage, scopes, _policy_versions(inputs.by_rule), tuple(sorted(evidence)))
