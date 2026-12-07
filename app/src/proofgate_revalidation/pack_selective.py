"""Reuse a PASS only from owner-verified native rows and matching current facts."""

from proofgate_evaluation.rules import RuleCheck
from proofgate_graph.history import Ref

from .pack_coverage_comparison import _compare_rule_coverage


_PURE = frozenset((name, 1) for name in (
    "exists", "equals", "binding_matches", "gt_int", "gte_int", "lte_int", "sum_products_int", "state_in",
))


def _pass_check(body):
    if set(body) != set(RuleCheck.__dataclass_fields__) or body["outcome"] != "PASS":
        return None
    try:
        refs = tuple(Ref(**ref) for ref in body["input_refs"])
        reasons = tuple(body["reason_codes"])
    except (TypeError, ValueError):
        return None
    return RuleCheck("PASS", body["observed_value"], body["required_value"], refs, reasons)


def corroborated_checks(plan, principal_id, cut, expected, prior, current):
    # A normalized coverage digest binds rule semantics, input versions, selector
    # ancestry, grants and dependencies. Time-sensitive rules still run fresh.
    if (prior.status != "MATCHED_INCOMPLETE" or prior.rule_coverage is None or prior.cut is None
            or prior.cut.effective_at != cut.effective_at or prior.cut.recorded_sequence >= cut.recorded_sequence
            or prior.scope_revision != plan.scope_revision or prior.evaluation_principal_id != principal_id
            or not expected.complete):
        return {}
    history = {(row.observation.rule_id, row.observation.rule_revision): row for row in prior.verified_checks}
    current_by_rule = {(row.rule_id, row.rule_version): row for row in current.rules}
    old_by_rule = {(row.rule_id, row.rule_version): row for row in prior.rule_coverage.rules}
    stable = {(row.rule_id, row.rule_version) for row in _compare_rule_coverage(expected, prior.rule_coverage, current)
              if row.status == "STABLE"}
    cache = {}
    for rule in plan.rules:
        identity = rule.rule_id, rule.version
        original = history.get(identity)
        if (identity not in stable or rule.operator not in _PURE or original is None
                or (original.observation.check_id, original.observation.rule_sha256)
                != (old_by_rule[identity].check_id, rule.rule_sha256)
                or current_by_rule[identity].check_id == original.observation.check_id
                or not all(parent in cache for parent in rule.requires)):
            continue
        check = _pass_check(original.body)
        if check is not None:
            cache[identity] = check
    return cache
