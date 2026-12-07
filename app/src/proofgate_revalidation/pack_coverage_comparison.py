"""Compare a native historical observation with the current expected coverage plan."""

from dataclasses import dataclass
from typing import Literal

from proofgate.commands import CommandRejected


@dataclass(frozen=True)
class RuleCoverageComparison:
    rule_id: str
    rule_version: int
    status: Literal["STABLE", "CHANGED", "INCOMPLETE"]
    historical_sha256: str | None
    expected_current_sha256: str | None
    reason: str | None = None


def _owner(cut):
    return cut.workspace_id, cut.session_id, cut.scope_id


def _compare_rule_coverage(expected_contract, history, current):
    """Equality describes an expectation at this cut, not a native observation or eligibility."""
    cut = expected_contract.cut
    if ((history is not None and history.cut is not None and _owner(history.cut) != _owner(cut))
            or (current.cut is not None and current.cut != cut)):
        raise CommandRejected("RULE_COVERAGE_CUT_MISMATCH")
    prior = {item.rule_id: item for item in history.rules} if history is not None else {}
    planned = {(item.rule_id, item.rule_version): item.coverage_sha256 for item in current.rules}
    result = []
    for rule in expected_contract.checks:
        key = rule.rule_id, rule.rule_version
        previous = prior.get(rule.rule_id)
        original = previous.coverage_sha256 if previous is not None else None
        expected = planned.get(key)
        reason = None
        if expected is None:
            status, reason = "INCOMPLETE", "CURRENT_PLAN_COVERAGE_UNPROVEN"
        elif original is None:
            status, reason = "INCOMPLETE", "HISTORICAL_COVERAGE_UNPROVEN"
        elif previous.rule_version != rule.rule_version:
            status, reason = "CHANGED", "RULE_VERSION_CHANGED"
        else:
            status = "STABLE" if original == expected else "CHANGED"
        result.append(RuleCoverageComparison(*key, status, original, expected, reason))
    return tuple(result)
