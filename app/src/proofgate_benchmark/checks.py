"""Compare actual final controls with the PG03 oracle and with each other."""

STRATEGIES = ("B1", "B2", "P")
_RECEIPTED = frozenset(("CREATED", "EXISTING"))


def _difference(changes, field, expected, actual):
    if expected != actual:
        changes.append({"field": field, "expected": expected, "observed": actual})


def _required_check(expectation, observed, fields, differences):
    rule = observed.get(expectation.rule_id)
    location = f"{fields}.checks.{expectation.rule_id}"
    if rule is None:
        _difference(differences, location, "present", None)
        return
    _difference(differences, location + ".outcome", expectation.outcome, rule["outcome"])
    reasons = sorted(set(expectation.reason_codes) - set(rule.get("reason_codes", ())))
    if reasons:
        _difference(differences, location + ".missing_reasons", [], reasons)
    if expectation.required_value is not None:
        _difference(differences, location + ".required_value", expectation.required_value, rule.get("required_value"))
    if expectation.observed_count is not None:
        value = rule.get("observed_value")
        count = value.get("count") if isinstance(value, dict) else None
        _difference(differences, location + ".observed_count", expectation.observed_count, count)


def _attempt(wanted, actual, number, differences):
    prefix = f"attempts[{number}]"
    for key, expected in (
        ("order_id", wanted.order_id), ("decision_status", wanted.expected_status),
        ("effect_outcome", wanted.expected_effect),
    ):
        _difference(differences, f"{prefix}.{key}", expected, actual.get(key))
    missing = sorted(set(wanted.required_reasons) - set(actual.get("reason_codes", ())))
    if missing:
        _difference(differences, f"{prefix}.missing_reasons", [], missing)
    checks = {row["rule_id"]: row for row in actual.get("checks", ())}
    for expected in wanted.required_checks:
        _required_check(expected, checks, prefix, differences)


def _receipt(wanted, actual, accepted, differences):
    order = wanted.order_id
    identity = actual.get("receipt_id")
    if wanted.expected_effect not in _RECEIPTED:
        _difference(differences, f"receipt.{order}", None, identity)
        return
    if not identity:
        _difference(differences, f"receipt.{order}", "present", None)
        return
    saved = accepted.setdefault(order, identity)
    _difference(differences, f"receipt.{order}.unique", saved, identity)


def _ledger(receipts, trial, expected_count, differences):
    for key in ("receipt_count", "simulated_effect_count"):
        _difference(differences, key, expected_count, trial.get(key))
    actual = sorted((record["order_id"], record["receipt_id"]) for record in trial.get("receipts", ()))
    _difference(differences, "receipt.native_ledger", sorted(receipts.items()), actual)
    _difference(differences, "receipt.distinct_ids", expected_count, len(set(receipts.values())))


def _check_impact(case, trial, differences):
    if trial["strategy"] != "P":
        return
    if case.expected_coverage is not None:
        _difference(differences, "impact_coverage", case.expected_coverage, trial.get("impact_coverage"))
    if case.expected_affected is not None:
        _difference(differences, "found_affected", sorted(case.expected_affected), sorted(trial.get("found_affected", ())))
    if case.expected_coverage == "COMPLETE" and case.expected_affected is not None:
        unaffected = {item.order_id for item in case.attempts} - set(case.expected_affected)
        _difference(differences, "retained_orders", sorted(unaffected), sorted(trial.get("retained_orders", ())))


def compare_trial(case, trial):
    differences = []
    attempts = trial.get("attempts", ())
    _difference(differences, "attempt_count", len(case.attempts), len(attempts))
    confirmed = {}
    for index, (wanted, actual) in enumerate(zip(case.attempts, attempts), 1):
        _attempt(wanted, actual, index, differences)
        _receipt(wanted, actual, confirmed, differences)
    expected_count = len({row.order_id for row in case.attempts if row.expected_effect == "CREATED"})
    _ledger(confirmed, trial, expected_count, differences)
    _check_impact(case, trial, differences)
    return differences


def _check_semantic(row):
    keys = ("rule_id", "rule_revision", "outcome", "observed_value", "required_value")
    return {key: row.get(key) for key in keys} | {"reason_codes": sorted(row.get("reason_codes", ()))}


def _logical_cutoff(attempt, trial):
    cutoff = attempt.get("knowledge_cutoff_sequence")
    sequence = trial.get("impact_report_recorded_sequence")
    follows_report = type(sequence) is int and type(cutoff) is int and sequence <= cutoff
    return cutoff - 1 if follows_report else cutoff


def _semantic(attempt, trial):
    # Publication facts are compared separately. Native proof records may advance the absolute cutoff.
    keys = ("order_id", "key_group", "decision_status", "action_state", "effect_outcome", "effective_at",
            "attempt_effective_at", "payload_hash", "action_revision", "evaluation_operation",
            "evaluation_principal_id", "coverage_status")
    check_values = sorted((_check_semantic(row) for row in attempt.get("checks", ())), key=lambda row: row["rule_id"])
    return {key: attempt.get(key) for key in keys} | {
        "reason_codes": sorted(attempt.get("reason_codes", ())),
        "policy_versions": sorted(attempt.get("policy_versions", ())),
        "knowledge_cutoff_without_impact_bookkeeping": _logical_cutoff(attempt, trial),
        "has_receipt": attempt.get("receipt_id") is not None, "checks": check_values,
    }


def compare_strategies(trials):
    changes = []
    indexed = {trial["strategy"]: trial for trial in trials}
    _difference(changes, "strategies", sorted(STRATEGIES), sorted(trial["strategy"] for trial in trials))
    if changes:
        return changes
    baseline = indexed["B1"]
    for strategy in ("B2", "P"):
        current = indexed[strategy]
        for key in ("dataset_hash", "event_sequence_hash", "event_sequence", "receipt_count", "simulated_effect_count"):
            _difference(changes, f"{strategy}.{key}", baseline.get(key), current.get(key))
        left, right = baseline.get("attempts", ()), current.get("attempts", ())
        _difference(changes, f"{strategy}.attempt_count", len(left), len(right))
        for index, (first, second) in enumerate(zip(left, right), 1):
            _difference(changes, f"{strategy}.attempts[{index}]", _semantic(first, baseline), _semantic(second, current))
    return changes
