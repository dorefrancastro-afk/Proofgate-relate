"""Recompute descriptive results exclusively from raw benchmark samples."""

from collections import defaultdict

from .checks import STRATEGIES


def nearest_rank(observations, percentile):
    values = sorted(observations)
    if not 0 < percentile <= 100:
        raise ValueError("Percentile must lie in (0, 100]")
    if not values:
        return None
    return values[(len(values) * percentile + 99) // 100 - 1]


def ratio(numerator, denominator):
    return {
        "numerator": numerator, "denominator": denominator,
        "value": numerator / denominator if denominator else None,
        "reason": None if denominator else "no_aplicable",
    }


def _timing(values):
    return {"n": len(values), "p50_ns": nearest_rank(values, 50), "p95_ns": nearest_rank(values, 95)}


def _phase_timings(rows):
    phases = defaultdict(list)
    for row in rows:
        for phase, elapsed in row["timings_ns"].items():
            phases[phase].append(elapsed)
    return {phase: _timing(values) for phase, values in sorted(phases.items())}


def _count_summary(values):
    return {"total": sum(values), "p50": nearest_rank(values, 50), "n": len(values)}


def _phase_counts(rows):
    phases = defaultdict(list)
    for row in rows:
        for phase, count in row.get("checks_by_phase", {}).items():
            phases[phase].append(count)
    return {phase: _count_summary(values) for phase, values in sorted(phases.items())}


def _attempt_rates(rows):
    unsafe = denied = erroneous_hold = valid = uncertain = 0
    for row in rows:
        for expected, observed in zip(row.get("expected_attempts", ()), row.get("attempts", ())):
            target = expected["expected_effect"]
            actual = observed["effect_outcome"]
            if target == "NONE":
                denied += 1
                unsafe += actual in {"CREATED", "EXISTING"}
            else:
                valid += 1
                erroneous_hold += actual == "NONE"
            uncertain += actual == "UNKNOWN"
    return {"improper_execution": ratio(unsafe, denied), "false_final_hold": ratio(erroneous_hold, valid),
            "attempts_unknown": uncertain}


def _impact_rates(rows, strategy):
    true_matches = expected = reported = unknown = 0
    for row in rows:
        if strategy != "P":
            break
        if row.get("impact_coverage") != "COMPLETE":
            unknown += 1
            continue
        wanted = set(row.get("expected_affected", ()))
        actual = set(row.get("found_affected", ()))
        true_matches += len(actual & wanted)
        expected += len(wanted)
        reported += len(actual)
    return {"recall": ratio(true_matches, expected), "precision": ratio(true_matches, reported),
            "samples_with_unknown_coverage": unknown}


def summarize_cell(rows, strategy, size, affected):
    selected = [row for row in rows if not row["warmup"]]
    passed = [row for row in selected if row["status"] == "passed"]
    return {
        "strategy": strategy, "n_actions": size, "n_affected": affected,
        "observed_selectivity": ratio(affected, size), "samples": len(passed),
        "attempted_samples": len(selected), "failed_samples": len(selected) - len(passed),
        "warmup_samples": len(rows) - len(selected),
        "timings_ns": _phase_timings(passed), "cpu_ns": _timing([row["cpu_ns"]["total"] for row in passed]),
        "checks_by_phase": _phase_counts(passed),
        "recalculated_checks": _count_summary([row["recalculated_checks"] for row in passed]),
        "rates": _attempt_rates(selected), "impact_rates": _impact_rates(passed, strategy),
    }


def summarize_cells(rows):
    groups = defaultdict(list)
    for row in rows:
        if row["phase"] == "scale":
            groups[row["n_actions"], row["n_affected"], row["strategy"]].append(row)
    cells = sorted({(size, affected) for size, affected, _ in groups})
    stats, comparisons = [], []
    for size, affected in cells:
        per_strategy = [summarize_cell(groups[size, affected, strategy], strategy, size, affected)
                        for strategy in STRATEGIES]
        stats.extend(per_strategy)
        first, _, selective = per_strategy
        b1 = first["recalculated_checks"]["total"]
        p = selective["recalculated_checks"]["total"]
        comparable = (
            first["samples"] == selective["samples"] and first["samples"] > 0
            and not first["failed_samples"] and not selective["failed_samples"]
        )
        comparisons.append({"n_actions": size, "n_affected": affected,
                            "work_avoided": ratio(b1 - p, b1) if comparable else ratio(0, 0)})
    return stats, comparisons
