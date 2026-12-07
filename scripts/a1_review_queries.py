"""Measure native review dispatches from byte-identical copies of each published cut."""
from argparse import ArgumentParser
from collections import Counter
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest.mock import patch

from proofgate.replay_inspect import scenario_snapshot
from proofgate.replay_runtime import ReplayRuntime, create_session
from proofgate.replay_seed import seed_replay
from proofgate.storage import RelateStore
from proofgate_benchmark.counters import count_checks
from proofgate_benchmark.datasets import SCALE_COUNTS, scale_dataset
from proofgate_benchmark.native import _baseline, _initialize_sample, _prepare_change, _publish, _review


def review(arm, session, bundle, case, strategy, cut, rows, event, baseline, digest):
    if scenario_snapshot(arm, session)["store_sha256"] != digest:
        raise ValueError("Review arms must start from the same closed Relate file")
    runtime = ReplayRuntime(arm, session, bundle)
    runtime.set_time(cut)
    sample = {}
    _initialize_sample(sample, strategy, case)
    dispatched = Counter()
    execute = RelateStore._execute

    def count(store, statement, parameters=None):
        dispatched[sample["active_phase"]] += 1
        return execute(store, statement, parameters)

    with patch.object(RelateStore, "_execute", count), count_checks(sample):
        _review(runtime, rows, strategy, event, sample)
    final = sample["review_statuses"] | {
        order: baseline[order] for order in sample["retained_orders"]
    }
    return {
        "order_statuses": final, "mode": sample["review_mode"],
        "candidates": sample["found_affected"], "coverage": sample["impact_coverage"],
        "queries_by_phase": dict(dispatched), "recomputed_checks": sample["checks_by_phase"]["review"],
        "reused_checks": sample["reused_checks"], "predicate_calls": sample["recalculated_checks"],
        "phase_wall_ns": {phase: sample["timings_ns"][phase] for phase in ("impact", "review")},
    }


def compare(root, size, count):
    fixture = scale_dataset(size, count)
    bundle, case = fixture.bundle, fixture.case
    published = root / "published"
    published.mkdir(mode=0o700)
    _, session = create_session(published)
    runtime = ReplayRuntime(published, session.session_id, bundle)
    rows = seed_replay(runtime, bundle, case.fixture)
    sample = {}
    _initialize_sample(sample, "B1", case)
    _baseline(runtime, rows, sample)
    event = _publish(runtime, _prepare_change(runtime, bundle, case), sample)
    digest = scenario_snapshot(published, session.session_id)["store_sha256"]
    comparisons = {}
    for strategy in ("B1", "P"):
        arm = root / strategy
        copytree(published, arm)
        comparisons[strategy] = review(arm, session.session_id, bundle, case, strategy, runtime.clock(),
                                       rows, event, sample["baseline_statuses"], digest)
    expected = fixture.expected_final
    matched = comparisons["B1"]["order_statuses"] == comparisons["P"]["order_statuses"] == expected
    matched &= (comparisons["P"]["coverage"] == "COMPLETE"
                and comparisons["P"]["candidates"] == list(fixture.expected_affected))
    return {
        "size": size, "affected": count, "dataset_hash": fixture.dataset_hash,
        "event_sequence_hash": fixture.event_sequence_hash, "published_store_sha256": digest,
        "publication_sequence": event["recorded_sequence"], "matched": matched, "arms": comparisons,
    }


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--size", type=int, choices=tuple(SCALE_COUNTS), action="append")
    options = parser.parse_args()
    for size in options.size or SCALE_COUNTS:
        for count in SCALE_COUNTS[size]:
            with TemporaryDirectory(prefix="a1-review-") as path:
                result = compare(Path(path), size, count)
            print(json.dumps(result, sort_keys=True), flush=True)
            if not result["matched"]:
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
