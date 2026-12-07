"""Verify packaged local benchmark observations against the fixture oracles and recompute summaries."""
import argparse
from collections import defaultdict
import json
from pathlib import Path

from competitive_benchmark import summarize, workloads
from proofgate.replay_seed import load_fixture


def verify(data):
    rows = [json.loads(line) for line in (data / "architecture.ndjson").read_text().splitlines()]
    summary = json.loads((data / "architecture-summary.json").read_text())
    frozen = json.loads((data / "workloads.json").read_text())
    by_case = {case.case_id: case for case in workloads(load_fixture())}
    groups = defaultdict(list)
    for row in rows:
        case = by_case[row["case"]]
        assert len(row["attempts"]) == len(case.attempts)
        assert row["input_sha256"] == frozen[case.case_id]["input_sha256"]
        assert row["oracle_sha256"] == frozen[case.case_id]["oracle_sha256"]
        for attempt, expected in zip(row["attempts"], case.attempts, strict=True):
            assert (attempt["order"], attempt["key"], attempt["expected"]) == (
                expected.order_id, expected.key_group, expected.expected_effect)
            if row["arm"] in "CD":
                assert attempt["observed"] == expected.expected_effect
        if row["arm"] in "CD" and case.edit and case.expected_affected is not None:
            assert sorted(row["selected"]) == sorted(case.expected_affected)
        assert row["effects_after_reopen"] == sum(a["observed"] == "CREATED" for a in row["attempts"])
        groups[row["case"], row["repetition"]].append(row["arm"])
    assert set(groups) == {(case, r) for case in by_case for r in range(summary["repetitions"])}
    assert all(sorted(arms) == list("ABCD") for arms in groups.values())
    assert summary["arms"] == summarize(rows)
    example = [r for r in rows if r["repetition"] == 0 and r["case"] == summary["example"]["scenario"]]
    assert summary["example"]["arms"] == summarize(example)
    scale = json.loads((data / "scale.json").read_text())
    assert [cell["nodes"] for cell in scale["cells"]] == [100, 1000, 10000, 100000]
    for cell in scale["cells"]:
        assert cell["nodes"] == cell["actions"] * 2 + 10
        for row in cell["samples"]:
            assert row["reevaluated_actions"] == (cell["actions"] if row["arm"] == "full" else cell["affected"])
            assert row["query_and_evaluate_ns"] == row["query_ns"] + row["evaluate_ns"]
    print(f"Verified {len(rows)} case runs and {len(scale['cells'])} measured Relate sizes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    verify(parser.parse_args().data)
