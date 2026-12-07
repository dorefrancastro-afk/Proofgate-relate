"""Paired FC-03 native Relate/SQLite benchmark. All effects are local, fictional receipts."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import resource
import sqlite3
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
import relate
from proofgate_benchmark.equivalent.model import (
    GROUPS,
    POLICY,
    KINDS,
    action_count,
    binding,
    digest,
    expected,
    journal_rows,
    lane,
    trace_oracle,
    version_at,
)
from proofgate_benchmark.equivalent.graph import Graph
from proofgate_benchmark.equivalent.sql import Sql

ENGINES = {"relate": Graph, "sqlite": Sql}


def timed(work):
    start = perf_counter_ns()
    value = work()
    return perf_counter_ns() - start, value


def issue(db, n, action, actor, offered, key, fail=False):
    # One owner, one open connection and one transaction through commit in both stores.
    with db.tx():
        cut = db.current_cut()
        witness = db.trace(action, cut)
        prior = db.prior(action, key)
        receipt = None
        if not db.grant(actor):
            reason = "UNAUTHORIZED"
        elif db.stored_binding(action) != offered:
            reason = "BINDING_MISMATCH"
        elif prior and prior[0][:2] != (action, key):
            reason = "KEY_CONFLICT"
        elif prior:
            reason, receipt = "EXISTING", prior[0][2]
        elif not witness["allow"]:
            reason = "DENIED"
        else:
            reason = "CREATED"
            receipt = digest(["receipt", action, key, offered])
            db.effect(action, key, receipt, offered)
        db.audit(n, action, cut, actor, reason, witness)
        if fail:
            raise InterruptedError("injected interruption after staging, before commit")
    return reason, receipt


def measure_engine(engine, size, directory, reps):
    count = action_count(size)
    path = directory / ("fixture.rl" if engine == "relate" else "fixture.sqlite")
    factory = ENGINES[engine]
    db = factory(path)
    durations = {
        k: []
        for k in ("impact", "history", "selective", "full", "issue", "journal_full", "journal_selective")
    }
    calls = []

    def command(n, action, cut, actor, key, expected_reason, *, offered=None, fail=False):
        args = (db, n, action, actor, offered or binding(action), key)

        def invoke():
            try:
                return issue(*args, fail=fail)
            except InterruptedError:
                if not fail:
                    raise
                return "ROLLBACK", None

        ns, (reason, receipt) = timed(invoke)
        assert reason == expected_reason, (reason, expected_reason)
        durations["issue"].append(ns)
        calls.append({"n": n, "action": action, "cut": cut, "reason": reason, "receipt": receipt, "ns": ns})

    try:
        seed_ns, _ = timed(lambda: db.seed(count))
        assert db.inventory() == size
        starts = {a: v for a, _, v in db.evaluate(1, True)}
        assert starts == {a: expected(a, 1) for a in range(count)}
        change2_ns, _ = timed(lambda: db.change(2))
        expected_ids = list(range(0, count, GROUPS))
        expected_changes = {a: expected(a, 2) for a in range(count)}
        expected_versions = {a: version_at(a % GROUPS, 2) for a in range(count)}
        for rep in range(reps + 1):
            ns, found = timed(db.impact)
            assert sorted(found) == expected_ids
            if rep:
                durations["impact"].append(ns)
            for mode in ("selective", "full") if rep % 2 else ("full", "selective"):
                ns, rows = timed(lambda: db.evaluate(2, mode == "full"))
                outcomes = {a: allowed for a, version, allowed in rows}
                candidates = range(count) if mode == "full" else expected_ids
                assert len(rows) == len(candidates) and set(outcomes) == set(candidates)
                assert all(version == expected_versions[a] for a, version, _ in rows)
                assert starts | outcomes == expected_changes
                if rep:
                    durations[mode].append(ns)
        # Persist both independently recomputed journals at the same cut in two full transactions.
        # Alternate journal order by size; subsequent reads distinguish modes.
        for mode in ("full", "selective") if len(str(size)) % 2 else ("selective", "full"):
            rows = db.evaluate(2, mode == "full")

            def commit_reviews():
                with db.tx():
                    for offset in range(0, len(rows), 2048):
                        db.reviews(list(journal_rows(2, mode, rows[offset : offset + 2048])))

            ns, _ = timed(commit_reviews)
            durations["journal_" + mode].append(ns)
        command(1, 0, 2, "operator", "target", "DENIED")
        command(2, 1, 2, "observer", "independent", "UNAUTHORIZED")
        command(3, 1, 2, "operator", "independent", "BINDING_MISMATCH", offered="0" * 64)
        command(4, 1, 2, "operator", "independent", "ROLLBACK", fail=True)
        assert db.ledger()[0] == []
        command(5, 1, 2, "operator", "independent", "CREATED")
        change3_ns, _ = timed(lambda: db.change(3))
        final_map = {a: allowed for a, _, allowed in db.evaluate(3, True)}
        assert final_map == {a: expected(a, 3) for a in range(count)}
        command(6, 0, 3, "operator", "independent", "KEY_CONFLICT")
        command(7, 0, 3, "operator", "target", "CREATED")
        command(8, 0, 3, "operator", "target", "EXISTING")
        # This positive policy-only change proves the engine consults the effective policy revision.
        price_change = next(
            i for i in range(count) if expected(i, 1) and not expected(i, 3) and i % GROUPS != 0
        )
        command(9, price_change, 3, "operator", "policy-change", "DENIED")
    finally:
        db.close()
    first_bytes = path.stat().st_size
    reopen_ns, db = timed(lambda: factory(path))
    try:
        command(10, 0, 3, "operator", "target", "EXISTING")
        proof = []
        for cut in (1, 2, 3):
            for action in (*range(GROUPS), price_change):
                for rep in range(reps + 1):
                    ns, witness = timed(lambda: db.trace(action, cut))
                    assert witness == trace_oracle(action, cut)
                    if rep:
                        durations["history"].append(ns)
                proof.append(witness)
        for action in (0, 1, count - 1):
            journal = db.read_reviews(action)
            modes = ["full", "selective"] if action % GROUPS == 0 else ["full"]
            assert [tuple(r) for r in journal] == [
                (2, m, version_at(action % GROUPS, 2), expected(action, 2)) for m in modes
            ]
        replacements = db.replacements()
        assert replacements == [("p2", "p1"), ("v-0-2", "v-0-1"), ("v-0-3", "v-0-2")]
        observed = db.ledger()
        assert len(observed[0]) == len(observed[1]) == 2
        assert len(observed[2]) == 9 and all(r[0] != 4 for r in observed[2])
        assert calls[6]["receipt"] == calls[7]["receipt"] == calls[9]["receipt"]
    finally:
        db.close()
    reader = subprocess.run(
        [sys.executable, __file__, str(directory), "--inspect", engine, str(path)],
        capture_output=True,
        text=True,
        check=True,
    )
    restarted = json.loads(reader.stdout)
    assert restarted == {
        "ledger_sha256": digest(observed),
        "path_sha256": digest(trace_oracle(0, 2)),
        "replacements": [list(pair) for pair in replacements],
    }
    fixture_digest = digest(
        {
            "actions": [[a, binding(a), a % GROUPS] for a in range(count)],
            "paths": [lane(g) for g in range(GROUPS)],
            "edge_types": KINDS,
            "policy": POLICY,
            "grant": ["operator", "EXECUTE", "fixture"],
            "schedule": [[c["n"], c["action"], c["cut"]] for c in calls],
        }
    )
    return {
        "process_restart": restarted,
        "engine": engine,
        "nodes": size,
        "actions": count,
        "affected": len(expected_ids),
        "durations_ns": durations,
        "median_ms": {k: statistics.median(v) / 1e6 for k, v in durations.items()},
        "input_sha256": fixture_digest,
        "selection_sha256": digest(sorted(found)),
        "decisions_sha256": digest(starts | outcomes),
        "replacement_decisions_sha256": digest(final_map),
        "trace_sha256": digest(proof),
        "ledger_sha256": digest(observed),
        "trace": proof,
        "ledger": observed,
        "calls": calls,
        "seed_ns": seed_ns,
        "reopen_ns": reopen_ns,
        "close_before_restart_bytes": first_bytes,
        "final_bytes": path.stat().st_size,
        "revocation_ns": change2_ns,
        "replacement_and_policy_ns": change3_ns,
        "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }


def raw_hashes(output, size):
    return {engine: sha256((output / f"{size}-{engine}.json").read_bytes()).hexdigest() for engine in ENGINES}


def run(output, sizes, reps):
    output.mkdir(parents=True, exist_ok=True)
    summary = {
        "schema": "proofgate.equivalent-engines.v1",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "relate": relate.__version__,
        "sqlite": sqlite3.sqlite_version,
        "repetitions": reps,
        "durability": {"relate": "RELATE_DURABILITY_MODE=full", "sqlite": "WAL, synchronous=FULL"},
        "cells": [],
    }
    for i, size in enumerate(sizes):
        arms = {}
        for engine in ("relate", "sqlite") if i % 2 == 0 else ("sqlite", "relate"):
            args = [
                sys.executable,
                __file__,
                str(output),
                "--child",
                engine,
                str(size),
                "--repetitions",
                str(reps),
            ]
            child = subprocess.run(args, text=True, capture_output=True)
            if child.returncode:
                raise RuntimeError(child.stderr)
            raw = json.loads(child.stdout)
            (output / f"{size}-{engine}.json").write_text(json.dumps(raw, indent=2) + "\n")
            arms[engine] = raw
            print(size, engine, raw["median_ms"], flush=True)
        for key in (
            "input_sha256",
            "selection_sha256",
            "decisions_sha256",
            "trace_sha256",
            "ledger_sha256",
            "replacement_decisions_sha256",
        ):
            assert arms["relate"][key] == arms["sqlite"][key], (size, key)
        fields = (
            "median_ms",
            "seed_ns",
            "revocation_ns",
            "replacement_and_policy_ns",
            "process_peak_rss_kib",
            "final_bytes",
            "reopen_ns",
        )
        summary["cells"].append(
            {
                "nodes": size,
                "actions": raw["actions"],
                "affected": raw["affected"],
                "parity": True,
                "raw_sha256": raw_hashes(output, size),
                "engines": {name: {k: r[k] for k in fields} for name, r in arms.items()},
                "sha256": {key: raw[key] for key in raw if key.endswith("_sha256")},
            }
        )
        (output / "equivalent-engines.json").write_text(json.dumps(summary, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--inspect", nargs=2, metavar=("ENGINE", "STORE"))
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 1000, 10000, 100000])
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--child", nargs=2, metavar=("ENGINE", "SIZE"))
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("at least one measured repetition is required")
    os.environ["RELATE_DURABILITY_MODE"] = "full"
    if args.inspect:
        db = ENGINES[args.inspect[0]](Path(args.inspect[1]))
        try:
            print(
                json.dumps(
                    {
                        "ledger_sha256": digest(db.ledger()),
                        "path_sha256": digest(db.trace(0, 2)),
                        "replacements": db.replacements(),
                    }
                )
            )
        finally:
            db.close()
        return
    if args.child:
        with TemporaryDirectory() as tmp:
            print(json.dumps(measure_engine(args.child[0], int(args.child[1]), Path(tmp), args.repetitions)))
    else:
        run(args.output, args.sizes, args.repetitions)


if __name__ == "__main__":
    main()
