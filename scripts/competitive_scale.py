"""Measure a generated Relate dependency projection; the full gateway runs in competitive_benchmark.py."""
import argparse
import hashlib
import json
import platform
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter_ns

import relate


FULL = ("MATCH (s:Evidence)<-[:USES]-(d:Decision)<-[:HAS]-(a:Action) "
        "RETURN a.id AS id, d.amount AS amount, s.valid AS valid, s.threshold AS threshold")
SELECT = FULL.replace("(s:Evidence)", "(s:Evidence {id:$source})")
SINGLE_SCAN = FULL.replace("(a:Action)", "(a:Action {id:$action})")
SINGLE = ("MATCH (a:Action {id:$action})-[:HAS]->(d:Decision)-[:USES]->(s:Evidence) "
          "RETURN a.id AS id, d.amount AS amount, s.valid AS valid, s.threshold AS threshold")


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def timed(call):
    start = perf_counter_ns()
    result = call()
    return perf_counter_ns() - start, result


def evaluate(row):
    return row["valid"] and row["amount"] <= row["threshold"]


def cell(size, indexed):
    n_actions = (size - 10) // 2
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "load.rl"
        db = relate.connect(str(path))
        start = perf_counter_ns()
        try:
            for group in range(10):
                db.execute("CREATE (:Evidence {id:$id,valid:true,threshold:500})", {"id": group})
                for offset in range(group, n_actions, 5000):
                    ids = list(range(offset, min(offset + 5000, n_actions), 10))
                    db.execute("MATCH (s:Evidence {id:$id}) UNWIND $ids AS i "
                               "CREATE (a:Action {id:i})-[:HAS]->(d:Decision {amount:i % 1000})-[:USES]->(s)",
                               {"id": group, "ids": ids})
            if indexed:
                db.execute("CREATE RANGE INDEX action_by_id FOR (a:Action) ON (a.id)")
            assert db.execute("MATCH (n) RETURN count(n) AS n").data() == [{"n": size}]
            baseline = {r["id"]: evaluate(r) for r in db.execute(FULL).data()}
            assert len(baseline) == n_actions
            db.execute("MATCH (s:Evidence {id:0}) SET s.valid=false")
        finally:
            db.close()
        build_ns = perf_counter_ns() - start
        stored_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        elapsed, db = timed(lambda: relate.connect(str(path), read_only=True))
        samples = []
        try:
            first_read_ns, restored = timed(lambda: db.execute("MATCH (s:Evidence {id:0}) RETURN s.valid AS valid").data())
            assert restored == [{"valid": False}]
            for repeat in range(8):
                projections = {}
                for kind in (["full", "selective"] if repeat % 2 else ["selective", "full"]):
                    query = FULL if kind == "full" else SELECT
                    params = {} if kind == "full" else {"source": 0}
                    read_ns, candidates = timed(lambda: db.execute(query, params).data())
                    evaluate_ns, delta = timed(lambda: {row["id"]: evaluate(row) for row in candidates})
                    projections[kind] = baseline | delta
                    assert len(delta) == (n_actions if kind == "full" else len(range(0, n_actions, 10)))
                    samples.append({"repetition": repeat, "warmup": repeat == 0, "arm": kind, "query_ns": read_ns,
                                    "evaluate_ns": evaluate_ns, "query_and_evaluate_ns": read_ns + evaluate_ns,
                                    "reevaluated_actions": len(delta)})
                assert projections["selective"] == projections["full"]
                queries = [("single_projected_authorization_ns", SINGLE), ("source_first_single_ns", SINGLE_SCAN)]
                for name, query in (queries if repeat % 2 else reversed(queries)):
                    auth_ns, allowed = timed(lambda: evaluate(db.execute(query, {"action": 0}).data()[0]))
                    assert not allowed
                    samples[-1][name] = auth_ns
        finally:
            db.close()
        assert stored_sha == hashlib.sha256(path.read_bytes()).hexdigest()
        return {"nodes": size, "indexed": indexed, "actions": n_actions, "edges": n_actions * 2, "affected": len(range(0, n_actions, 10)),
                "input_sha256": digest({"sources": 10, "rows": [(i, i % 10, i % 1000) for i in range(n_actions)],
                                        "threshold": 500, "revoked": 0}), "result_sha256": digest(projections["full"]),
                "graph_sha256": stored_sha, "file_bytes": path.stat().st_size, "build_seed_check_and_close_ns": build_ns,
                "reopen_ns": elapsed, "first_read_ns": first_read_ns,
                "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "samples": samples}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sizes", nargs="+", type=int, default=[100, 1000, 10000, 100000])
    parser.add_argument("--child", type=int)
    parser.add_argument("--without-index", action="store_true")
    args = parser.parse_args()
    if args.child:
        print(json.dumps(cell(args.child, not args.without_index)))
        return
    result = {"platform": platform.platform(), "architecture": platform.machine(), "python": platform.python_version(),
              "relate": relate.__version__, "queries": {"full": FULL, "selective": SELECT, "single": SINGLE, "source_first_single": SINGLE_SCAN}, "cells": []}
    for size in args.sizes:
        process = subprocess.run([sys.executable, __file__, str(args.output), "--child", str(size),
                                  *(["--without-index"] if args.without_index else [])],
                                 check=True, capture_output=True, text=True)
        result["cells"].append(json.loads(process.stdout))
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print("measured", size, flush=True)


if __name__ == "__main__":
    main()
