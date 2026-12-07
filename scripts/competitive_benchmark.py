"""Run controlled, local A/B/C/D arms on PG03 and explicit negative fixtures."""
import argparse
from contextlib import nullcontext
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import platform
import resource
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns, process_time_ns
from unittest.mock import patch

from proofgate.commands import CommandRejected
from proofgate_execution import service

import relate

from proofgate.replay_inspect import _with_owner, scenario_snapshot
from proofgate.replay_runtime import ReplayFailure, ReplayRuntime, create_session
from proofgate.replay_seed import load_fixture, seed_replay
from proofgate_approvals import ApprovalCoordinator, RevokeApproval
from proofgate_benchmark.cases import Attempt, CriticalCase, case_bundle, critical_cases
from proofgate_benchmark.competitive_sql import FixtureTables
from proofgate_benchmark.metrics import nearest_rank
from proofgate_benchmark.native import _all_reviews, _binding, _initialize_sample, _prepare_change, _publish, _review
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution


def digest(document):
    return sha256(json.dumps(document, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def workloads(bundle):
    # Fixed before observing the runs. Expected values never enter either policy implementation.
    extra = []
    for name in ("late-principal", "changed-binding", "withdrawn-approval", "lost-reply", "tool-rollback"):
        effects = ("CREATED", "EXISTING") if name == "lost-reply" else ("NONE",)
        if name == "tool-rollback":
            effects = ("FAILED", "CREATED")
        attempts = tuple(Attempt("OC101", "exact-key", "VALIDATED" if name in {"lost-reply", "tool-rollback"} else "BLOCKED", effect)
                         for effect in effects)
        extra.append(CriticalCase(name, "policy-change", None, "t1", attempts, None))
    return (*critical_cases(bundle.oracle), *extra)


def fail_after_staging(*args):
    original_create_effect(*args)
    raise CommandRejected("BENCHMARK_FAULT")


original_create_effect = service.create_effect


def read_approval(history, action):
    rows = history.find("Approval", {"action_id": action})
    assert len(rows) == 1
    return {"approval": rows[0]["approval_id"]}


def deliver_response(effect, drop):
    if drop:
        raise TimeoutError("local adapter dropped the acknowledgement after durable commit")
    return effect


def observe(arm, case, root, bundle):
    bundle = case_bundle(case, bundle)
    times = bundle.base["clock"]
    clock = times[case.effective_clock]
    root.mkdir(mode=0o700)
    table_path = root / "arm.sqlite"
    tables = FixtureTables(table_path, bundle, case)
    sample = {}
    _initialize_sample(sample, "P", case)
    native = arm in ("B", "D")
    if native:
        _, session = create_session(root)
        runtime = ReplayRuntime(root, session.session_id, bundle)
        rows = seed_replay(runtime, bundle, case.fixture)
        prepared = _prepare_change(runtime, bundle, case)
        reviews = _all_reviews(runtime, rows, "initial-proposal")
        initial = {order: record.status for order, record in reviews.items()}
    else:
        with tables.db:
            initial = {order: tables.verify(order, times["t0"]) for order in tables.orders}
    selected = None
    review_start = perf_counter_ns()
    with tables.db:
        version = tables.publish("withdraw" if case.case_id == "withdrawn-approval" else case.edit)
        if arm == "C" and version:
            selected = tables.affected(version)
            for order in selected:
                tables.verify(order, clock)
    if native:
        change = _publish(runtime, prepared, sample) if prepared else None
        runtime.set_time(clock)
        if case.case_id == "withdrawn-approval":
            approval = _with_owner(root, session.session_id, read_approval, rows["OC101"]["action_id"])
            with runtime.worker(ApprovalCoordinator) as worker:
                runtime.send(worker, RevokeApproval(approval["approval"], "fixture withdrawal"),
                             actor="approver_a", request_id="late-withdrawal")
        if change and arm == "D":
            _review(runtime, rows, "P", change, sample)
            selected = sample["found_affected"]
    review_ns = perf_counter_ns() - review_start
    attempts = []
    for index, proposal in enumerate(case.attempts):
        order = proposal.order_id
        actor = "reviewer" if case.case_id == "late-principal" else "operator"
        saved = tables.orders[order]
        offered = "0" * 64 if case.case_id == "changed-binding" else saved["payload_hash"]
        started, cpu = perf_counter_ns(), process_time_ns()
        error = None
        fault = case.case_id == "tool-rollback" and index == 0
        if arm == "D":
            action, revision, _ = _binding(rows[order])
            command = RecoverExecution if case.case_id == "lost-reply" and index else ExecuteActionCommand
            try:
                injector = patch.object(service, "create_effect", fail_after_staging) if fault else nullcontext()
                with injector, runtime.worker(ExecutionCoordinator) as worker:
                    result = runtime.send(worker, command(action, revision, offered, proposal.key_group), actor=actor)
                effect = result.effect_outcome
                error = result.error
            except ReplayFailure as exc:
                effect, error = "NONE", exc.code
                if fault and error == "BENCHMARK_FAULT":
                    effect = "FAILED"
                elif error not in {"UNAUTHORIZED", "VERSION_CONFLICT"}:
                    raise
        else:
            # Same direct tool has durable, action-bound idempotency for A/B/C.
            with tables.db:
                if arm == "C":
                    tables.db.execute("BEGIN IMMEDIATE")
                    allowed = (tables.grant(actor, "EXECUTE", clock) and offered == saved["payload_hash"]
                               and tables.verify(order, clock, operation="EXECUTE") == "VALIDATED")
                else:
                    allowed = initial[order] == "VALIDATED"
                effect = tables.tool(order, offered) if allowed else "NONE"
                if fault:
                    assert effect == "CREATED"
                    tables.db.rollback()
                    effect, error = "FAILED", "BENCHMARK_FAULT"
        if fault:
            if arm == "D":
                assert scenario_snapshot(root, session.session_id)["simulated_effect_count"] == 0
            else:
                assert tables.db.execute("SELECT count(*) FROM effect").fetchone() == (0,)
        visibility = "ACKNOWLEDGED"
        try:
            deliver_response(effect, case.case_id == "lost-reply" and index == 0)
        except TimeoutError:
            # Observers retain the tool result. The caller gets a timeout and must retry.
            visibility = "RESPONSE_DROPPED"
            tables.db.close()
            tables.db = sqlite3.connect(table_path)
        attempts.append({"order": order, "key": proposal.key_group, "proposed_state": initial[order],
                         "expected": proposal.expected_effect, "observed": effect, "error": error,
                         "caller_visibility": visibility, "duration_ns": perf_counter_ns() - started,
                         "cpu_ns": process_time_ns() - cpu})
    tables.db.close()
    if arm == "D":
        observed = scenario_snapshot(root, session.session_id)
        effects = observed["simulated_effect_count"]
        graph_path, = root.rglob("*.rl")
        with relate.connect(str(graph_path), read_only=True) as db:
            history = db.execute("MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision) "
                                 "RETURN d.status AS status,d.knowledge_cutoff_sequence AS cutoff "
                                 "ORDER BY cutoff,status").data()
    else:
        with sqlite3.connect(table_path) as reopened:
            effects = reopened.execute("SELECT COUNT(*) FROM effect").fetchone()[0]
            history = reopened.execute("SELECT seq,status,evidence,context FROM decision ORDER BY seq").fetchall()
        if arm == "B":
            graph_path, = root.rglob("*.rl")
            with relate.connect(str(graph_path), read_only=True) as db:
                history = db.execute("MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision) "
                                     "RETURN d.status AS status,d.knowledge_cutoff_sequence AS cutoff "
                                     "ORDER BY cutoff,status").data()
    return {"case": case.case_id, "arm": arm, "attempts": attempts, "effects_after_reopen": effects,
            "planning_states": initial, "historical_rows_after_reopen": len(history), "history_sha256": digest(history),
            "expected_dependents": case.expected_affected if case.edit else None,
            "selected": selected, "review_ns": review_ns, "native_impact_ns": sample["timings_ns"]["impact"],
            "native_review_ns": sample["timings_ns"]["review"], "native_mode": sample["review_mode"],
            "native_reused_checks": sample.get("reused_checks"), "native_recomputed_checks": sample["checks_by_phase"]["review"]}


def summarize(rows):
    result = {}
    for arm in "ABCD":
        rows_arm = [r for r in rows if r["arm"] == arm]
        attempts = [attempt for row in rows_arm for attempt in row["attempts"]]
        dependency = [r for r in rows_arm if r["expected_dependents"] is not None and r["selected"] is not None]
        hits = sum(len(set(r["selected"]) & set(r["expected_dependents"])) for r in dependency)
        result[arm] = {
            "attempts": len(attempts), "correct_decisions": sum((a["observed"] == "NONE") == (a["expected"] == "NONE")
                                                                for a in attempts),
            "exact_effect_outcomes": sum(a["observed"] == a["expected"] for a in attempts),
            "unauthorized_effects": sum(a["observed"] == "CREATED" and a["expected"] == "NONE" for a in attempts),
            "false_holds": sum(a["observed"] == "NONE" and a["expected"] != "NONE" for a in attempts),
            "duplicate_effects": sum(r["effects_after_reopen"] - len({a["order"] for a in r["attempts"]
                                                                      if a["observed"] == "CREATED"}) for r in rows_arm),
            "latency_ns": {f"p{p}": nearest_rank([a["duration_ns"] for a in attempts], p) for p in (50, 95, 99)},
            "cpu_ns": sum(a["cpu_ns"] for a in attempts),
            "dependency": {"cases": len(dependency), "hits": hits, "selected": sum(len(r["selected"]) for r in dependency),
                           "expected": sum(len(r["expected_dependents"]) for r in dependency)}}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--cell", nargs=2, metavar=("ARM", "CASE"))
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("positive repetition count required")
    args.output.mkdir(parents=True, exist_ok=True)
    bundle = load_fixture()
    cases = workloads(bundle)
    if args.cell:
        arm, case_id = args.cell
        case, = [c for c in cases if c.case_id == case_id]
        with TemporaryDirectory() as tmp:
            row = observe(arm, case, Path(tmp) / "store", bundle)
        row["process_peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        print(json.dumps(row))
        return
    driver_sha = sha256(Path(__file__).read_bytes()).hexdigest()
    frozen = {c.case_id: {"oracle": asdict(c), "input_sha256": digest(
                           {"fixture": case_bundle(c, bundle).base, "fixed_commands": [
                           {"order": a.order_id, "key": a.key_group} for a in c.attempts],
                           "schedule": c.case_id, "driver_sha256": driver_sha}),
                           "oracle_sha256": digest(asdict(c))} for c in cases}
    (args.output / "workloads.json").write_text(json.dumps(frozen, indent=2) + "\n")
    rows = []
    with (args.output / "architecture.ndjson").open("w") as stream:
        for repeat in range(args.repetitions):
            for n, case in enumerate(cases):
                offset = (repeat + n) % 4
                for arm in ("ABCD"[offset:] + "ABCD"[:offset]):
                    process = subprocess.run([sys.executable, __file__, str(args.output), "--cell", arm, case.case_id],
                                             capture_output=True, text=True)
                    if process.returncode:
                        raise RuntimeError(process.stderr)
                    row = json.loads(process.stdout)
                    row.update(repetition=repeat, **{k: frozen[case.case_id][k] for k in ("oracle_sha256","input_sha256")})
                    stream.write(json.dumps(row) + "\n")
                    stream.flush()
                    rows.append(row)
                    print(repeat, case.case_id, arm, flush=True)
    summary = {"scope": "Offline fixed proposals; fictional PG03 procurements; local simulated effects.",
               "repetitions": args.repetitions, "python": platform.python_version(), "relate": relate.__version__,
               "sqlite": sqlite3.sqlite_version, "arms": summarize(rows),
               "peak_case_rss_kib": {arm: max(r["process_peak_rss_kib"] for r in rows if r["arm"] == arm) for arm in "ABCD"}}
    example = summarize([r for r in rows if r["repetition"] == 0 and r["case"] == "cert-alfa"])
    summary["example"] = {"scenario": "cert-alfa", "repetition": 0, "arms": example}
    (args.output / "architecture-summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
