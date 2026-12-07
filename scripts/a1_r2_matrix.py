"""Capture the 13 native purchasing cuts through the candidate's CLI."""
from argparse import ArgumentParser
import csv
import json
import os
from pathlib import Path
import subprocess
import sys

import relate

from proofgate.a1_purchases import ALFA, ALFA_REPLACEMENT, BETA, POLICY

EVENTS = {
    ALFA: "REVOKE_ALFA", BETA: "REVOKE_BETA",
    POLICY: "POLICY_V2", ALFA_REPLACEMENT: "RENEW_ALFA_SHARED",
}
SEQUENCES = {
    "A": (ALFA, POLICY, ALFA_REPLACEMENT),
    "B": (POLICY, ALFA, ALFA_REPLACEMENT),
    "C": (ALFA, ALFA_REPLACEMENT),
    "D": (BETA,),
}
FIELDS = ("sequence", "step", "event", "order_id", "amount_cents", "state",
          "active_causes", "revoked_source", "effects", "receipts")
_DECISIONS = (
    "MATCH (a:Action {session_id:$session})-[:VERIFIED_BY]->(d:Decision {session_id:$session}) "
    "WHERE d.decision_id=a.current_decision_id "
    "RETURN a.action_id AS action_id, d.decision_id AS decision_id, d.status AS state, "
    "d.reason_codes_json AS causes, d.effective_at AS effective_at, "
    "d.knowledge_cutoff_sequence AS cutoff"
)


def command(root, name, session=None, **options):
    args = [sys.executable, "-B", "-m", "proofgate.a1_purchases_cli", "--data-dir", str(root), name]
    if session:
        args += ["--session-id", session]
    for key, value in options.items():
        args += ["--" + key.replace("_", "-")]
        if value is not True:
            args.append(value)
    result = subprocess.run(args, check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def ledger_count(db, label, params):
    return db.execute(f"MATCH (r:{label} {{session_id:$session,action_id:$action}}) "
                      "RETURN count(r) AS count", params).data()[0]["count"]


def native_cut(root, state, preview):
    params = {"session": state["session_id"]}
    with relate.connect(str(root / state["store_path"]), read_only=True) as db:
        rows = db.execute(_DECISIONS, params).data()
        if len(rows) != len(state["orders"]):
            raise AssertionError("Native current decisions do not cover all orders")
        ledger = {row["action_id"]: tuple(ledger_count(db, label, params | {"action": row["action_id"]})
                  for label in ("SimulatedExecution", "ExecutionReceipt")) for row in rows}
        reverse = db.execute(preview["cypher"], preview["parameters"]).data() if preview else []
    candidates = {(row["action_id"], row["decision_id"]) for row in (preview or {}).get("candidates", [])}
    if candidates != {(row["action_id"], row["decision_id"]) for row in reverse}:
        raise AssertionError("Current decision paths differ from direct Cypher")
    return {row["action_id"]: row for row in rows}, ledger, reverse


def observe(sequence, step, event, summary, detail, native, counts):
    decision = detail["decisions"][-1]["decision"]
    status = (summary["current_decision_id"], summary["state"], set(summary["reason_codes"]))
    if (status != (native["decision_id"], native["state"], set(json.loads(native["causes"])))
            or status != (decision["decision_id"], decision["status"], set(decision["reason_codes"]))
            or not detail["decisions"][-1]["coverage"]["complete"]):
        raise AssertionError("Current decision disagrees across Purchases and Relate")
    revoked = set()
    if "CERTIFICATE_REVOKED" in decision["reason_codes"]:
        revoked = {dep["id"] for check in detail["decisions"][-1]["checks"]
                   if "CERTIFICATE_REVOKED" in check["reason_codes"]
                   for dep in check["dependencies"] if dep["label"] == "SourceVersion"}
        routes = {route["version_id"] for route in detail["certificate_routes"]
                  if route["decision_id"] == decision["decision_id"]}
        if len(revoked) != 1 or not revoked <= routes:
            raise AssertionError("The revocation must have one exact version and a verified route")
    return {
        "sequence": sequence, "step": step, "event": EVENTS[event] if event else "START",
        "order_id": summary["order_id"], "amount_cents": summary["amount_cents"], "state": decision["status"],
        "active_causes": "|".join(sorted(decision["reason_codes"])),
        "revoked_source": next(iter(revoked), ""), "effects": counts[0], "receipts": counts[1],
    }


def sequence_cuts(out, name, events, observed):
    directory = out / name
    directory.mkdir(mode=0o700)
    root = directory / "relate"
    initial = command(root, "start")
    session = initial["session_id"]
    independent = next(row["current_decision_id"] for row in initial["orders"] if row["order_id"] == "OC103")
    history, semantics = [], []
    for step, version in enumerate((None, *events)):
        if version == ALFA_REPLACEMENT:
            written = command(root, "replace-certificate", session, scope="shared")
        elif version:
            written = command(root, "change", session, source_version_id=version)
        else:
            written = initial
        state = command(root, "state", session)
        if written != state or state["receipt_count"] or state["simulated_effect_count"]:
            raise AssertionError("Unexpected mutation or ledger effect when reopening")
        comparison = command(root, "compare", session)
        if comparison["store_sha256"] != state["store_sha256"]:
            raise AssertionError("Comparison changed the graph bytes")
        applied = state["events"][-1] if step else None
        report = command(root, "event", session, event_id=applied["event_id"]) if applied else None
        source = version or ALFA
        preview = command(root, "impact", session, source_version_id=source, active=True)
        native, ledger, reverse = native_cut(root, state, preview)
        details = {}
        cut = []
        for row in state["orders"]:
            action = row["action_id"]
            details[row["order_id"]] = command(root, "order", session, action_id=action)
            cut.append(observe(name, step, version, row, details[row["order_id"]], native[action], ledger[action]))
            if row["order_id"] == "OC103" and row["current_decision_id"] != independent:
                raise AssertionError("Services decision changed after an unrelated event")
        observed.writerows(cut)
        semantics.append([{key: value for key, value in row.items() if key not in {"sequence", "step", "event"}}
                          for row in cut])
        history.append(applied)
        (directory / f"{step:02d}.json").write_text(json.dumps({
            "state": state, "event": report, "details": details, "comparison": comparison,
            "preview": preview, "native_decisions": native, "native_reverse": reverse,
            "native_decision_query": _DECISIONS, "native_parameters": {"session": session},
        }, indent=2, sort_keys=True) + "\n")
        print(f"{name} {step} {EVENTS.get(version, 'START')} {session} {state['store_sha256']}", flush=True)
    return semantics, history


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    os.umask(0o077)
    out = options.output
    out.mkdir(mode=0o700)
    results = {}
    with (out / "observado.csv").open("w", encoding="utf-8", newline="") as stream:
        observed = csv.DictWriter(stream, FIELDS)
        observed.writeheader()
        for name, events in SEQUENCES.items():
            results[name] = sequence_cuts(out, name, events, observed)
    (a, a_events), (b, b_events) = results["A"], results["B"]
    if a[-2:] != b[-2:] or a_events[1]["source_version_id"] == b_events[1]["source_version_id"]:
        raise SystemExit("Event order changed equivalent decisions")
    if [event["effective_at"] for event in a_events[1:]] != [event["effective_at"] for event in b_events[1:]]:
        raise SystemExit("A and B use different clock cuts")
    print("13 persistent cuts. A and B converge at both equivalent cuts.", flush=True)


if __name__ == "__main__":
    main()
