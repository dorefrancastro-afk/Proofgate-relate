"""Collect independent R3 observations from the native Python Relate services."""
from argparse import ArgumentParser
from datetime import datetime, timedelta
from pathlib import Path
import csv
import json
import os

from proofgate.a1_purchases import ALFA, POLICY, Purchases
from proofgate.replay import _target
from proofgate.replay_runtime import ReplayRuntime
from proofgate.replay_seed import _scope, _source, _sources
from proofgate_approvals import ApprovalCoordinator, Approve
from proofgate_evaluation import EvaluationCoordinator, VerifyAction
from proofgate_execution import ExecutionCoordinator, PublishChange
from proofgate_graph import GraphCoordinator
from scripts.a1_r2_matrix import FIELDS, SEQUENCES, native_cut, observe, sequence_cuts
from scenarios import EXTRA_THRESHOLDS

THRESHOLDS = (20000, 24999, 25000, 25001, 35000, 37999, 38000, 38001, 40000, 44999, 45000, 50000)
ALTERNATIVES = {"R_NONE": (False, False), "R_SECOND_APPROVAL_ONLY": (True, False),
                "R_RENEW_ONLY": (False, True), "R_BOTH": (True, True)}


def threshold(purchases, root, session, cents):
    runtime = ReplayRuntime(root, session, purchases.bundle)
    runtime.set_time(purchases.bundle.base["clock"]["t1"])
    sources = _sources(purchases.bundle)
    original = sources[POLICY]
    draft = original | {"source_version_id": f"policy-operations-hypothesis-{cents}",
                        "data": original["data"] | {"second_approval_above_cents": cents}}
    scope, _ = _scope(purchases.bundle, "scope-operations-r2", sources)
    with runtime.worker(GraphCoordinator) as worker:
        runtime.send(worker, _source(draft, purchases.bundle.version, supersedes="policy-operations-v1"),
                     actor="publisher", setup=True)
        runtime.send(worker, scope, actor="publisher", setup=True)
    with runtime.worker(ExecutionCoordinator) as worker:
        runtime.send(worker, PublishChange(draft["source_version_id"], "scope-operations-r2"), actor="publisher")
    selected = [purchases.order(session, row["action_id"]) for row in purchases.state(session)["orders"]
                if row["order_id"] != "OC103"]
    with runtime.worker(EvaluationCoordinator) as worker:
        for order in selected:
            runtime.send(worker, VerifyAction(*_target(order)))
    return {"hypothetical_version": draft["source_version_id"], "threshold_cents": cents}


def second_approval(purchases, root, session, at):
    runtime = ReplayRuntime(root, session, purchases.bundle)
    runtime.set_time(at)
    row = next(row for row in purchases.state(session)["orders"] if row["order_id"] == "OC101")
    order = purchases.order(session, row["action_id"])
    proposal = order["proposal_id"]
    with runtime.worker(ApprovalCoordinator) as worker:
        runtime.send(worker, Approve(order["action_id"], proposal, order["action_revision"], order["payload_hash"], None),
                     actor="approver_b", request_id="r3-hypothetical-independent-approval")
    with runtime.worker(EvaluationCoordinator) as worker:
        runtime.send(worker, VerifyAction(*_target(order)))


def recovery(purchases, root, session, approve, renew):
    purchases.change(session, ALFA)
    purchases.change(session, POLICY)
    baseline = purchases.state(session)
    at = datetime.fromisoformat(baseline["events"][-1]["effective_at"]) + timedelta(minutes=1)
    if renew:
        purchases.replace_certificate(session, scope="shared")
    if approve:
        second_approval(purchases, root, session, at)
    return {"baseline": baseline["store_sha256"], "second_approval": approve, "renew_alfa": renew,
            "comparison_time": at.isoformat()}


def observe_hypothesis(directory, sequence, label, observed, prepare, *args):
    directory.mkdir(mode=0o700, parents=True)
    root = directory / "relate"
    purchases = Purchases(root)
    session = purchases.start()["session_id"]
    preparation = prepare(purchases, root, session, *args)
    state = purchases.state(session)
    native, ledger, _ = native_cut(root, state, None)
    details = {}
    for row in state["orders"]:
        action = row["action_id"]
        detail = purchases.order(session, action)
        details[row["order_id"]] = detail
        result = observe(sequence, 0, None, row, detail, native[action], ledger[action])
        observed.writerow(result | {"event": label})
    (directory / "cut.json").write_text(json.dumps({"preparation": preparation, "state": state,
                                                  "details": details, "native": native}, indent=2) + "\n")
    print(sequence, session, state["store_sha256"], flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    target = parser.parse_args().output
    os.umask(0o077)
    target.mkdir(mode=0o700)
    with (target / "python.csv").open("w", newline="", encoding="utf-8") as stream:
        observed = csv.DictWriter(stream, FIELDS)
        observed.writeheader()
        converged = {}
        for group, events in SEQUENCES.items():
            converged[group], _ = sequence_cuts(target, group, events, observed)
        if converged["A"][-2:] != converged["B"][-2:]:
            raise AssertionError("Equivalent sequences diverged")
        for cents in THRESHOLDS:
            key = f"U{cents}"
            observe_hypothesis(target / key, key, "PREVIEW_THRESHOLD", observed, threshold, cents)
        for key, args in ALTERNATIVES.items():
            observe_hypothesis(target / key, key, "PREVIEW_RECOVERY", observed, recovery, *args)
    with (target / "python-extra.csv").open("w", newline="", encoding="utf-8") as stream:
        observed = csv.DictWriter(stream, FIELDS)
        observed.writeheader()
        for cents in EXTRA_THRESHOLDS:
            key = f"U{cents}"
            observe_hypothesis(target / "extra" / key, key, "PREVIEW_THRESHOLD", observed, threshold, cents)


if __name__ == "__main__":
    main()
