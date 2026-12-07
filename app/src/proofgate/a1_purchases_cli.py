"""Run or inspect the fictional four-order Taller Norte candidate."""
from argparse import ArgumentParser
from dataclasses import asdict
import json
from pathlib import Path

from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution

from .a1_purchases import ALFA, Purchases
from .commands import CommandRejected
from .replay import _target
from .replay_runtime import ReplayFailure, ReplayRuntime, replay_directory


def _expected(condition, code):
    if not condition:
        raise ReplayFailure(code, "The historical purchasing replay diverged from its acceptance criteria.")


def _exercise_ledger(room, session, after):
    """Drive the existing v1 fictional gateway with a fixed acceptance script."""
    orders = {row["order_id"]: room.order(session, row["action_id"]) for row in after["orders"]}
    runtime = ReplayRuntime(room.root, session, room.bundle)
    runtime.set_time(room.bundle.base["clock"]["t2"])
    denied = ExecuteActionCommand(*_target(orders["OC101"]), "taller-norte-OC101")
    allowed = (*_target(orders["OC102"]), "taller-norte-OC102")
    with runtime.worker(ExecutionCoordinator) as owner:
        blocked = runtime.send(owner, denied)
        _expected(blocked.effect_outcome == "NONE" and blocked.action_state == "BLOCKED"
                  and blocked.receipt is None and blocked.decision is not None
                  and "CERTIFICATE_REVOKED" in blocked.decision.decision.reason_codes, "REVOKED_ORDER_NOT_BLOCKED")
        created = runtime.send(owner, ExecuteActionCommand(*allowed))
        retried = runtime.send(owner, ExecuteActionCommand(*allowed))
    with runtime.worker(ExecutionCoordinator) as owner:
        recovered = runtime.send(owner, RecoverExecution(*allowed))
    _expected((created.effect_outcome, retried.effect_outcome, recovered.effect_outcome)
              == ("CREATED", "EXISTING", "EXISTING")
              and created.receipt is not None and created.receipt == retried.receipt == recovered.receipt,
              "HISTORICAL_RECEIPT_MISMATCH")
    closed = room.state(session)
    _expected(closed["receipt_count"] == closed["simulated_effect_count"] == 1
              and room.order(session, orders["OC101"]["action_id"])["receipt"] is None
              and room.order(session, orders["OC102"]["action_id"])["receipt"] == asdict(created.receipt),
              "HISTORICAL_LEDGER_MISMATCH")
    return {"attempts": {label: asdict(outcome) for label, outcome in
                         (("blocked", blocked), ("created", created), ("retry", retried), ("reopened", recovered))},
            "closed": closed}


def milestone(room, *, with_replacement=False):
    baseline = room.start()
    session = baseline["session_id"]
    impact = room.impact(session, ALFA)
    after = room.change(session, ALFA)
    expected = room.bundle.oracle["observations"]
    _expected({row["order_id"]: row["state"] for row in baseline["orders"]}
              == expected["baseline"]["statuses"], "BASELINE_MISMATCH")
    _expected(impact["coverage_status"] == "COMPLETE" and
              {row["order_id"] for row in impact["candidates"]}
              == set(expected["alfa-pending"]["impacted_order_ids"]), "IMPACT_MISMATCH")
    _expected({row["order_id"]: row["state"] for row in after["orders"]}
              == expected["alfa-revalidated"]["statuses"], "REVALIDATION_MISMATCH")
    _expected(not after["receipt_count"] and not after["simulated_effect_count"], "NONEMPTY_LEDGER")
    with replay_directory(room.root, create=False):
        evidence = _exercise_ledger(room, session, after)
    _expected(room.impact(session, ALFA)["candidates"] == impact["candidates"], "REOPENED_IMPACT_MISMATCH")
    if with_replacement:
        evidence["closed"] = room.replace_certificate(session)
    return {"profile": "historical-fictional-replay", "protected_demo": "NOT_RUN",
            "baseline": baseline, "impact": impact, "after_change": after, **evidence}


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    replay = commands.add_parser("milestone", help="Run the historical fictional replay, including one simulated receipt.")
    replay.add_argument("--with-replacement", action="store_true", help="Finish by revalidating OC104 with Alfa V2.")
    commands.add_parser("start", help="Create a new four-order baseline.")
    serve = commands.add_parser("serve", help="Open the loopback Decision Center.")
    serve.add_argument("--port", type=int, default=3000)
    serve.add_argument("--frozen", action="store_true")
    for name in ("state", "impact", "order", "change", "replace-certificate", "event", "compare"):
        command = commands.add_parser(name)
        command.add_argument("--session-id", required=True)
        if name in ("impact", "change"):
            command.add_argument("--source-version-id", required=True)
        if name == "impact":
            command.add_argument("--active", action="store_true", help="Inspect the current cut instead of the initial cut.")
        if name == "event":
            command.add_argument("--event-id", required=True)
        if name == "replace-certificate":
            command.add_argument("--scope", choices=("individual", "shared"), default="individual")
        if name == "order":
            command.add_argument("--action-id", required=True)
    args = parser.parse_args(argv)
    room = Purchases(args.data_dir, frozen=getattr(args, "frozen", False))
    try:
        match args.command:
            case "serve":
                from .a1_purchases_http import create_app
                from .local_server import serve_local

                serve_local(args.port, lambda: create_app(room, args.port))
                return 0
            case "milestone":
                result = milestone(room, with_replacement=args.with_replacement)
            case "start":
                result = room.start()
            case "state":
                result = room.state(args.session_id)
            case "impact":
                result = room.impact(args.session_id, args.source_version_id, args.active)
            case "event":
                result = room.event(args.session_id, args.event_id)
            case "compare":
                result = room.comparison(args.session_id)
            case "order":
                result = room.order(args.session_id, args.action_id)
            case "change":
                result = room.change(args.session_id, args.source_version_id)
            case "replace-certificate":
                result = room.replace_certificate(args.session_id, args.scope)
    except (ReplayFailure, CommandRejected, OSError, ValueError) as error:
        print(json.dumps({"error": getattr(error, "code", "SESSION_UNAVAILABLE")}))
        return 1
    print(json.dumps(result, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
