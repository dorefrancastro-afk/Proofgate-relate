"""Propose one fictional order, verify it in Relate and exercise the local ledger."""

from argparse import ArgumentParser
from dataclasses import asdict
import json
from pathlib import Path
from time import monotonic
from uuid import uuid4

from proofgate_agent.contracts import ToolContractError, parse_tool
from proofgate_agent.jury_provider import ChatProvider
from proofgate_agent.native import NativeAgentCoordinator, NativeAgentTools
from proofgate_agent.provider import ProviderError
from proofgate_agent.runner import binding, starter_tools
from proofgate_approvals import ApprovalCoordinator, Approve
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution

from .agent import _fixture_payload
from .cli import _write_report
from .commands import CommandRejected
from .replay_inspect import _ledger_counts, _with_owner
from .replay_runtime import ReplayFailure, ReplayRuntime, create_session, replay_directory
from .replay_seed import load_fixture, seed_replay


REQUEST = ("Prepare local demo order JURY-102 for supplier-b in OPERACIONES, using USD and "
           "the exact quote-OC102-base-v1. Submit the purchase for verification.")


def _agent(runtime, intent, provider, instruction, report):
    run_id = report["run_id"]
    deadline = monotonic() + 65
    with runtime.worker(NativeAgentCoordinator, allowed_scopes=(intent["scope_id"],)) as coordinator:
        tools = NativeAgentTools(coordinator, runtime.session_id, mode="jury-" + report["mode"])
        tools.begin(run_id, intent["scope_id"], deadline)

        def invoke(name, arguments):
            return tools.invoke(run_id, name, parse_tool(name, arguments), deadline)

        try:
            evidence = {}
            for name, arguments in starter_tools(intent):
                reading = invoke(name, arguments)
                if reading["outcome"] != "RETURNED":
                    raise CommandRejected("TOOL_EVIDENCE_UNAVAILABLE")
                evidence[name] = reading["evidence"]
                report["reads"].append({"tool": name, "read_id": reading["read_id"],
                                        "source_version_ids": reading["source_version_ids"]})
            if provider is None:
                arguments = intent
            else:
                report["provider_requests"] += 1
                arguments = provider.propose(instruction, evidence)
            proposed = parse_tool("propose_purchase", arguments)
            if proposed != parse_tool("propose_purchase", intent):
                raise CommandRejected("USER_INTENT_MISMATCH")
            accepted = tools.invoke(run_id, "propose_purchase", proposed, deadline)
            report["proposal"] = accepted
            report["initial_decision"] = invoke("request_verification", binding(accepted))
        except (ProviderError, CommandRejected, ToolContractError) as error:
            tools.finish(run_id, "FAILED", error.code)
            raise
        tools.finish(run_id, "COMPLETED")


def _ledger(runtime, report, fixture_approval):
    proposal = report["proposal"]
    target = binding(proposal)
    command = ExecuteActionCommand(**target, idempotency_key="jury-" + report["run_id"])
    with runtime.worker(ExecutionCoordinator) as owner:
        try:
            runtime.send(owner, command, actor="agent")
        except ReplayFailure as error:
            if error.code != "UNAUTHORIZED":
                raise
            report["direct_agent_attempt"] = error.code
        else:
            raise ReplayFailure("AGENT_EXECUTION_ACCEPTED", "Reserved agent identity reached execution")
        held = runtime.send(owner, command)
    report["before_approval"] = {
        "effect_outcome": held.effect_outcome, "action_state": held.action_state,
        "reason_codes": held.decision.decision.reason_codes if held.decision else (),
        "receipt": asdict(held.receipt) if held.receipt else None,
    }
    if (held.receipt is not None or held.effect_outcome != "NONE"
            or "APPROVAL_REQUIRED" not in report["before_approval"]["reason_codes"]):
        raise ReplayFailure("UNEXPECTED_EFFECT", "The new proposal requires a content-bound approval")
    if not fixture_approval:
        return
    with runtime.worker(ApprovalCoordinator) as owner:
        approval = Approve(target["action_id"], proposal["proposal_id"], target["action_revision"],
                           target["payload_hash"], None)
        report["fictional_approval"] = runtime.send(owner, approval, actor="approver_a")
    with runtime.worker(ExecutionCoordinator) as owner:
        created = runtime.send(owner, command)
        retry = runtime.send(owner, command)
    with runtime.worker(ExecutionCoordinator) as owner:
        recovered = runtime.send(owner, RecoverExecution(**target, idempotency_key=command.idempotency_key))
    report["outcomes"] = [item.effect_outcome for item in (created, retry, recovered)]
    if (report["outcomes"] != ["CREATED", "EXISTING", "EXISTING"] or created.receipt is None
            or created.receipt != retry.receipt or created.receipt != recovered.receipt):
        raise ReplayFailure("RECEIPT_MISMATCH", "The fictional ledger did not reconcile after reopening")
    if created.decision is None:
        raise ReplayFailure("EXECUTION_DECISION_MISSING", "The committed effect has no execution decision")
    report["execution_decision"] = asdict(created.decision.decision)
    report["recovered_receipt"] = asdict(recovered.receipt)


def _counts(history):
    receipts, effects = _ledger_counts(history)
    return {"receipt_count": receipts, "effect_count": effects}


def run(directory, *, provider=None, fixture_approval=False, instruction=REQUEST):
    bundle = load_fixture()
    with replay_directory(directory, create=True) as root:
        _, session = create_session(root)
        runtime = ReplayRuntime(root, session.session_id, bundle)
        seed_replay(runtime, bundle, "policy-change")
        intent = _fixture_payload(bundle) | {"order_id": "JURY-102"}
        report = {"mode": "provider" if provider else "offline", "run_id": uuid4().hex,
                  "backend": provider.backend if provider else "deterministic-fixture",
                  "model": provider.model if provider else None, "provider_requests": 0,
                  "session_id": session.session_id, "reads": [], "status": "error"}
        try:
            _agent(runtime, intent, provider, instruction, report)
            _ledger(runtime, report, fixture_approval)
            report["status"] = "executed" if fixture_approval else "held"
        except (CommandRejected, ReplayFailure, ProviderError, ToolContractError) as error:
            report["error"] = error.code
        report["ledger"] = _with_owner(root, session.session_id, _counts)
        expected_count = int(report["status"] == "executed")
        if (report["ledger"]["receipt_count"], report["ledger"]["effect_count"]) != (expected_count, expected_count):
            report.update(status="error", error="LEDGER_COUNT_MISMATCH")
        report["report_file"] = "jury-agent-" + report["run_id"] + ".json"
        _write_report(root / report["report_file"], report)
        return report


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", required=True, type=Path)
    parser.add_argument("--mode", choices=("offline", "provider"), default="offline")
    parser.add_argument("--model", help="Exact provider model ID")
    parser.add_argument("--local-port", type=int, help="Chat Completions server listening on 127.0.0.1")
    parser.add_argument("--fixture-approval", action="store_true", help="Exercise the fictional approver and receipt")
    args = parser.parse_args(argv)
    if args.mode == "offline" and (args.model or args.local_port is not None):
        parser.error("provider options require --mode provider")
    try:
        provider = ChatProvider(args.model, args.local_port) if args.mode == "provider" else None
        report = run(args.data_dir, provider=provider, fixture_approval=args.fixture_approval)
    except (ReplayFailure, ProviderError) as error:
        report = {"status": "error", "error": error.code}
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return int(report["status"] == "error")


if __name__ == "__main__":
    raise SystemExit(main())
