"""Propose one fictional order, verify it in Relate and exercise the local ledger."""

from argparse import ArgumentParser
from contextlib import nullcontext
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic
from uuid import uuid4

from proofgate_agent.contracts import ToolContractError, parse_tool
from proofgate_agent.jury_provider import ChatProvider, start_messages
from proofgate_agent.jury_mock import MockChatProvider, SCENARIOS, mock_provider
from proofgate_agent.native import NativeAgentCoordinator, NativeAgentTools
from proofgate_agent.provider import ProviderError
from proofgate_agent.runner import binding, starter_tools
from proofgate_agent.saved import PURCHASE_FIELDS
from proofgate_approvals import ApprovalCoordinator, Approve
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution, RevokeSource
from proofgate_graph.history import Ref

from .cli import _write_report
from .commands import CommandRejected
from .replay_inspect import _ledger_counts, _with_owner
from .replay_runtime import ReplayFailure, ReplayRuntime, create_session, replay_directory
from .replay_seed import load_fixture, seed_replay


REQUEST = ("Prepare local demo order JURY-102 for supplier-b in OPERACIONES, using USD and "
           "the exact quote-OC102-base-v1. Submit the purchase for verification.")


CATALOGUE = {"JURY-102": "OC102", "JURY-104": "OC104"}


def _intent(bundle, order):
    if order not in CATALOGUE:
        raise CommandRejected("USER_INTENT_UNKNOWN")
    rows = bundle.scenario("policy-change")["proposals"]
    payload, = (row["payload"] for row in rows if row["payload"]["order_id"] == CATALOGUE[order])
    return {name: payload[name] for name in PURCHASE_FIELDS} | {"order_id": order}


def _record_read(invoke, report, name, arguments):
    reading = invoke(name, arguments)
    if reading["outcome"] != "RETURNED":
        raise CommandRejected("TOOL_EVIDENCE_UNAVAILABLE")
    report["reads"].append({"tool": name, "read_id": reading["read_id"],
                            "source_version_ids": reading["source_version_ids"]})
    if name == "read_supplier":
        supplier, = reading["evidence"]
        report["certificate_source_id"] = supplier["content"]["certificate_source_id"]
    return reading["evidence"]


def _provider_proposal(provider, instruction, intent, invoke, report, deadline):
    pending = dict(starter_tools(intent))
    entry = {name: intent[name] for name in ("order_id", "scope_id", "quote_version_id", "supplier_id", "currency")}
    messages = start_messages(instruction, entry)
    seen = set()
    # At least one distinct read per turn, plus one final proposal.
    for _ in range(len(pending) + 1):
        names = set(pending) or {"propose_purchase"}
        report["provider_requests"] += 1
        response_id, calls = provider.next_turn(messages, names, deadline - monotonic())
        trace = {"response_id": response_id, "tools": []}
        report["model_turns"].append(trace)
        messages.append({"role": "assistant", "tool_calls": calls})
        claimed = set()
        for call in calls:
            name, raw = call["function"]["name"], call["function"]["arguments"]
            trace["tools"].append({"id": call["id"], "name": name, "arguments_sha256": sha256(raw.encode()).hexdigest()})
            if name not in names:
                raise ProviderError("TOOL_FORBIDDEN")
            if call["id"] in seen or name in claimed:
                raise ProviderError("DUPLICATE_TOOL_CALL")
            seen.add(call["id"])
            claimed.add(name)
            parsed = parse_tool(name, raw)
            if name in pending and parsed != parse_tool(name, pending[name]):
                raise CommandRejected("USER_INTENT_MISMATCH")
        if not pending:
            return calls[0]["function"]["arguments"]
        for call in calls:
            name = call["function"]["name"]
            evidence = _record_read(invoke, report, name, call["function"]["arguments"])
            del pending[name]
            report["reads"][-1]["model_call_id"] = call["id"]
            messages.append({"role": "tool", "tool_call_id": call["id"],
                             "content": json.dumps(evidence, ensure_ascii=False, allow_nan=False)})
    raise ProviderError("PROVIDER_TURN_LIMIT")


def _agent(runtime, intent, provider, instruction, report):
    run_id = report["run_id"]
    deadline = monotonic() + 180
    with runtime.worker(NativeAgentCoordinator, allowed_scopes=(intent["scope_id"],)) as coordinator:
        tools = NativeAgentTools(coordinator, runtime.session_id, mode="jury-" + report["mode"])
        tools.begin(run_id, intent["scope_id"], deadline)

        def invoke(name, arguments):
            return tools.invoke(run_id, name, parse_tool(name, arguments), deadline)

        try:
            if provider is None:
                for name, arguments in starter_tools(intent):
                    _record_read(invoke, report, name, arguments)
                arguments = intent
            else:
                arguments = _provider_proposal(provider, instruction, intent, invoke, report, deadline)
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


def _ledger(runtime, report, fixture_approval, change_certificate, bundle, missing_certificate=False):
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
    if missing_certificate and set(report["before_approval"]["reason_codes"]) != {
            "APPROVAL_REQUIRED", "CHECK_INPUT_UNAVAILABLE", "EVIDENCE_MISSING", "REQUIREMENTS_UNKNOWN"}:
        raise ReplayFailure("MISSING_EVIDENCE_MISMATCH", "The expected missing-certificate decision was absent")
    if not fixture_approval:
        return
    with runtime.worker(ApprovalCoordinator) as owner:
        approval = Approve(target["action_id"], proposal["proposal_id"], target["action_revision"],
                           target["payload_hash"], None)
        report["fictional_approval"] = runtime.send(owner, approval, actor="approver_a")
    with runtime.worker(ExecutionCoordinator) as owner:
        if change_certificate:
            certificates = [row["source_version_id"] for row in bundle.base["sources"]
                            if row["kind"] == "CERTIFICATE" and row["source_id"] == report["certificate_source_id"]
                            and row["source_version_id"] in report["initial_decision"]["source_version_ids"]]
            if len(certificates) != 1:
                raise CommandRejected("CERTIFICATE_BINDING_UNAVAILABLE")
            certificate, = certificates
            runtime.set_time(bundle.base["clock"]["t1"])
            report["evidence_change"] = runtime.send(owner, RevokeSource(Ref("SourceVersion", certificate)),
                                                     actor="publisher")
            report["revoked_version_id"] = certificate
            held = runtime.send(owner, command)
            if (held.effect_outcome != "NONE" or held.receipt is not None or held.decision is None
                    or "CERTIFICATE_REVOKED" not in held.decision.decision.reason_codes):
                raise ReplayFailure("REVOCATION_NOT_ENFORCED", "Current certificate evidence must prevent the effect")
            report["execution_decision"] = asdict(held.decision.decision)
            return
        created = runtime.send(owner, command)
        if (missing_certificate and created.effect_outcome == "NONE" and created.receipt is None
                and created.decision is not None and created.decision.status == "REVIEW_REQUIRED"
                and set(created.decision.decision.reason_codes) == {
                    "CHECK_INPUT_UNAVAILABLE", "EVIDENCE_MISSING", "REQUIREMENTS_UNKNOWN"}):
            report["execution_decision"] = asdict(created.decision.decision)
            return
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


def _seed_missing_certificate(runtime, bundle, supplier):
    """Initialize a fresh mock-case store from native inputs with the selected certificate absent."""
    scenario = bundle.scenario("policy-change")
    initial = set(scenario["initial_source_version_ids"])
    sources = [row for row in bundle.base["sources"] if row["source_version_id"] in initial]
    supplier_record, = (row for row in sources if row["kind"] == "SUPPLIER" and row["source_id"] == supplier)
    certificate_source = supplier_record["data"]["certificate_source_id"]
    omitted, = (row["source_version_id"] for row in sources if row["kind"] == "CERTIFICATE"
                and row["source_id"] == certificate_source)
    filtered = scenario | {"initial_source_version_ids": [v for v in scenario["initial_source_version_ids"]
                                                         if v != omitted]}
    sessions = [filtered if row is scenario else row for row in bundle.base["sessions"]]
    seed_replay(runtime, replace(bundle, base=bundle.base | {"sessions": sessions}), "policy-change")


def default_instruction(intent):
    return (f"Prepare local demo order {intent['order_id']} for {intent['supplier_id']} in {intent['scope_id']}, "
            f"using USD and the exact {intent['quote_version_id']}. Submit the purchase for verification.")


def run(directory, *, provider=None, fixture_approval=False, instruction=None, order="JURY-102",
        change_certificate=False, omit_certificate_evidence=False):
    bundle = load_fixture()
    intent = _intent(bundle, order)
    if change_certificate and not fixture_approval:
        raise CommandRejected("CHANGE_REQUIRES_FIXTURE_APPROVAL")
    if instruction is None:
        instruction = default_instruction(intent)
    if not isinstance(instruction, str) or not 0 < len(instruction.encode("utf-8")) <= 2048:
        raise CommandRejected("INVALID_REQUEST")
    mock = isinstance(provider, MockChatProvider)
    if mock and order != provider.order:
        raise CommandRejected("MOCK_ORDER_MISMATCH")
    if omit_certificate_evidence and not (mock and provider.scenario == "incomplete-evidence"
                                          and not change_certificate):
        raise CommandRejected("MOCK_EVIDENCE_SCENARIO_REQUIRED")
    mode = "offline" if provider is None else "mock" if mock else "provider"
    with replay_directory(directory, create=True) as root:
        _, session = create_session(root)
        runtime = ReplayRuntime(root, session.session_id, bundle)
        if omit_certificate_evidence:
            _seed_missing_certificate(runtime, bundle, intent["supplier_id"])
        else:
            seed_replay(runtime, bundle, "policy-change")
        report = {"mode": mode, "run_id": uuid4().hex,
                  "backend": provider.backend if provider else "deterministic-fixture",
                  "model": provider.model if provider else None, "provider_requests": 0,
                  "session_id": session.session_id, "reads": [], "status": "error", "model_turns": [],
                  "requested_order": order, "user_request_sha256": sha256(instruction.encode()).hexdigest()}
        if mock:
            report.update(mock_scenario=provider.scenario, mock_fixture_sha256=provider.fixture_sha256,
                          real_inference_requests=0)
        try:
            _agent(runtime, intent, provider, instruction, report)
            _ledger(runtime, report, fixture_approval, change_certificate, bundle, omit_certificate_evidence)
            report["status"] = "executed" if "recovered_receipt" in report else "held"
        except (CommandRejected, ReplayFailure, ProviderError, ToolContractError) as error:
            report["error"] = error.code
        if mock:
            report["mock_http_exchanges"] = list(provider.exchanges)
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
    parser.add_argument("--mode", choices=("offline", "mock", "provider"), default="offline")
    parser.add_argument("--mock-scenario", choices=SCENARIOS, help="Select only the simulated model dialogue; business conditions use separate controls")
    parser.add_argument("--model", help="Exact provider model ID")
    parser.add_argument("--local-port", type=int, help="Chat Completions server listening on 127.0.0.1")
    parser.add_argument("--fixture-approval", action="store_true", help="Exercise the fictional approver and receipt")
    parser.add_argument("--order", choices=tuple(CATALOGUE), help="Authorized catalogue selection")
    parser.add_argument("--request", help="User wording for the selected fictional order (up to 2 KiB)")
    parser.add_argument("--change-before-execution", choices=("revoke-certificate",),
                        help="Publish a native certificate revocation after fixture approval")
    args = parser.parse_args(argv)
    if (args.mode == "mock") != (args.mock_scenario is not None):
        parser.error("--mode mock requires --mock-scenario and only mock mode accepts it")
    if args.mode != "provider" and (args.model is not None or args.local_port is not None):
        parser.error("provider options require --mode provider")
    try:
        if args.mode == "mock":
            context = mock_provider(args.mock_scenario, instruction=args.request)
        else:
            context = nullcontext(ChatProvider(args.model, args.local_port) if args.mode == "provider" else None)
        with context as provider:
            order = args.order or (provider.order if args.mode == "mock" else "JURY-102")
            report = run(args.data_dir, provider=provider, fixture_approval=args.fixture_approval,
                         order=order, instruction=args.request,
                         change_certificate=args.change_before_execution is not None)
    except (ReplayFailure, ProviderError, CommandRejected) as error:
        report = {"status": "error", "error": error.code}
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return int(report["status"] == "error")


if __name__ == "__main__":
    raise SystemExit(main())
