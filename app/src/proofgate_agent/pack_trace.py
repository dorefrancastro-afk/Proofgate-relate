"""Project offline tool observations without dispatch, inference or ledger writes."""

from dataclasses import dataclass, field
import json

from proofgate.api_protocol import ApiError, TrustedContext
from proofgate.api_v2_responses import V2OwnerReply, _proposal, _verify
from proofgate.commands import CommandResult, ResultStatus
from proofgate_evidence.integrity import EvidenceError, reject_sensitive, sha256
from proofgate_graph.source_binding import _hex
from proofgate_packs.catalog import VerifyPackAction
from proofgate_proposals.pack_intake import ProposePackAction

from .contracts import ToolContractError
from .pack_dispatch import OwnerToolProposal, PreparedPackTool
from .pack_tools import PackProposalDraft, ReadDeclaredEvidence, VerifyProposedAction
from .plan import OfflinePlan, _PLAN_SHA


_DOUBLE_TOOLS = {ReadDeclaredEvidence: "READ", ProposePackAction: "PROPOSE", VerifyPackAction: "VERIFY"}
_REPLAY_TOOLS = {ReadDeclaredEvidence: "READ", PackProposalDraft: "PROPOSE", VerifyProposedAction: "VERIFY"}


@dataclass(frozen=True)
class OfflineToolObservation:
    """A private, redacted trace item and an optional same-run proposal binding."""

    trace_json: bytes
    proposal: OwnerToolProposal | None = field(default=None, repr=False)


@dataclass(frozen=True)
class OfflineRunTrace:
    canonical_bytes: bytes
    sha256: str


def _owner_result(prepared, reply):
    command = prepared.envelope.payload
    if (type(reply) is not V2OwnerReply or type(reply.context) is not TrustedContext
            or reply.context != prepared.context or type(reply.command) is not type(command)
            or reply.command != command or type(reply.result) is not CommandResult
            or reply.result.request_id != prepared.envelope.request_id
            or type(reply.result.status) is not ResultStatus):
        raise ToolContractError("AGENT_OWNER_REPLY_UNBOUND")
    return reply.result


def _success(prepared, value):
    command = prepared.envelope.payload
    correlation = {"request_id": prepared.envelope.request_id, "session_id": prepared.context.session_id,
                   "scope_id": prepared.scope_id}
    if type(command) is ProposePackAction:
        body = _proposal(value, command, correlation, prepared.context)
        if (body.pack_id, body.pack_version, body.pack_digest, body.action_type, body.payload_hash) != (
            prepared.pack_id, prepared.pack_version, prepared.pack_digest, prepared.action_type,
            prepared.expected_payload_hash,
        ):
            raise ValueError("Proposal does not match prepared pack and payload")
        binding = OwnerToolProposal(
            prepared.mode, prepared.run_id, prepared.source_sha256, prepared.context.principal_id, value,
        )
        return {"proposal": {"action_id": body.action_id, "revision_id": body.revision_id,
                             "action_revision": body.action_revision, "payload_hash": body.payload_hash,
                             "state": body.state}}, binding
    body = _verify(value, command, correlation, prepared.context)
    if body.revision_id != prepared.expected_revision_id:
        raise ValueError("Decision does not match prepared revision")
    return {"decision": {"decision_id": body.decision_id, "action_id": body.action_id,
                         "revision_id": body.revision_id, "action_revision": body.action_revision,
                         "payload_hash": body.payload_hash, "operation": body.evaluation_operation,
                         "status": body.status, "effective_at": body.effective_at,
                         "knowledge_cutoff_sequence": body.knowledge_cutoff_sequence,
                         "coverage": body.coverage.status}}, None


def _observe(prepared, reply):
    command = prepared.envelope.payload
    if prepared.mode == "replay" or type(command) is ReadDeclaredEvidence:
        if reply is not None:
            raise ToolContractError("AGENT_OWNER_REPLY_UNAVAILABLE")
        status = "REPLAY_INPUT" if prepared.mode == "replay" else "READ_OWNER_UNAVAILABLE"
        detail = {"evidence_type": command.evidence_type} if type(command) is ReadDeclaredEvidence else {}
        return status, detail, None
    if reply is None:
        return "PREPARED", {}, None

    result = _owner_result(prepared, reply)
    if result.status is ResultStatus.REJECTED and result.code not in ("WAIT_TIMEOUT", "COMMIT_UNKNOWN"):
        return "OWNER_REJECTED", {}, None
    if result.status is not ResultStatus.SUCCEEDED or result.code is not None:
        return "OWNER_UNCONFIRMED", {}, None
    if type(result.sequence) is not int or result.sequence < 1:
        raise ToolContractError("AGENT_OWNER_REPLY_UNBOUND")
    try:
        detail, binding = _success(prepared, result.value)
    except (ApiError, AttributeError, KeyError, TypeError, ValueError):
        raise ToolContractError("AGENT_OWNER_REPLY_UNBOUND") from None
    return "OWNER_CONFIRMED", {"owner_command_sequence": result.sequence, **detail}, binding


def observe_offline_pack_tool(prepared: PreparedPackTool, *, reply: V2OwnerReply | None = None):
    """Produce a trace item from preparation and, only for the double, a trusted owner reply.

    The local assembler pins the input artifact digest during preparation. Replay
    describes that input only. A READ selector has no admitted native handler here.
    This projection neither proves durable provenance nor grants any operation.
    """
    if type(prepared) is not PreparedPackTool:
        raise ToolContractError("AGENT_SCOPE_INVALID")
    if prepared.mode == "connected":
        raise ToolContractError("CONNECTED_DISABLED")
    if prepared.mode not in ("replay", "offline-double"):
        raise ToolContractError("AGENT_MODE_INVALID")
    context = prepared.context
    tools = _REPLAY_TOOLS if prepared.mode == "replay" else _DOUBLE_TOOLS
    if (type(context) is not TrustedContext or type(context.scopes) is not frozenset
            or prepared.scope_id not in context.scopes or prepared.envelope.session_id != context.session_id
            or tools.get(type(prepared.envelope.payload)) != context.operation):
        raise ToolContractError("AGENT_SCOPE_INVALID")

    status, detail, binding = _observe(prepared, reply)
    trace = {
        "schema": "proofgate.agent.offline-tool.v1",
        "mode": prepared.mode,
        "input_provenance": "REPLAY_ARTIFACT" if prepared.mode == "replay" else "LOCAL_DOUBLE_ARTIFACT",
        "input_sha256": prepared.source_sha256,
        "run_id": prepared.run_id,
        "call_id_sha256": prepared.call_id_sha256,
        "request_id": prepared.envelope.request_id,
        "workspace_id": context.workspace_id,
        "session_id": context.session_id,
        "principal_id": context.principal_id,
        "scope_id": prepared.scope_id,
        "pack_id": prepared.pack_id,
        "compiled_pack_version": prepared.pack_version,
        "compiled_pack_digest": prepared.pack_digest,
        "action_type": prepared.action_type,
        "operation": context.operation,
        "status": status,
        "observed_reads": [],
        "provider": None,
        "model": None,
        "usage": {"status": "NOT_MEASURED", "input_tokens": None, "output_tokens": None, "cost_usd": None},
        **detail,
    }
    raw = json.dumps(trace, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    try:
        reject_sensitive(raw)
    except EvidenceError:
        raise ToolContractError("AGENT_TRACE_SENSITIVE") from None
    return OfflineToolObservation(raw, binding)


def _run_coordinates(prepared):
    context = prepared.context
    if type(context) is not TrustedContext:
        raise ToolContractError("AGENT_SCOPE_INVALID")
    return (prepared.run_id, prepared.mode, prepared.source_sha256, context.workspace_id, context.session_id,
            context.principal_id, context.scopes, prepared.scope_id, prepared.pack_id, prepared.pack_version,
            prepared.pack_digest, prepared.action_type)


def _proposal_target(action):
    return action.action_id, action.revision_id, action.action_revision, action.payload_hash


def assemble_offline_run_trace(
    plan: OfflinePlan, items: tuple[tuple[PreparedPackTool, V2OwnerReply | None], ...],
) -> OfflineRunTrace:
    """Assemble same-run projections from trusted in-process preparation and replies.

    This is a private artifact in memory. Its digest identifies the bytes
    and neither authenticates a run nor attests storage or inference.
    """
    if (type(plan) is not OfflinePlan or plan.digest != _PLAN_SHA
            or type(plan.max_tools) is not int or not 1 <= plan.max_tools <= 12
            or type(items) is not tuple or not 1 <= len(items) <= plan.max_tools):
        raise ToolContractError("AGENT_OFFLINE_TRACE_LIMIT")
    run = None
    calls, requests, proposals, trace = set(), set(), set(), []
    for item in items:
        if type(item) is not tuple or len(item) != 2 or type(item[0]) is not PreparedPackTool:
            raise ToolContractError("AGENT_OFFLINE_TRACE_INVALID")
        prepared, reply = item
        coordinates = _run_coordinates(prepared)
        if run is None:
            run = coordinates
        elif run != coordinates:
            raise ToolContractError("AGENT_OFFLINE_TRACE_CONTEXT_MISMATCH")
        try:
            _hex(prepared.call_id_sha256, 64)
            _hex(prepared.envelope.request_id, 64)
            _hex(prepared.source_sha256, 64)
        except (AttributeError, ValueError):
            raise ToolContractError("AGENT_OFFLINE_TRACE_INVALID") from None
        request = prepared.envelope.request_id
        call = prepared.call_id_sha256
        if call in calls or request in requests:
            raise ToolContractError("DUPLICATE_TOOL_CALL")
        calls.add(call)
        requests.add(request)
        command = prepared.envelope.payload
        if type(command) is VerifyPackAction:
            target = (command.action_id, prepared.expected_revision_id, command.action_revision, command.payload_hash)
            if target not in proposals:
                raise ToolContractError("AGENT_PROPOSAL_UNPROVEN")
        observed = observe_offline_pack_tool(prepared, reply=reply)
        if observed.proposal is not None:
            proposals.add(_proposal_target(observed.proposal.action))
        trace.append(json.loads(observed.trace_json))

    record = {"schema": "proofgate.agent.offline-run-trace.v1", "mode": run[1], "run_id": run[0],
              "offline_plan_sha256": plan.digest, "items": trace}
    raw = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    try:
        reject_sensitive(raw)
    except EvidenceError:
        raise ToolContractError("AGENT_TRACE_SENSITIVE") from None
    return OfflineRunTrace(raw, sha256(raw))
