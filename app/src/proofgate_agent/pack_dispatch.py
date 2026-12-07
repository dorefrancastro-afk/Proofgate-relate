"""Prepare allowlisted offline pack tools for the owner, without dispatching."""

from dataclasses import dataclass
from hashlib import sha256
import json

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, CommandRejected
from proofgate_evidence.integrity import identifier
from proofgate_graph.source_binding import _hex
from proofgate_packs.catalog import VerifyPackAction
from proofgate_proposals.pack_actions import PackAction, _canonical_body
from proofgate_proposals.pack_intake import ActivePackExpectation, ProposePackAction

from .contracts import ToolContractError
from .pack_tools import PackProposalDraft, PackToolRegistry, ReadDeclaredEvidence, VerifyProposedAction
from .provider import ToolCall


@dataclass(frozen=True)
class OwnerToolProposal:
    """A binding obtained from the owner's successful proposal for the same run."""

    mode: str
    run_id: str
    source_sha256: str
    principal_id: str
    action: PackAction


@dataclass(frozen=True)
class PreparedPackTool:
    mode: str
    run_id: str
    context: TrustedContext
    envelope: CommandEnvelope
    call_id_sha256: str
    source_sha256: str
    scope_id: str
    pack_id: str
    pack_version: int
    pack_digest: str
    action_type: str
    expected_payload_hash: str | None
    expected_revision_id: str | None


def _verify_target(prior, mode, run_id, source_sha256, context, plan):
    if (type(prior) is not OwnerToolProposal
            or (prior.mode, prior.run_id, prior.source_sha256) != (mode, run_id, source_sha256)
            or prior.principal_id != context.principal_id or type(prior.action) is not PackAction):
        raise ToolContractError("AGENT_PROPOSAL_UNPROVEN")
    action = prior.action
    observed = (action.workspace_id, action.session_id, action.scope_id, action.pack_id,
                action.pack_version, action.pack_digest, action.action_type)
    expected = (plan.workspace_id, plan.session_id, plan.scope_id, plan.pack_id,
                plan.pack_version, plan.pack_digest, plan.action_type)
    try:
        environment = _canonical_body(action).get("environment")
    except CommandRejected:
        raise ToolContractError("AGENT_PROPOSAL_UNPROVEN") from None
    if observed != expected or environment != plan.environment:
        raise ToolContractError("AGENT_PROPOSAL_UNPROVEN")
    return VerifyPackAction(action.action_id, action.action_revision, action.payload_hash, action.scope_id)


def _work(arguments, context, plan, *, mode, run_id, source_sha256, prior):
    if type(arguments) is ReadDeclaredEvidence and context.operation == "READ":
        # The authorized resolver must still observe the exact version and READ edge.
        return arguments
    if type(arguments) is PackProposalDraft and context.operation == "PROPOSE":
        if mode == "replay":
            return arguments
        expectation = ActivePackExpectation(plan.pack_version, plan.pack_digest, plan.scope_revision)
        return ProposePackAction(plan.pack_id, plan.scope_id, plan.action_type, arguments.supplied_payload,
                                 catalog_expectation=expectation)
    if type(arguments) is VerifyProposedAction and context.operation == "VERIFY":
        if mode == "replay":
            return arguments
        return _verify_target(prior, mode, run_id, source_sha256, context, plan)
    raise ToolContractError("TOOL_FORBIDDEN")


def prepare_offline_pack_tool(registry, call, context, *, mode, run_id, source_sha256=None, prior=None):
    """Translate a tool with server scope and the pinned SHA-256 of the local input artifact."""
    if mode == "connected":
        raise ToolContractError("CONNECTED_DISABLED")
    if mode not in ("replay", "offline-double"):
        raise ToolContractError("AGENT_MODE_INVALID")
    if type(registry) is not PackToolRegistry or type(call) is not ToolCall or type(context) is not TrustedContext:
        raise ToolContractError("AGENT_SCOPE_INVALID")
    plan = registry._plan
    if ((context.workspace_id, context.session_id) != (plan.workspace_id, plan.session_id)
            or type(context.scopes) is not frozenset or plan.scope_id not in context.scopes):
        raise ToolContractError("AGENT_SCOPE_INVALID")
    ids = (run_id, call.call_id, context.principal_id, plan.workspace_id, plan.session_id, plan.scope_id)
    if not all(type(value) is str and identifier(value) for value in ids):
        raise ToolContractError("AGENT_SCOPE_INVALID")
    try:
        _hex(source_sha256, 64)
    except ValueError:
        raise ToolContractError("AGENT_SOURCE_INVALID") from None
    inputs = registry.parse(call.name, call.arguments)
    payload = _work(inputs, context, plan, mode=mode, run_id=run_id, source_sha256=source_sha256, prior=prior)
    expected_payload_hash = expected_revision_id = None
    if type(inputs) is PackProposalDraft:
        expected_payload_hash = inputs.canonical.payload_hash
        target = [expected_payload_hash]
    elif type(payload) is VerifyPackAction:
        expected_revision_id = prior.action.revision_id
        target = [payload.action_id, payload.action_revision, expected_revision_id, payload.payload_hash]
    elif type(inputs) is ReadDeclaredEvidence:
        target = [inputs.evidence_type]
    else:
        target = []  # Replay VERIFY records intent without choosing an action.
    identity = [mode, source_sha256, *ids, context.operation, plan.pack_id, plan.pack_version,
                plan.pack_digest, plan.action_type, plan.environment, target]
    request_id = sha256(json.dumps(identity, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    return PreparedPackTool(
        mode, run_id, context, CommandEnvelope(request_id, context.session_id, payload),
        sha256(call.call_id.encode("ascii")).hexdigest(),
        source_sha256, plan.scope_id, plan.pack_id, plan.pack_version, plan.pack_digest,
        plan.action_type, expected_payload_hash, expected_revision_id,
    )
