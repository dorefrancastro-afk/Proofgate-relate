"""Private receipt projection for an independently admitted owner observation."""

from dataclasses import dataclass

from pydantic import ValidationError

from proofgate_evaluation.pack_decisions import _EXECUTION_BLOCKERS
from proofgate_evidence.integrity import EvidenceError, reject_sensitive
from proofgate_execution.pack_ledger import pack_effect_ids
from proofgate_execution.pack_recovery import PackRecoveryOutcome
from proofgate_graph.procurement import _int64
from proofgate_graph.validation import utc_time
from proofgate_proposals.pack_actions import PackAction, _action_identity, _canonical_body
from proofgate_resolution.work_unit import WorkCut

from .api import _IDENTIFIER
from .api_protocol import ApiRequest, TrustedContext
from .api_v2_contract import RECEIPT_ROUTE, PreparedV2Request
from .api_v2_responses import V2Projection, V2ReceiptResult, _public_request_id, _require, v2_error
from .commands import CommandRejected


@dataclass(frozen=True)
class ReceiptReadObservation:
    """The native owner associates these values in a single read transaction."""

    context: TrustedContext
    request_id: str
    action: PackAction
    cut: WorkCut
    outcome: PackRecoveryOutcome


def _receipt_body(observation: ReceiptReadObservation) -> V2ReceiptResult:
    """Serialize a historical observation after the caller confirms read admission."""
    action, outcome, cut = observation.action, observation.outcome, observation.cut
    _require(type(action) is PackAction and type(cut) is WorkCut and type(outcome) is PackRecoveryOutcome)
    _require(outcome.effect_outcome == "EXISTING" and outcome.error is None and action.state == "EXECUTED")
    _require((action.workspace_id, action.session_id) == (
        observation.context.workspace_id, observation.context.session_id,
    ) and observation.context.scopes == frozenset({action.scope_id}))
    _int64(action.action_revision)
    _canonical_body(action)
    _require((action.revision_id, action.action_id) == _action_identity(
        action.workspace_id, action.session_id, action.logical_proposal_id, action.action_revision, action,
    ))
    _require((outcome.receipt_id, outcome.effect_id, outcome.event_id) == pack_effect_ids(action))
    _require(_int64(outcome.recorded_sequence) <= _int64(cut.recorded_sequence, minimum=0)
             and utc_time(outcome.effective_at) <= cut.effective_at)
    body = V2ReceiptResult(
        request_id=observation.request_id, session_id=action.session_id, scope_id=action.scope_id,
        action_id=action.action_id, revision_id=action.revision_id, action_revision=action.action_revision,
        payload_hash=action.payload_hash, decision_id=outcome.decision_id, receipt_id=outcome.receipt_id,
        effect_id=outcome.effect_id, event_id=outcome.event_id, adapter_id=outcome.adapter_id,
        adapter_version=outcome.adapter_version, effective_at=outcome.effective_at,
        knowledge_cutoff_sequence=outcome.knowledge_cutoff_sequence, recorded_sequence=outcome.recorded_sequence,
        commit_observed_at=outcome.commit_observed_at, effect_outcome=outcome.effect_outcome,
    )
    reject_sensitive(body.model_dump_json().encode("utf-8"))
    return body


def project_v2_receipt_reference(
    prepared: PreparedV2Request, authorized: TrustedContext, observation: ReceiptReadObservation | None = None,
) -> V2Projection:
    """Project read-only owner evidence. Public REST dispatch cannot call this reference."""
    if type(prepared) is not PreparedV2Request or type(prepared.request) is not ApiRequest:
        return v2_error(None, 400)
    work = prepared.request
    request_id = _public_request_id(work.request_id)
    if request_id is None or work.operation != RECEIPT_ROUTE.operation:
        return v2_error(request_id, 400)
    try:
        for value in (work.resource, work.workspace_id, work.session_id, prepared.scope_id):
            _IDENTIFIER.validate_python(value)
    except ValidationError:
        return v2_error(request_id, 422)
    if any(value is not None for value in (work.payload, work.key, prepared.catalog_command, prepared.catalog_page)):
        return v2_error(request_id, 422)
    if (type(authorized) is not TrustedContext or type(work.alias) is not str
            or work.alias not in RECEIPT_ROUTE.roles
            or (authorized.principal_id, authorized.operation) != (work.alias, work.operation)):
        return v2_error(request_id, 403)
    if (type(work.scopes) is not frozenset or prepared.scope_id not in work.scopes
            or type(authorized.scopes) is not frozenset or authorized != prepared.owner_context()):
        return v2_error(request_id, 404)
    if type(observation) is not ReceiptReadObservation or type(observation.action) is not PackAction:
        return v2_error(request_id, 503)

    action = observation.action
    if (type(observation.context) is not TrustedContext or observation.context != authorized
            or observation.request_id != request_id
            or (action.workspace_id, action.session_id, action.scope_id, action.action_id) != (
                work.workspace_id, work.session_id, prepared.scope_id, work.resource,
            )):
        return v2_error(request_id, 404)
    if _EXECUTION_BLOCKERS:
        return v2_error(request_id, 503)
    try:
        return V2Projection(200, _receipt_body(observation))
    except (AttributeError, CommandRejected, EvidenceError, TypeError, ValueError):
        return v2_error(request_id, 503)
