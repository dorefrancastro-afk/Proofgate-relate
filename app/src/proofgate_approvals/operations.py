"""Persist approval acts and their paired events in one Relate transaction."""

from dataclasses import asdict
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_graph.context import ChangeEvent, _event_fields, _last_sequence, _text
from proofgate_graph.history import Link, Ref
from proofgate_graph.procurement import Approval, _action_target, _approval_fields, _binding, _int64
from proofgate_graph.validation import utc_time
from proofgate_proposals.operations import _digest, _identity, _json, _require_open_action
from proofgate_resolution.authority import read_authority_data

from .commands import Approve, RevokeApproval, RevokeAuthority


_OPERATIONS = {
    Approve: "APPROVE", RevokeApproval: "REVOKE_APPROVAL", RevokeAuthority: "REVOKE_AUTHORITY",
}
_BINDING_FIELDS = ("action_id", "proposal_id", "action_revision", "payload_hash")


def _validate_authority_revocation(authority_version_id, scope_id, flag, reason):
    _text(authority_version_id)
    if scope_id is not None:
        _text(scope_id)
    if type(flag) is not bool:
        raise ValueError("invalidate_prior_approvals must be explicitly boolean")
    if reason is not None:
        _text(reason)


def _command_shape(payload):
    match payload:
        case Approve(action_id, proposal_id, revision, payload_hash, valid_to):
            _text(action_id)
            _text(proposal_id)
            _int64(revision)
            if not _digest(payload_hash):
                raise ValueError("Expected the exact lowercase SHA-256")
            if valid_to is not None:
                utc_time(valid_to)
        case RevokeApproval(approval_id, reason):
            _text(approval_id)
            _text(reason)
        case RevokeAuthority(authority_version_id, scope_id, flag, reason):
            _validate_authority_revocation(authority_version_id, scope_id, flag, reason)
        case _:
            raise ValueError("Unsupported approval command")


def _decode_witness(witness):
    try:
        data = read_authority_data(witness["raw_content"])
        start = utc_time(witness["valid_from"])
        end = None if witness.get("valid_to") is None else utc_time(witness["valid_to"])
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    return data, start, end


def _validate_witness(history, authority_version_id, actor, operation, scope, recorded_at):
    witness = history.require(Ref("SourceVersion", _text(authority_version_id)))
    if witness.get("kind") != "AUTHORITY" or witness.get("scope_id") not in (None, scope):
        raise CommandRejected("UNAUTHORIZED")
    data, start, end = _decode_witness(witness)
    if data.actor_id != actor or operation not in data.operations or recorded_at < start:
        raise CommandRejected("UNAUTHORIZED")
    if end is not None and recorded_at >= end:
        raise CommandRejected("UNAUTHORIZED")


def _approval_target(history, payload):
    action, target = _action_target(history, Ref("Action", payload.action_id))
    if _binding(action) != (payload.proposal_id, payload.action_revision, payload.payload_hash):
        raise CommandRejected("PAYLOAD_CHANGED")
    revisions = history.find(
        "PurchaseProposal", {"proposal_id": payload.proposal_id}, order_by="action_revision"
    )
    if not revisions or revisions[-1]["action_revision"] != payload.action_revision:
        raise CommandRejected("VERSION_CONFLICT")
    _require_open_action(history, action)
    return target, history.require(target)["scope_id"]


def _revocable_approval(history, approval_id, actor):
    ref = Ref("Approval", approval_id)
    approval = history.require(ref)
    if approval.get("actor_id") != actor:
        raise CommandRejected("UNAUTHORIZED")
    action, proposal = _action_target(history, Ref("Action", approval["action_id"]))
    if _binding(action) != _binding(approval) or history.links(ref, "APPROVES") != (
        Link("APPROVES", proposal),
    ):
        raise CommandRejected("INTEGRITY_ERROR")
    return ref, history.require(proposal)["scope_id"]


def _revocable_authority(history, payload):
    ref = Ref("SourceVersion", payload.authority_version_id)
    grant = history.require(ref)
    if grant.get("kind") != "AUTHORITY" or grant.get("scope_id") != payload.scope_id:
        raise CommandRejected("REFERENCE_MISSING")
    return ref


def _write_event(history, event_ref, operation, target, actor, stamp, sequence, details):
    event = ChangeEvent(event_ref.id, operation, target, actor, stamp, stamp, sequence, _json(details))
    return history.insert(event_ref, _event_fields(event), (Link("TARGETS", target),))


def _approval_record(history, target, payload, request_id, actor, stamp, witness, sequence):
    approval_id = _identity("approval", history.session_id, request_id)
    approval = Approval(
        approval_id, payload.proposal_id, payload.action_id, payload.action_revision,
        payload.payload_hash, actor, witness, "APPROVE", stamp, payload.valid_to, sequence - 1,
    )
    fields = {**_approval_fields(approval), "recorded_at": stamp, "recorded_sequence": sequence}
    ref = Ref("Approval", approval_id)
    if history.get(ref) is not None:
        raise CommandRejected("INTEGRITY_ERROR")
    return history.insert(ref, fields, (Link("APPROVES", target),))


def _action_details(record):
    return {name: record[name] for name in _BINDING_FIELDS}


def _replayed_approval(history, event, details, target):
    if target.label != "Approval":
        raise ValueError("The approval command must target one approval")
    approval = history.get(target)
    if approval is None:
        raise ValueError("The approval journal target is missing")
    expected = (target.id, event["actor_id"], event["recorded_at"], event["recorded_sequence"],
                details["authority_version_id"])
    actual = (approval["approval_id"], approval["actor_id"], approval["recorded_at"],
              approval["recorded_sequence"], approval["authority_version_id"])
    if expected != actual or details["result"] != approval:
        raise ValueError("Approval differs from the journaled act")
    if any(details[name] != value for name, value in _action_details(approval).items()):
        raise ValueError("Approval binding differs from the journaled act")
    _, proposal = _action_target(history, Ref("Action", approval["action_id"]))
    if history.links(target, "APPROVES") != (Link("APPROVES", proposal),):
        raise ValueError("Approval lost its revision link")
    return approval


def _verify_revocation_replay(details, payload, linked_target):
    if isinstance(payload, RevokeApproval):
        expected = Ref("Approval", payload.approval_id)
    else:
        expected = Ref("SourceVersion", payload.authority_version_id)
        if details["scope_id"] != payload.scope_id:
            raise ValueError("Revocation scope differs from the journaled request")
        if details["invalidate_prior_approvals"] is not payload.invalidate_prior_approvals:
            raise ValueError("Revocation flag differs from the journaled request")
    if linked_target != expected or details["reason"] != payload.reason:
        raise ValueError("Revocation target or reason differs from the journaled request")


def _journal_details(existing, request_id, operation, fingerprint):
    details = json.loads(existing["details"])
    if details["request_id"] != request_id or not _digest(details["fingerprint"]):
        raise ValueError("Unknown request journal binding")
    if existing["event_type"] != operation or details["fingerprint"] != fingerprint:
        raise CommandRejected("VERSION_CONFLICT")
    return details


def _replay(history, ref, existing, payload, request_id, actor, operation, fingerprint):
    if existing["actor_id"] != actor:
        raise CommandRejected("UNAUTHORIZED")
    try:
        details = _journal_details(existing, request_id, operation, fingerprint)
        (link,) = history.links(ref, "TARGETS")
        if isinstance(payload, Approve):
            return _replayed_approval(history, existing, details, link.target)
        _verify_revocation_replay(details, payload, link.target)
        return existing
    except CommandRejected as error:
        if error.code in {"INTEGRITY_ERROR", "VERSION_CONFLICT"}:
            raise
        raise CommandRejected("INTEGRITY_ERROR") from error
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error


def _mutate(history, payload, request_id, actor, stamp, witness, event_ref, operation, fingerprint):
    sequence = _last_sequence(history) + 1
    details = {"request_id": request_id, "fingerprint": fingerprint, "authority_version_id": witness}
    recorded_at = utc_time(stamp)
    if isinstance(payload, Approve):
        proposal, scope = _approval_target(history, payload)
        _validate_witness(history, witness, actor, operation, scope, recorded_at)
        result = _approval_record(history, proposal, payload, request_id, actor, stamp, witness, sequence)
        details.update(_action_details(result), approval_id=result["approval_id"], result=result)
        target = Ref("Approval", result["approval_id"])
        _write_event(history, event_ref, operation, target, actor, stamp, sequence, details)
        return result
    if isinstance(payload, RevokeApproval):
        target, scope = _revocable_approval(history, payload.approval_id, actor)
    else:
        target = _revocable_authority(history, payload)
        scope = payload.scope_id
        details["invalidate_prior_approvals"] = payload.invalidate_prior_approvals
    _validate_witness(history, witness, actor, operation, scope, recorded_at)
    details.update(scope_id=scope, reason=payload.reason)
    return _write_event(history, event_ref, operation, target, actor, stamp, sequence, details)


def process(history, payload, request_id, principal_id, recorded_at, authority_version_id):
    """Store an already-authorized act from the coordinator's owner thread."""
    _command_shape(payload)
    operation = _OPERATIONS[type(payload)]
    request_id = _text(request_id)
    actor = _text(principal_id)
    fingerprint = sha256(_json([operation, asdict(payload)]).encode("utf-8")).hexdigest()
    event_ref = Ref("ChangeEvent", _identity("approval-event", history.session_id, request_id))
    with history.transaction():
        existing = history.get(event_ref)
        if existing is not None:
            return _replay(history, event_ref, existing, payload, request_id, actor, operation, fingerprint)
        return _mutate(
            history, payload, request_id, actor, recorded_at, authority_version_id,
            event_ref, operation, fingerprint,
        )
