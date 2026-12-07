"""Authorized source, approval and cancellation mutations on the execution queue."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_approvals.coordinator import _DEMO, _MUTATIONS, _scope
from proofgate_approvals.operations import process as apply_approval
from proofgate_graph.context import ChangeEvent, _event_fields, _text
from proofgate_graph.history import Link, Ref
from proofgate_graph.procurement import _int64
from proofgate_graph.validation import utc_time
from proofgate_proposals.coordinator import _action_scope
from proofgate_proposals.model import CancelAction
from proofgate_proposals.operations import _identity, _json, process as apply_proposal
from proofgate_resolution.authority import select_scope
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution


@dataclass(frozen=True)
class PublishChange:
    source_version_id: str
    scope_revision_id: str | None = None


@dataclass(frozen=True)
class RevokeSource:
    target: Ref


_SOURCE_OPERATIONS = {PublishChange: "PUBLISH_SOURCE", RevokeSource: "REVOKE_SOURCE"}
_OPERATIONS = _SOURCE_OPERATIONS | _MUTATIONS | {CancelAction: "CANCEL"}
CHANGE_COMMANDS = frozenset(_OPERATIONS)
_REVOKE_LABELS = {"Source", "SourceVersion", "ScopeRegistry"}
_EXPLICIT_AUTHORITY = "AUTHORITY_REVOCATION_REQUIRES_EXPLICIT_OPERATION"


def _admit(payload, actor, admission):
    operation = _OPERATIONS.get(type(payload))
    if operation is None:
        raise CommandRejected("INVALID_COMMAND")
    if type(payload) in _SOURCE_OPERATIONS:
        allowed = actor == "publisher"
    elif isinstance(payload, CancelAction):
        allowed = actor == "operator"
    else:
        allowed = operation in _DEMO.get(actor, ())
    source = admission.sources.get(actor)
    if not allowed or source is None:
        raise CommandRejected("UNAUTHORIZED")
    return operation, source


def _require_version(reader, identity):
    version = reader.version(_text(identity))
    if version is None:
        raise CommandRejected("REFERENCE_MISSING")
    return version


def _publish_target(reader, payload):
    version = _require_version(reader, payload.source_version_id)
    if payload.scope_revision_id is not None:
        ref = Ref("ScopeRegistry", _text(payload.scope_revision_id))
        scope = reader.history.require(ref)["scope_id"]
        if not scope or (version.kind, version.scope_id) != ("POLICY", scope):
            raise CommandRejected("VERSION_CONFLICT")
    return Ref("SourceVersion", version.source_version_id), version.scope_id, version


def _revoke_version(reader, target):
    version = _require_version(reader, target.id)
    if version.kind == "AUTHORITY":
        raise CommandRejected(_EXPLICIT_AUTHORITY)
    return target, version.scope_id, version


def _revocation_reference(payload):
    target = payload.target
    if not isinstance(target, Ref) or target.label not in _REVOKE_LABELS:
        raise CommandRejected("INVALID_COMMAND")
    _text(target.id)
    return target


def _revoke_target(reader, payload):
    target = _revocation_reference(payload)
    if target.label == "SourceVersion":
        return _revoke_version(reader, target)
    row = reader.history.require(target)
    if target.label == "ScopeRegistry":
        return target, _text(row["scope_id"]), None
    if reader.history.find("SourceVersion", {"source_id": target.id, "kind": "AUTHORITY"}):
        raise CommandRejected(_EXPLICIT_AUTHORITY)
    return target, None, None


def _target(reader, payload):
    match payload:
        case PublishChange():
            return _publish_target(reader, payload)
        case RevokeSource():
            return _revoke_target(reader, payload)
        case CancelAction(action_id):
            return None, _action_scope(reader.history, action_id), None
        case _:
            return None, _scope(reader, payload), None


def _grant(resolution, source, actor, operation, scope):
    result = resolution.authority(ResolveAuthority(source, actor, operation, scope))
    if result.status != "RESOLVED" or not result.selected_version_id:
        raise CommandRejected("UNAUTHORIZED")
    return result.selected_version_id


def _scope_transition(reader, resolution, scope, revision_id, effective):
    if revision_id in resolution.known_scopes:
        raise CommandRejected("VERSION_CONFLICT")
    previous = select_scope(
        scope, reader.scopes(scope, resolution.known_scopes), resolution.events, effective,
    )
    if previous.status == "MISSING":
        return None
    if previous.status != "RESOLVED" or previous.revision is None:
        raise CommandRejected("SCOPE_UNRESOLVED")
    prior_id = previous.revision.scope_revision_id
    before = reader.history.require(Ref("ScopeRegistry", prior_id))
    after = reader.history.require(Ref("ScopeRegistry", revision_id))
    if _int64(after["revision"]) <= _int64(before["revision"]):
        raise CommandRejected("VERSION_CONFLICT")
    return prior_id


def _publication(reader, payload, version, resolution, now):
    effective = max(now, utc_time(version.valid_from))
    if version.valid_to is not None and effective >= utc_time(version.valid_to):
        raise CommandRejected("SOURCE_EXPIRED")
    details = {}
    if version.supersedes is not None:
        details["supersedes_version_id"] = version.supersedes
    if payload.scope_revision_id is not None:
        identity = payload.scope_revision_id
        details["scope_revision_id"] = identity
        prior = _scope_transition(reader, resolution, version.scope_id, identity, effective)
        if prior is not None:
            details["supersedes_scope_revision_id"] = prior
    return effective, details


def _replay_binding(row, request_id, operation, fingerprint):
    details = json.loads(row["details"])
    if details["request_id"] != request_id:
        raise ValueError("Malformed change journal")
    if (row["event_type"], details["fingerprint"]) != (operation, fingerprint):
        raise CommandRejected("VERSION_CONFLICT")


def _replay_event(history, ref, row, request_id, actor, operation, fingerprint, target):
    if row["actor_id"] != actor:
        raise CommandRejected("UNAUTHORIZED")
    try:
        _replay_binding(row, request_id, operation, fingerprint)
        if history.links(ref, "TARGETS") != (Link("TARGETS", target),):
            raise ValueError("Change journal target does not match the request")
    except CommandRejected:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    return row


def _record_source_change(reader, payload, request_id, actor, now, cutoff,
                          operation, grant, target, version, resolution):
    history = reader.history
    fingerprint = sha256(_json((operation, asdict(payload))).encode("utf-8")).hexdigest()
    ref = Ref("ChangeEvent", _identity("execution-change", history.session_id, request_id))
    prior = history.get(ref)
    if prior is not None:
        return _replay_event(history, ref, prior, request_id, actor, operation, fingerprint, target)
    effective, details = now, {}
    if isinstance(payload, PublishChange):
        effective, details = _publication(reader, payload, version, resolution, now)
    details.update(request_id=request_id, fingerprint=fingerprint, authority_version_id=grant)
    event = ChangeEvent(
        ref.id, operation, target, actor, _iso(effective), _iso(now), _int64(cutoff + 1), _json(details)
    )
    return history.insert(ref, _event_fields(event), (Link("TARGETS", target),))


def apply_change(reader, payload, request_id, actor, now, cutoff, admission):
    """Apply a typed change inside the execution worker's open transaction."""
    operation, authority_source = _admit(payload, actor, admission)
    request_id = _text(request_id)
    if _int64(cutoff, 0) != reader.cutoff():
        raise CommandRejected("STALE_EVENT_CUTOFF")
    target, scope, version = _target(reader, payload)
    resolution = Resolution(reader, now, cutoff, admission.anchors, historical=False)
    grant = _grant(resolution, authority_source, actor, operation, scope)
    if type(payload) in _MUTATIONS:
        return apply_approval(reader.history, payload, request_id, actor, _iso(now), grant)
    if isinstance(payload, CancelAction):
        return apply_proposal(reader.history, payload, request_id, actor, _iso(now))
    return _record_source_change(
        reader, payload, request_id, actor, now, cutoff, operation, grant, target, version, resolution,
    )
