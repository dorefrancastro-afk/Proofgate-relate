"""Record and review exact pack approval intent inside the native owner."""
from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json

from relate import Error as RelateError

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.context import _text
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_proposals.operations import _digest, _identity, _json, _require_open_action
from proofgate_proposals.pack_actions import _require_transaction, read_action
from proofgate_resolution.coordinator import _cutoff, _iso, _trusted_time
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.work_unit import WorkCut

from .commands import PACK_APPROVAL_JOURNAL_SCHEMA
from .pack_authority import APPROVE, REVOKE, ApprovalGrant, approval_subject, bound_action, resolve_approval_grant
from .validation import _authority_invalidation, _time_reason


@dataclass(frozen=True)
class ApprovePackAction:
    action_id: str
    action_revision: int
    payload_hash: str
    scope_id: str
    valid_to: str | None = None


@dataclass(frozen=True)
class RevokePackApproval:
    approval_id: str
    scope_id: str


@dataclass(frozen=True)
class ReadPackApprovals:
    action_id: str
    action_revision: int
    payload_hash: str
    scope_id: str
    knowledge_cutoff_sequence: int | None = None


@dataclass(frozen=True)
class ApprovalWitness:
    actor_id: str
    roles: tuple[str, ...]
    approval_ref: Ref
    authority_refs: tuple[Ref, ...]
    event_refs: tuple[Ref, ...]


@dataclass(frozen=True)
class ApprovalSnapshot:
    workspace_id: str
    session_id: str
    scope_id: str
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    effective_at: str
    knowledge_cutoff_sequence: int
    complete: bool
    witnesses: tuple[ApprovalWitness, ...] = ()
    reasons: tuple[str, ...] = ()
    material_binding_json: str | None = None


_APPROVAL_QUERY = (
    "OPTIONAL MATCH (a)-[:APPROVES]->(v) OPTIONAL MATCH (a)-[:AUTHORIZED_BY]->(g) "
    "RETURN properties(a) AS approval, labels(v) AS revision_labels, properties(v) AS revision, "
    "labels(g) AS grant_labels, g.session_id AS grant_session, g.source_version_id AS grant_id, g.kind AS grant_kind"
)
_EVENT_QUERY = (
    "OPTIONAL MATCH (e)-[:TARGETS]->(a) "
    "RETURN properties(e) AS event, labels(a) AS target_labels, properties(a) AS target"
)


def _sha(value):
    return sha256(_json(value).encode("utf-8")).hexdigest()


def _request_fingerprint(operation, subject, binding):
    return _sha([operation, subject.fields(), binding])


def _request_ids(subject, request_id):
    action = subject.action
    coordinates = (action.workspace_id, _text(request_id))
    return (
        _identity("pack-approval-event", action.session_id, *coordinates),
        _identity("pack-approval", action.session_id, *coordinates),
    )


def _one(rows, absent_code):
    if len(rows) > 1:
        raise CommandRejected("INTEGRITY_ERROR")
    if not rows and absent_code:
        raise CommandRejected(absent_code)
    return rows[0] if rows else None


def _lookup_approval(catalog, approval_id):
    return _one(catalog._execute(
        "MATCH (a:Approval {workspace_id:$workspace,session_id:$session,approval_id:$id}) " + _APPROVAL_QUERY,
        id=_text(approval_id),
    ), "REFERENCE_MISSING")


def _lookup_event(catalog, event_id):
    return _one(catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,event_id:$id}) " + _EVENT_QUERY,
        id=_text(event_id),
    ), None)


def _record_hash(row):
    # Relate represents an absent optional end as no native property.
    return _sha({name: value for name, value in row.items() if value is not None})


def _authority_fields(grant):
    return {
        "authority_version_id": grant.version.source_version_id, "role_ids": _json(grant.roles),
        "authority_version_ids": _json(grant.authority_ids), "authority_event_ids": _json(grant.event_ids),
    }


def _proof_event(subject, operation, event_id, approval, fingerprint, grant, cut, actor):
    at = _iso(cut.effective_at)
    return subject.fields() | _authority_fields(grant) | {
        "event_id": event_id, "event_type": operation, "approval_id": approval["approval_id"],
        "journal_schema": PACK_APPROVAL_JOURNAL_SCHEMA,
        "actor_id": actor, "effective_at": at, "recorded_at": at, "recorded_sequence": cut.recorded_sequence + 1,
        "details": _json({"approval_sha256": _record_hash(approval), "request_fingerprint": fingerprint}),
    }


def _write_event(catalog, event):
    rows = catalog._execute(
        "MATCH (a:Approval {workspace_id:$workspace,session_id:$session,approval_id:$approval}) "
        "CREATE (e:ChangeEvent)-[:TARGETS]->(a) SET e += $event RETURN e.event_id AS id",
        approval=event["approval_id"], event=event,
    )
    if rows != [{"id": event["event_id"]}]:
        raise CommandRejected("INTEGRITY_ERROR")


def _check_record(subject, seen):
    row, revision = seen["approval"], seen["revision"]
    expected = subject.fields()
    endpoints = ("workspace_id", "session_id", "scope_id", "revision_id", "payload_hash")
    if seen["revision_labels"] != ["ActionRevision"] or seen["grant_labels"] != ["SourceVersion"]:
        raise CommandRejected("INTEGRITY_ERROR")
    if row.get("journal_schema") != PACK_APPROVAL_JOURNAL_SCHEMA or any(row.get(key) != value for key, value in expected.items()):
        raise CommandRejected("INTEGRITY_ERROR")
    if any(revision.get(key) != expected[key] for key in endpoints):
        raise CommandRejected("INTEGRITY_ERROR")
    _check_grant_link(seen, row)
    return row


def _check_grant_link(seen, row):
    actual = (seen["grant_session"], seen["grant_id"], seen["grant_kind"])
    if actual != (row["session_id"], row["authority_version_id"], "AUTHORITY") or row.get("intent") != APPROVE:
        raise CommandRejected("INTEGRITY_ERROR")


def _prove_event(subject, seen, approval):
    event, target = seen["event"], seen["target"]
    if seen["target_labels"] != ["Approval"] or target != approval or event.get("journal_schema") != PACK_APPROVAL_JOURNAL_SCHEMA:
        raise CommandRejected("INTEGRITY_ERROR")
    if any(event.get(key) != value for key, value in subject.fields().items()):
        raise CommandRejected("INTEGRITY_ERROR")
    details = json.loads(event["details"])
    if (event["approval_id"], event["actor_id"], details["approval_sha256"]) != (
            approval["approval_id"], approval["actor_id"], _record_hash(approval)):
        raise CommandRejected("INTEGRITY_ERROR")
    operation = event.get("event_type")
    if operation not in (APPROVE, REVOKE):
        raise CommandRejected("INTEGRITY_ERROR")
    binding = approval.get("valid_to") if operation == APPROVE else approval["approval_id"]
    if (event["effective_at"] != event["recorded_at"]
            or details.get("request_fingerprint") != _request_fingerprint(operation, subject, binding)):
        raise CommandRejected("INTEGRITY_ERROR")
    return event, details


def _prove_intent(subject, seen, approval):
    event, _ = _prove_event(subject, seen, approval)
    if (event["event_type"], event["event_id"], event["recorded_at"], event["recorded_sequence"]) != (
            APPROVE, approval["event_id"], approval["recorded_at"], approval["recorded_sequence"]):
        raise CommandRejected("INTEGRITY_ERROR")
    if approval["valid_from"] != event["recorded_at"] or approval["knowledge_cutoff_sequence"] != event["recorded_sequence"] - 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return event


def _replay(catalog, reader, subject, event_id, actor, operation, fingerprint, anchors):
    seen = _lookup_event(catalog, event_id)
    if seen is None:
        return None
    event = seen["event"]
    if event["actor_id"] != actor:
        raise CommandRejected("UNAUTHORIZED")
    if event.get("journal_schema") != PACK_APPROVAL_JOURNAL_SCHEMA:
        raise CommandRejected("INTEGRITY_ERROR")
    details = json.loads(event["details"])
    if not _digest(details.get("request_fingerprint")):
        raise CommandRejected("INTEGRITY_ERROR")
    if event["event_type"] != operation or details["request_fingerprint"] != fingerprint:
        raise CommandRejected("VERSION_CONFLICT")
    approval = _check_record(subject, _lookup_approval(catalog, event["approval_id"]))
    if operation == APPROVE:
        _prove_intent(subject, seen, approval)
    else:
        _prove_event(subject, seen, approval)
    _event_grant(reader, subject, event, operation, anchors)
    return approval if operation == APPROVE else event


def _grant_current(reader, subject, actor, source_id, operation, cut, anchors):
    if cut.recorded_sequence != reader.cutoff():
        raise CommandRejected("STALE_EVENT_CUTOFF")
    return resolve_approval_grant(
        reader, subject, source_id, actor, operation, cut.effective_at, cut.recorded_sequence, anchors,
    )


def _insert_approval(catalog, row):
    rows = catalog._execute(
        "MATCH (v:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$revision}), "
        "(g:SourceVersion {session_id:$session,source_version_id:$grant}) "
        "CREATE (a:Approval)-[:APPROVES]->(v), (a)-[:AUTHORIZED_BY]->(g) "
        "SET a += $approval RETURN a.approval_id AS id",
        revision=row["revision_id"], grant=row["authority_version_id"], approval=row,
    )
    if rows != [{"id": row["approval_id"]}]:
        raise CommandRejected("INTEGRITY_ERROR")


def approve_pack_action(catalog, reader, command, request_id, actor, source_id, *, cut, anchors):
    """Record a new intent against the draft's immutable revision and native role."""
    _require_transaction(catalog, write=True)
    action = bound_action(catalog, command)
    subject = approval_subject(catalog, action)
    grant = _grant_current(reader, subject, actor, source_id, APPROVE, cut, anchors)
    event_id, approval_id = _request_ids(subject, request_id)
    end = utc_time(command.valid_to) if command.valid_to is not None else None
    valid_to = _iso(end) if end is not None else None
    fingerprint = _request_fingerprint(APPROVE, subject, valid_to)
    previous = _replay(catalog, reader, subject, event_id, actor, APPROVE, fingerprint, anchors)
    if previous is not None:
        return previous
    _require_open_action(reader.history, {"action_id": action.action_id, "state": action.state})
    if end is not None and end <= cut.effective_at:
        raise CommandRejected("APPROVAL_VALIDITY_INVALID")
    at = _iso(cut.effective_at)
    row = subject.fields() | _authority_fields(grant) | {
        "approval_id": approval_id, "event_id": event_id, "intent": APPROVE, "actor_id": actor,
        "journal_schema": PACK_APPROVAL_JOURNAL_SCHEMA,
        "valid_from": at, "recorded_at": at, "recorded_sequence": cut.recorded_sequence + 1,
        "knowledge_cutoff_sequence": cut.recorded_sequence, "origin": grant.version.origin,
    }
    if valid_to is not None:
        row["valid_to"] = valid_to
    _insert_approval(catalog, row)
    _write_event(catalog, _proof_event(subject, APPROVE, event_id, row, fingerprint, grant, cut, actor))
    return row


def _revocation_target(catalog, command, actor):
    saved = _lookup_approval(catalog, command.approval_id)
    row = saved["approval"]
    if row["scope_id"] != command.scope_id:
        raise CommandRejected("REFERENCE_MISSING")
    if row["actor_id"] != actor:
        raise CommandRejected("UNAUTHORIZED")
    subject = approval_subject(catalog, read_action(catalog, row["action_id"], command.scope_id))
    row = _check_record(subject, saved)
    intent = _lookup_event(catalog, row["event_id"])
    if intent is None:
        raise CommandRejected("INTEGRITY_ERROR")
    _prove_intent(subject, intent, row)
    return subject, row


def revoke_pack_approval(catalog, reader, command, request_id, actor, source_id, *, cut, anchors):
    """Append an owner-authorized revocation without changing the prior intent."""
    _require_transaction(catalog, write=True)
    subject, row = _revocation_target(catalog, command, actor)
    grant = _grant_current(reader, subject, actor, source_id, REVOKE, cut, anchors)
    event_id, _ = _request_ids(subject, request_id)
    fingerprint = _request_fingerprint(REVOKE, subject, row["approval_id"])
    previous = _replay(catalog, reader, subject, event_id, actor, REVOKE, fingerprint, anchors)
    if previous is not None:
        return previous
    event = _proof_event(subject, REVOKE, event_id, row, fingerprint, grant, cut, actor)
    _write_event(catalog, event)
    return event


def _visible_at(variable):
    return f"({variable}.recorded_sequence IS NULL OR {variable}.recorded_sequence <= $cutoff)"


_REVISION_NOT_VISIBLE = "APPROVAL_REVISION_NOT_VISIBLE"


def _revision_admission_at(catalog, action, cut: WorkCut) -> WorkCut | None:
    # The current action alone cannot show when the exact revision was admitted.
    kind = "PACK_ACTION_CREATED" if action.action_revision == 1 else "PACK_ACTION_REPLACED"
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,scope_id:$scope,event_type:$kind}) "
        "-[:TARGETS]->(a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action}) "
        "WHERE e.recorded_sequence <= $cutoff "
        "WITH e MATCH (e)-[:TARGETS]->(target) "
        "RETURN properties(e) AS event, labels(target) AS target_labels, "
        "target.workspace_id AS target_workspace_id, target.session_id AS target_session_id, "
        "target.scope_id AS target_scope_id, target.action_id AS target_action_id LIMIT 2",
        scope=action.scope_id, kind=kind, action=action.action_id, cutoff=cut.recorded_sequence,
    )
    if len(rows) != 1:
        return None
    row = rows[0]
    expected_target = {
        "target_labels": ["Action"], "target_workspace_id": action.workspace_id,
        "target_session_id": action.session_id, "target_scope_id": action.scope_id,
        "target_action_id": action.action_id,
    }
    if any(row.get(field) != value for field, value in expected_target.items()):
        return None
    event = row["event"]
    sequence = event["recorded_sequence"]
    if type(sequence) is not int or not 1 <= sequence <= cut.recorded_sequence:
        return None
    at = utc_time(event["effective_at"])
    if event["effective_at"] != event["recorded_at"] or at > cut.effective_at:
        return None
    detail = json.loads(event["details"])
    if not _digest(detail.get("fingerprint")) or _json(detail["result"]) != _json(asdict(replace(action, state="PROPOSED"))):
        return None
    return WorkCut(at, sequence)


def _verify_linked_inventory(rows, field, linked, label):
    observed = []
    for item in linked:
        if item["labels"] != [label]:
            raise CommandRejected("INTEGRITY_ERROR")
        observed.append(_record_hash(item["record"]))
    if sorted(observed) != sorted(_record_hash(row[field]) for row in rows):
        raise CommandRejected("INTEGRITY_ERROR")


def _visible_approvals(catalog, action, cutoff):
    rows = catalog._execute(
        "MATCH (a:Approval {workspace_id:$workspace,session_id:$session,action_id:$action}) "
        f"WHERE {_visible_at('a')} " + _APPROVAL_QUERY,
        action=action.action_id, cutoff=cutoff,
    )
    linked = catalog._execute(
        "MATCH (v:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$revision})"
        "<-[:APPROVES]-(a) "
        f"WHERE {_visible_at('a')} "
        "RETURN labels(a) AS labels, properties(a) AS record",
        revision=action.revision_id, cutoff=cutoff,
    )
    _verify_linked_inventory(rows, "approval", linked, "Approval")
    return rows


_EVENT_KINDS = (APPROVE, REVOKE)
_EVENT_CONTEXT = ("workspace_id", "session_id", "scope_id", "action_id")


def _linked_event_visible(link, expected, cutoff):
    event = link["record"]
    context = tuple(event.get(key) for key in _EVENT_CONTEXT)
    if link["labels"] != ["ChangeEvent"] or context != expected:
        raise CommandRejected("INTEGRITY_ERROR")
    if event.get("event_type") not in _EVENT_KINDS or event.get("journal_schema") != PACK_APPROVAL_JOURNAL_SCHEMA:
        raise CommandRejected("INTEGRITY_ERROR")
    sequence = event.get("recorded_sequence")
    if type(sequence) is not int or sequence < 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return sequence <= cutoff


def _visible_events(catalog, action, cutoff):
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,action_id:$action}) "
        f"WHERE e.event_type IN $types AND {_visible_at('e')} " + _EVENT_QUERY,
        action=action.action_id, cutoff=cutoff, types=list(_EVENT_KINDS),
    )
    linked = catalog._execute(
        "MATCH (a:Approval {workspace_id:$workspace,session_id:$session,action_id:$action})"
        "<-[:TARGETS]-(e) "
        f"WHERE {_visible_at('a')} "
        "RETURN labels(e) AS labels, properties(e) AS record",
        action=action.action_id, cutoff=cutoff,
    )
    # An attached event's broken session can lower the current global watermark.
    # Verify its native context before deciding whether the event belongs to this cut.
    expected = tuple(getattr(action, key) for key in _EVENT_CONTEXT)
    visible = (item for item in linked if _linked_event_visible(item, expected, cutoff))
    _verify_linked_inventory(rows, "event", visible, "ChangeEvent")
    return rows


def _event_grant(reader, subject, event, operation, anchors):
    version = reader.version(event["authority_version_id"])
    if version is None:
        raise CommandRejected("INTEGRITY_ERROR")
    grant = resolve_approval_grant(
        reader, subject, version.source_id, event["actor_id"], operation,
        utc_time(event["recorded_at"]), event["recorded_sequence"] - 1, anchors,
    )
    fields = _authority_fields(grant)
    if any(event.get(key) != value for key, value in fields.items()):
        raise CommandRejected("INTEGRITY_ERROR")
    return grant


def _approval_events(catalog, subject, cutoff):
    events = defaultdict(list)
    sequences = set()
    for seen in _visible_events(catalog, subject.action, cutoff):
        event = seen["event"]
        identity, sequence = _text(event["approval_id"]), event["recorded_sequence"]
        if type(sequence) is not int or not 1 <= sequence <= cutoff or sequence in sequences:
            raise CommandRejected("INTEGRITY_ERROR")
        sequences.add(sequence)
        events[identity].append(seen)
    return events


def _split_events(events):
    admitted = []
    revoked = []
    for seen in events:
        if seen["event"]["event_type"] == APPROVE:
            admitted.append(seen)
        else:
            revoked.append(seen)
    if len(admitted) != 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return admitted[0], revoked


def _proven_revocations(reader, subject, revoked, row, anchors):
    for seen in revoked:
        event, _ = _prove_event(subject, seen, row)
        if event["recorded_sequence"] <= row["recorded_sequence"]:
            raise CommandRejected("INTEGRITY_ERROR")
        _event_grant(reader, subject, event, REVOKE, anchors)
        yield event


def _authority_revoked(events, grant, scope, at):
    applied = False
    for review in events:
        result = _authority_invalidation(review, grant.version, scope, at)
        if result is None:
            continue
        if result[0] != "AUTHORITY_REVOKED":
            raise CommandRejected("INTEGRITY_ERROR")
        applied = True
    return applied


@dataclass(frozen=True)
class _ProvenApproval:
    row: dict
    intent: dict
    grant: ApprovalGrant
    direct_revocations: tuple[dict, ...]


def _prove_approval(reader, subject, row, events, anchors, admission: WorkCut):
    intent, revoked = _split_events(events)
    event = _prove_intent(subject, intent, row)
    if (admission.recorded_sequence > row["knowledge_cutoff_sequence"]
            or admission.effective_at > utc_time(event["recorded_at"])):
        raise CommandRejected(_REVISION_NOT_VISIBLE)
    grant = _event_grant(reader, subject, event, APPROVE, anchors)
    if any(row.get(key) != value for key, value in _authority_fields(grant).items()):
        raise CommandRejected("INTEGRITY_ERROR")
    if row.get("origin") != grant.version.origin:
        raise CommandRejected("INTEGRITY_ERROR")
    return _ProvenApproval(row, event, grant, tuple(_proven_revocations(reader, subject, revoked, row, anchors)))


def _proven_approvals(catalog, reader, subject, cutoff, anchors, admission: WorkCut):
    events = _approval_events(catalog, subject, cutoff)
    for seen in _visible_approvals(catalog, subject.action, cutoff):
        row = _check_record(subject, seen)
        identity = row["approval_id"]
        if identity not in events:
            raise CommandRejected("INTEGRITY_ERROR")
        yield _prove_approval(reader, subject, row, events.pop(identity), anchors, admission)
    if events:
        raise CommandRejected("INTEGRITY_ERROR")


def _witnesses(catalog, reader, subject, at, cutoff, anchors, admission: WorkCut):
    authority_events = Resolution(reader, at, cutoff, anchors, historical=True).events
    selected = []
    for approved in _proven_approvals(catalog, reader, subject, cutoff, anchors, admission):
        row, event, grant = approved.row, approved.intent, approved.grant
        invalidated = any(utc_time(revocation["effective_at"]) <= at for revocation in approved.direct_revocations)
        if invalidated or _time_reason(row, at) is not None or _authority_revoked(authority_events, grant, row["scope_id"], at):
            continue
        selected.append(ApprovalWitness(
            row["actor_id"], grant.roles, Ref("Approval", row["approval_id"]),
            tuple(Ref("SourceVersion", item) for item in grant.authority_ids),
            tuple(Ref("ChangeEvent", item) for item in sorted({event["event_id"], *grant.event_ids})),
        ))
    return tuple(sorted(selected, key=lambda witness: (witness.actor_id, witness.approval_ref.id)))


def approval_snapshot(catalog, reader, action, at, cutoff, anchors):
    """Reconstruct complete native intents visible at this exact owner snapshot."""
    _require_transaction(catalog)
    if type(cutoff) is not int or not 0 <= cutoff <= reader.cutoff():
        raise CommandRejected("INVALID_COMMAND")
    at = _trusted_time(lambda: at)
    base = ApprovalSnapshot(
        action.workspace_id, action.session_id, action.scope_id, action.action_id, action.revision_id,
        action.action_revision, action.payload_hash, _iso(at), cutoff, False,
    )
    try:
        subject = approval_subject(catalog, action)
        admission = _revision_admission_at(catalog, subject.action, WorkCut(at, cutoff))
        if admission is None:
            return replace(base, reasons=(_REVISION_NOT_VISIBLE,))
        witnesses = _witnesses(catalog, reader, subject, at, cutoff, anchors, admission)
    except CommandRejected as error:
        reason = _REVISION_NOT_VISIBLE if error.code == _REVISION_NOT_VISIBLE else "APPROVAL_LEDGER_INCOMPLETE"
        return replace(base, reasons=(reason,))
    except (AttributeError, KeyError, RelateError, StoreUnavailable, TimeoutError, TypeError, ValueError):
        return replace(base, reasons=("APPROVAL_LEDGER_INCOMPLETE",))
    return replace(base, complete=True, witnesses=witnesses, material_binding_json=subject.revision_binding)


def read_pack_approvals(catalog, reader, command, *, cut, anchors):
    action = bound_action(catalog, command)
    cutoff = _cutoff(command.knowledge_cutoff_sequence, cut.recorded_sequence)
    return approval_snapshot(catalog, reader, action, cut.effective_at, cutoff, anchors)
