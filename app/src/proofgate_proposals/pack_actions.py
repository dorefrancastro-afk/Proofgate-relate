"""Persist immutable pack actions inside an authorized v2 owner transaction."""

from dataclasses import asdict, dataclass, fields, replace
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_graph.context import _text
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

from .operations import _digest, _identity, _json, _NONTERMINAL, _TERMINAL
from .pack_payload import CanonicalPackPayload


_PAYLOAD_FIELDS = tuple(field.name for field in fields(CanonicalPackPayload))
_BINDING_FIELDS = ("pack_id", "pack_version", "pack_digest", "schema_id", "schema_version")
_JOURNAL_STATES = {
    "PACK_ACTION_CREATED": {"PROPOSED"},
    "PACK_ACTION_REPLACED": {"PROPOSED"},
    "PACK_ACTION_UNCHANGED": _NONTERMINAL,
}


@dataclass(frozen=True)
class PackAction(CanonicalPackPayload):
    workspace_id: str
    session_id: str
    action_id: str
    logical_proposal_id: str
    revision_id: str
    action_revision: int
    state: str
    previous_action_id: str | None


def _payload_fields(payload):
    return {key: getattr(payload, key) for key in _PAYLOAD_FIELDS}


def _canonical_body(payload):
    expected = {key: getattr(payload, key) for key in ("action_type", "schema_id", "schema_version")}
    try:
        document = json.loads(payload.canonical_payload)
        body = document["payload"]
        canonical = _json(expected | {"payload": body})
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise CommandRejected("INVALID_PAYLOAD") from error
    digest = sha256(canonical.encode("utf-8")).hexdigest()
    if type(body) is not dict or canonical != payload.canonical_payload or digest != payload.payload_hash:
        raise CommandRejected("INVALID_PAYLOAD")
    return body


def _require_transaction(catalog, *, write=False):
    store = catalog._store
    if not store._in_transaction or (write and not store._catalog_writable):
        raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")


def _require_candidate(candidate, request_id, actor, cut):
    if type(candidate) is not CanonicalPackPayload or type(cut) is not WorkCut:
        raise CommandRejected("INVALID_COMMAND")
    _text(request_id)
    _text(actor)
    _canonical_body(candidate)


def _owner(catalog):
    return catalog._context["workspace"], catalog._context["session"]


def _action_identity(workspace, session, logical_id, revision, candidate):
    binding = [getattr(candidate, key) for key in _BINDING_FIELDS]
    revision_id = _identity("pack-revision", session, workspace, logical_id, revision, candidate.scope_id, binding,
                            candidate.payload_hash)
    return revision_id, _identity("pack-action", session, workspace, revision_id)


def _stored_action(catalog, current, revision):
    payload = {key: revision[key] for key in _PAYLOAD_FIELDS}
    workspace, session = _owner(catalog)
    logical_id, number = revision["logical_proposal_id"], revision["revision"]
    state = current["state"]
    item = PackAction(**payload, workspace_id=workspace, session_id=session, action_id=current["action_id"],
                      logical_proposal_id=logical_id, revision_id=revision["revision_id"], action_revision=number,
                      state=state, previous_action_id=current.get("previous_action_id"))
    identities = _action_identity(workspace, session, logical_id, number, item)
    expected = (workspace, session, logical_id, identities[0], number, item.scope_id, item.payload_hash)
    actual = tuple(current[key] for key in ("workspace_id", "session_id", "proposal_id", "revision_id",
                                            "action_revision", "scope_id", "payload_hash"))
    if (actual != expected or (item.revision_id, item.action_id) != identities
            or (revision["workspace_id"], revision["session_id"]) != (workspace, session)
            or type(current["action_revision"]) is not int or type(number) is not int
            or not 1 <= number < 2**63 or state not in _NONTERMINAL | _TERMINAL):
        raise CommandRejected("INTEGRITY_ERROR")
    _canonical_body(item)
    return item


def _verify_lineage(catalog, action):
    rows = catalog._execute(
        "MATCH (n:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$revision})"
        "-[:SUPERSEDES]->(p) "
        "OPTIONAL MATCH (a:Action)-[:EXECUTES]->(p) "
        "RETURN labels(p) AS labels, properties(p) AS revision, properties(a) AS action LIMIT 2",
        revision=action.revision_id,
    )
    if action.action_revision == 1:
        if rows or action.previous_action_id is not None:
            raise CommandRejected("INTEGRITY_ERROR")
        return
    if not action.previous_action_id or len(rows) != 1 or rows[0]["labels"] != ["ActionRevision"]:
        raise CommandRejected("INTEGRITY_ERROR")
    row = rows[0]
    prior = _stored_action(catalog, row["action"], row["revision"])
    if (prior.action_id, prior.logical_proposal_id, prior.scope_id, prior.action_type,
            prior.action_revision, prior.state) != (
            action.previous_action_id, action.logical_proposal_id, action.scope_id, action.action_type,
            action.action_revision - 1, "CANCELLED"):
        raise CommandRejected("INTEGRITY_ERROR")


def read_action(catalog, action_id, scope_id):
    """Load only a native v2 action in the given trusted scope."""
    _require_transaction(catalog)
    rows = catalog._execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action,scope_id:$scope}) "
        "OPTIONAL MATCH (a)-[:EXECUTES]->(v) "
        "OPTIONAL MATCH (v)<-[:EXECUTES]-(owner) "
        "RETURN properties(a) AS action, labels(v) AS labels, properties(v) AS revision, "
        "id(owner) = id(a) AS same_owner LIMIT 2",
        action=_text(action_id), scope=_text(scope_id),
    )
    if not rows:
        raise CommandRejected("REFERENCE_MISSING")
    if len(rows) != 1 or rows[0]["labels"] != ["ActionRevision"] or rows[0]["same_owner"] is not True:
        raise CommandRejected("INTEGRITY_ERROR")
    try:
        action = _stored_action(catalog, rows[0]["action"], rows[0]["revision"])
        _verify_lineage(catalog, action)
        return action
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error


def _insert_action(catalog, candidate, logical_id, number, previous=None):
    workspace, session = _owner(catalog)
    revision_id, action_id = _action_identity(workspace, session, logical_id, number, candidate)
    payload = _payload_fields(candidate)
    context = {"workspace_id": workspace, "session_id": session}
    prior_id = previous.action_id if previous is not None else None
    action = PackAction(**payload, **context, logical_proposal_id=logical_id, revision_id=revision_id,
                        action_id=action_id, action_revision=number, state="PROPOSED", previous_action_id=prior_id)
    revision = payload | context | {"logical_proposal_id": logical_id, "revision_id": revision_id, "revision": number}
    target = context | {key: getattr(action, key) for key in
                        ("action_id", "scope_id", "revision_id", "action_revision", "payload_hash", "state")}
    target["proposal_id"] = logical_id
    if prior_id is not None:
        target["previous_action_id"] = prior_id
    results = catalog._execute(
        "CREATE (a:Action)-[:EXECUTES]->(v:ActionRevision) "
        "SET a += $action, v += $revision RETURN a.action_id AS id",
        action=target, revision=revision,
    )
    if results != [{"id": action_id}]:
        raise CommandRejected("INTEGRITY_ERROR")
    return action


def _journal_identity(catalog, request_id):
    workspace, session = _owner(catalog)
    return _identity("pack-event", session, workspace, request_id)


def _fingerprint(operation, candidate, *binding):
    return sha256(_json([operation, _payload_fields(candidate), *binding]).encode("utf-8")).hexdigest()


def _replay(catalog, identity, actor, fingerprint):
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,event_id:$event}) "
        "OPTIONAL MATCH (e)-[:TARGETS]->(a) "
        "RETURN properties(e) AS event, labels(a) AS labels, properties(a) AS action",
        event=identity,
    )
    if not rows:
        return None
    if len(rows) != 1:
        raise CommandRejected("INTEGRITY_ERROR")
    event, action = rows[0]["event"], rows[0]["action"]
    if event.get("actor_id") != actor:
        raise CommandRejected("UNAUTHORIZED")
    try:
        details = json.loads(event["details"])
        _check_acknowledgement(rows[0]["labels"], event, action, details)
        if details["fingerprint"] != fingerprint:
            raise CommandRejected("VERSION_CONFLICT")
        outcome = PackAction(**details["result"])
        stored = read_action(catalog, action["action_id"], event["scope_id"])
        states = _JOURNAL_STATES[event["event_type"]]
        if outcome.state not in states or replace(stored, state=outcome.state) != outcome:
            raise ValueError("Invalid action acknowledgement")
        return outcome
    except CommandRejected as error:
        if error.code == "VERSION_CONFLICT":
            raise
        raise CommandRejected("INTEGRITY_ERROR") from error
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error


def _check_acknowledgement(labels, event, action, details):
    context = ("workspace_id", "session_id", "scope_id")
    if (labels != ["Action"] or not _digest(details["fingerprint"])
            or tuple(action[key] for key in context) != tuple(event[key] for key in context)):
        raise ValueError("Invalid action journal target")


def _record(catalog, identity, actor, fingerprint, operation, action, cut):
    if cut.recorded_sequence != EvidenceReader(catalog._store).cutoff():
        raise CommandRejected("STALE_EVENT_CUTOFF")
    timestamp = cut.effective_at.isoformat().replace("+00:00", "Z")
    event = {
        "workspace_id": action.workspace_id, "session_id": action.session_id,
        "event_id": identity, "event_type": f"PACK_ACTION_{operation}", "scope_id": action.scope_id,
        "actor_id": actor, "effective_at": timestamp, "recorded_at": timestamp,
        "recorded_sequence": cut.recorded_sequence + 1,
        "details": _json({"fingerprint": fingerprint, "result": asdict(action)}),
    }
    rows = catalog._execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action,scope_id:$scope}) "
        "CREATE (e:ChangeEvent)-[:TARGETS]->(a) SET e += $record RETURN e.event_id AS id",
        action=action.action_id, scope=action.scope_id, record=event,
    )
    if rows != [{"id": identity}]:
        raise CommandRejected("INTEGRITY_ERROR")
    return action


def create_action(catalog, candidate, request_id, actor, *, cut):
    """Create the first revision from a candidate authorized by the application."""
    _require_transaction(catalog, write=True)
    _require_candidate(candidate, request_id, actor, cut)
    identity = _journal_identity(catalog, request_id)
    fingerprint = _fingerprint("create", candidate)
    prior = _replay(catalog, identity, actor, fingerprint)
    if prior is not None:
        return prior
    workspace, session = _owner(catalog)
    logical_id = _identity("pack-proposal", session, workspace, request_id)
    action = _insert_action(catalog, candidate, logical_id, 1)
    return _record(catalog, identity, actor, fingerprint, "CREATED", action, cut)


def _check_replace(catalog, old, candidate, expected_revision, expected_hash):
    if (old.action_revision, old.payload_hash, old.action_type) != (
            expected_revision, expected_hash, candidate.action_type):
        raise CommandRejected("VERSION_CONFLICT")
    latest = catalog._execute(
        "MATCH (v:ActionRevision {workspace_id:$workspace,session_id:$session,logical_proposal_id:$proposal}) "
        "RETURN v.revision_id AS id ORDER BY v.revision DESC LIMIT 1",
        proposal=old.logical_proposal_id,
    )
    if latest != [{"id": old.revision_id}]:
        raise CommandRejected("VERSION_CONFLICT")
    receipts = catalog._execute(
        "MATCH (r:ExecutionReceipt {session_id:$session,action_id:$action}) RETURN r.receipt_id AS id LIMIT 1",
        action=old.action_id,
    )
    edges = catalog._execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action})-[:HAS_RECEIPT]->(r) "
        "RETURN r.receipt_id AS id LIMIT 1", action=old.action_id,
    )
    if old.state in _TERMINAL or receipts or edges:
        raise CommandRejected("ACTION_TERMINAL")


def _material_change(old, candidate, material_fields):
    if any(getattr(old, key) != getattr(candidate, key) for key in _BINDING_FIELDS):
        return True
    before, after = _canonical_body(old), _canonical_body(candidate)
    return any((key in before, before.get(key)) != (key in after, after.get(key)) for key in material_fields)


def _supersede(catalog, old, new):
    rows = catalog._execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action,state:$state}), "
        "(p:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$prior}), "
        "(n:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$next}) "
        "CREATE (n)-[:SUPERSEDES]->(p) SET a.state='CANCELLED' RETURN a.action_id AS id",
        action=old.action_id, state=old.state, prior=old.revision_id, next=new.revision_id,
    )
    if rows != [{"id": old.action_id}]:
        raise CommandRejected("INTEGRITY_ERROR")


def replace_action(catalog, candidate, old_action_id, expected_revision, expected_hash, request_id, actor,
                   material_fields, *, cut):
    """Apply an exact revision CAS and keep the prior revision and its graph links."""
    _require_transaction(catalog, write=True)
    _require_candidate(candidate, request_id, actor, cut)
    _text(old_action_id)
    if type(expected_revision) is not int or not 1 <= expected_revision < 2**63 or not _digest(expected_hash):
        raise CommandRejected("INVALID_COMMAND")
    if type(material_fields) is not tuple or not material_fields or not all(map(_text, material_fields)):
        raise CommandRejected("INVALID_COMMAND")
    identity = _journal_identity(catalog, request_id)
    fingerprint = _fingerprint("replace", candidate, old_action_id, expected_revision, expected_hash,
                               sorted(set(material_fields)))
    prior = _replay(catalog, identity, actor, fingerprint)
    if prior is not None:
        return prior
    old = read_action(catalog, old_action_id, candidate.scope_id)
    _check_replace(catalog, old, candidate, expected_revision, expected_hash)
    if not _material_change(old, candidate, material_fields):
        return _record(catalog, identity, actor, fingerprint, "UNCHANGED", old, cut)
    new = _insert_action(catalog, candidate, old.logical_proposal_id, old.action_revision + 1, old)
    _supersede(catalog, old, new)
    return _record(catalog, identity, actor, fingerprint, "REPLACED", new, cut)
