"""Run purchase revision commands and their durable journal on one Relate transaction."""

from contextlib import nullcontext
from hashlib import sha256
import json
from uuid import NAMESPACE_URL, uuid5

from proofgate.commands import CommandRejected
from proofgate_graph.context import ChangeEvent, _last_sequence, _record_event, _text
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.procurement import Action, _action_target, _insert_action, _insert_proposal, proposal_ref

from .canonical import canonicalize_purchase, reconcile_quote
from .model import CancelAction, CreateProposal, ReadProposalChange, ReplaceProposal


JOURNAL_PREFIX = "PROCUREMENT_"
JOURNAL_TYPES = frozenset(JOURNAL_PREFIX + name for name in ("CREATED", "REPLACED", "UNCHANGED", "CANCELLED"))
_PROPOSAL_FIELDS = (
    "proposal_id", "session_id", "action_revision", "schema_version",
    "canonical_payload", "amount_cents", "payload_hash",
)
_NONTERMINAL = frozenset({"PROPOSED", "REVIEW_REQUIRED", "BLOCKED", "VALIDATED"})
_TERMINAL = frozenset({"EXECUTED", "CANCELLED"})
_MAX_SIGNED64 = 2**63 - 1
_HASH_CHARACTERS = frozenset("0123456789abcdef")


class _MutationHistory(History):
    """Join an open worker transaction for the PG-06 mutation handlers."""

    def transaction(self):
        return nullcontext()

    def read(self):
        raise RuntimeError("A separate read would roll back the mutation transaction")


def _digest(value):
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HASH_CHARACTERS


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _identity(kind, session, *components):
    return uuid5(NAMESPACE_URL, "proofgate:proposal-command:v1:" + _json([kind, session, *components])).hex


def _fingerprint(payload):
    match payload:
        case CreateProposal(purchase):
            parts = ["create", canonicalize_purchase(purchase).canonical_payload]
        case ReplaceProposal(proposal_id, revision, expected_hash, purchase):
            if type(revision) is not int or not 1 <= revision <= _MAX_SIGNED64 or not _digest(expected_hash):
                raise ValueError("Expected a positive revision and a lowercase SHA-256")
            parts = ["replace", _text(proposal_id), revision, expected_hash,
                     canonicalize_purchase(purchase).canonical_payload]
        case CancelAction(action_id):
            parts = ["cancel", _text(action_id)]
        case _:
            raise ValueError("Unsupported proposal command")
    return sha256(_json(parts).encode("utf-8")).hexdigest()


def _result(proposal, action, previous_action_id=None):
    record = {field: proposal[field] for field in _PROPOSAL_FIELDS}
    record.update(action_id=action["action_id"], state=action["state"])
    if previous_action_id is not None:
        record["previous_action_id"] = previous_action_id
    return record


def _require_open_action(history, action):
    action_ref = Ref("Action", action["action_id"])
    receipts = history.find("ExecutionReceipt", {"action_id": action_ref.id})
    expected = tuple(Link("HAS_RECEIPT", Ref("ExecutionReceipt", receipt["receipt_id"]))
                     for receipt in receipts)
    if len(receipts) > 1 or history.links(action_ref, "HAS_RECEIPT") != expected:
        raise CommandRejected("INTEGRITY_ERROR")
    state = action.get("state")
    if state in _TERMINAL or receipts:
        raise CommandRejected("ACTION_TERMINAL")
    if state not in _NONTERMINAL:
        raise CommandRejected("INTEGRITY_ERROR")


def _create_revision(history, purchase, proposal_id, revision, request_id, principal_id):
    if revision > _MAX_SIGNED64:
        raise CommandRejected("VERSION_CONFLICT")
    session = history.session_id
    action_id = _identity("action", session, proposal_id, revision)
    action_ref = Ref("Action", action_id)
    if history.get(proposal_ref(proposal_id, revision)) is not None or history.get(action_ref) is not None:
        raise CommandRejected("INTEGRITY_ERROR")
    run_id = _identity("run", session, request_id)
    history.insert(Ref("AgentRun", run_id), {"mode": "proposal-intake", "principal_id": principal_id})
    proposal = _insert_proposal(history, purchase.to_proposal(proposal_id, revision, run_id))
    action = _insert_action(history, Action(action_id, proposal_id, revision))
    return proposal, action


def _create(history, payload, request_id, principal_id):
    reconcile_quote(history, payload.purchase)
    identity = _identity("proposal", history.session_id, request_id)
    proposal, action = _create_revision(history, payload.purchase, identity, 1, request_id, principal_id)
    return "CREATED", _result(proposal, action)


def _current_revision(history, proposal_id):
    proposals = history.find("PurchaseProposal", {"proposal_id": proposal_id}, order_by="action_revision")
    if not proposals:
        raise CommandRejected("REFERENCE_MISSING")
    current = proposals[-1]
    actions = history.find("Action", {"proposal_id": proposal_id,
                                      "action_revision": current["action_revision"]})
    if len(actions) != 1:
        raise CommandRejected("INTEGRITY_ERROR")
    action, target = _action_target(history, Ref("Action", actions[0]["action_id"]))
    return history.require(target), action


def _replace(history, payload, request_id, principal_id):
    current, old_action = _current_revision(history, payload.proposal_id)
    preconditions = (payload.expected_revision, payload.expected_payload_hash)
    if preconditions != (current["action_revision"], current["payload_hash"]):
        raise CommandRejected("VERSION_CONFLICT")
    _require_open_action(history, old_action)
    candidate = reconcile_quote(history, payload.purchase)
    body = json.loads(candidate.canonical_payload)
    if body["order_id"] != current["order_id"]:
        raise CommandRejected("VERSION_CONFLICT")
    if candidate.canonical_payload == current["canonical_payload"]:
        return "UNCHANGED", _result(current, old_action)

    prior = Ref("Action", old_action["action_id"])
    history.update(prior, {"state": "CANCELLED"})
    proposal, action = _create_revision(
        history, payload.purchase, payload.proposal_id, current["action_revision"] + 1, request_id, principal_id,
    )
    return "REPLACED", _result(proposal, action, previous_action_id=prior.id)


def _cancel(history, payload, request_id, principal_id):
    ref = Ref("Action", payload.action_id)
    action, target = _action_target(history, ref)
    _require_open_action(history, action)
    cancelled = history.update(ref, {"state": "CANCELLED"})
    return "CANCELLED", _result(history.require(target), cancelled)


_OPERATIONS = {CreateProposal: _create, ReplaceProposal: _replace, CancelAction: _cancel}


def _event_ref(history, request_id):
    return Ref("ChangeEvent", _identity("event", history.session_id, request_id))


def _write_change(history, ref, request_id, principal_id, recorded_at, fingerprint, status, result):
    details = {"request_id": request_id, "fingerprint": fingerprint, "result": result}
    if "previous_action_id" in result:
        details["previous_action_id"] = result["previous_action_id"]
    event = ChangeEvent(
        ref.id, JOURNAL_PREFIX + status, Ref("Action", result["action_id"]), principal_id,
        recorded_at, recorded_at, _last_sequence(history) + 1, _json(details),
    )
    _record_event(history, event)


def _recover_result(history, entry, details):
    result = details["result"]
    target_action = Ref("Action", _text(result["action_id"]))
    event = Ref("ChangeEvent", entry["event_id"])
    if history.links(event, "TARGETS") != (Link("TARGETS", target_action),):
        raise ValueError("Unexpected command target")
    action, proposal_ref = _action_target(history, target_action)
    historical_state = result["state"]
    if entry["event_type"] == JOURNAL_PREFIX + "CANCELLED":
        states = {"CANCELLED"}
    elif entry["event_type"] == JOURNAL_PREFIX + "UNCHANGED":
        states = _NONTERMINAL
    else:
        states = {"PROPOSED"}
    expected = _result(history.require(proposal_ref), {**action, "state": historical_state},
                       previous_action_id=details.get("previous_action_id"))
    if historical_state not in states or expected != result:
        raise ValueError("Stored request result differs from its proposal")
    return result


def _read_change(history, ref, request_id, principal_id):
    entry = history.get(ref)
    if entry is None:
        return None
    if entry["event_type"] not in JOURNAL_TYPES:
        raise CommandRejected("INTEGRITY_ERROR")
    if entry["actor_id"] != principal_id:
        raise CommandRejected("FORBIDDEN")
    try:
        details = json.loads(entry["details"])
        fingerprint = details["fingerprint"]
        if not _digest(fingerprint) or details["request_id"] != request_id:
            raise ValueError("Invalid request journal entry")
        return fingerprint, _recover_result(history, entry, details)
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error


def process(history, payload, request_id, principal_id, recorded_at):
    """Dispatch already-authorized requests on the coordinator's owner thread."""
    principal_id = _text(principal_id)
    if isinstance(payload, ReadProposalChange):
        request_id = _text(payload.request_id)
        with history.read():
            recovered = _read_change(history, _event_ref(history, request_id), request_id, principal_id)
            return recovered[1] if recovered is not None else None

    request_id = _text(request_id)
    fingerprint = _fingerprint(payload)
    ref = _event_ref(history, request_id)
    with history.transaction():
        found = _read_change(history, ref, request_id, principal_id)
        if found is not None:
            if found[0] != fingerprint:
                raise CommandRejected("VERSION_CONFLICT")
            return found[1]

        mutations = _MutationHistory(history._store)
        status, result = _OPERATIONS[type(payload)](mutations, payload, request_id, principal_id)
        _write_change(mutations, ref, request_id, principal_id, recorded_at, fingerprint, status, result)
        return result
