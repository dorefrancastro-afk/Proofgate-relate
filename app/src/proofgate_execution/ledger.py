"""Relate-only effect, receipt, and idempotency ledger for the execution owner."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate.storage import RelateStore
from proofgate_graph import schema as graph_schema
from proofgate_graph.context import ChangeEvent, _last_sequence, _record_event
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.outcomes import (
    DecisionRecord, RecordExecutionReceipt, _authorizing_decision, _check_index,
    _history_rows, _receipt_for_action, _receipt_record, record_receipt,
)
from proofgate_graph.procurement import _action_target, _int64
from proofgate_graph.repository import GraphStore
from proofgate_graph.validation import utc_time
from proofgate_proposals.operations import _MutationHistory, _digest

from .model import SimulatedReceipt


_MARKER = {"namespace": "proofgate-execution", "layout_revision": 1}
_READ_MARKER = "MATCH (m:ProofGateExecutionSchema) RETURN properties(m) AS marker"
_ADDITIONAL_CONSTRAINTS = (
    ("proofgate_execution_namespace", "ProofGateExecutionSchema", ("namespace",)),
    ("proofgate_execution_key", "ExecutionKey", ("session_id", "key_hash")),
    ("proofgate_simulated_effect", "SimulatedExecution", ("session_id", "effect_id")),
    ("proofgate_simulated_action", "SimulatedExecution", ("session_id", "action_id")),
    ("proofgate_simulated_receipt", "SimulatedExecution", ("session_id", "receipt_id")),
)
_UNPROVEN_EFFECTS = (
    "MATCH (n:ExecutionKey) RETURN 1 AS found LIMIT 1",
    "MATCH (n:SimulatedExecution) RETURN 1 AS found LIMIT 1",
    "MATCH (n:ExecutionReceipt) RETURN 1 AS found LIMIT 1",
    "MATCH (n:Action {state:'EXECUTED'}) RETURN 1 AS found LIMIT 1",
    "MATCH (n:ChangeEvent {event_type:'SIMULATED_EXECUTION'}) RETURN 1 AS found LIMIT 1",
)
_EVENT_TYPE = "SIMULATED_EXECUTION"
_ACTION_FIELDS = ("action_id", "proposal_id", "action_revision", "payload_hash")


class ExecutionStore(GraphStore):
    """Extend the exact source/decision layout before admitting execution commands."""

    def __init__(self, path, session_id):
        if path.exists():
            with self._open(path, read_only=True) as connection:
                _inspect_layout(connection.execute)
        RelateStore.__init__(self, path, session_id)
        try:
            with self._transaction():
                base = _inspect_layout(self._execute)
                if base is not None:
                    _install(self, base)
                    _inspect_layout(self._execute)
        except BaseException as error:
            try:
                self.close()
            except Exception as close_error:
                error.add_note(f"Store close also failed: {type(close_error).__name__}")
            raise


def _matches_marker(rows):
    return rows == [{"marker": _MARKER}] and type(rows[0]["marker"]["layout_revision"]) is int


def _inspect_layout(execute):
    markers = execute(_READ_MARKER).data()
    if not markers:
        base = graph_schema._inspect_layout(execute)
        if any(execute(query).data() for query in _UNPROVEN_EFFECTS):
            raise graph_schema.GraphSchemaMismatch("The original store contains unverified execution data")
        return base
    if not _matches_marker(markers):
        raise graph_schema.GraphSchemaMismatch("Unrecognized execution layout marker")

    graph_schema._require_complete_marker(execute(graph_schema._READ_MARKERS).data())
    complete = graph_schema._Layout.COMPLETE
    constraints = (*graph_schema._CONSTRAINTS[complete], *_ADDITIONAL_CONSTRAINTS)
    graph_schema._check_constraints(execute(graph_schema._SHOW_CONSTRAINTS).data(), constraints)
    graph_schema._check_indexes(execute(graph_schema._SHOW_INDEXES).data(), constraints,
                                graph_schema._INDEXES[complete])
    return None


def _install(store, base):
    if base is not graph_schema._Layout.COMPLETE:
        graph_schema._write_layout(store, base)
    for name, label, properties in _ADDITIONAL_CONSTRAINTS:
        fields = ", ".join(f"n.{field}" for field in properties)
        store._execute(f"CREATE CONSTRAINT {name} FOR (n:{label}) REQUIRE ({fields}) IS UNIQUE")
    store._execute(
        "CREATE (:ProofGateExecutionSchema {namespace:$namespace, layout_revision:$layout_revision})",
        _MARKER,
    )


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _identity(kind, *fields):
    return sha256(_json(["proofgate.execution.v1", kind, *fields]).encode("utf-8")).hexdigest()


def _integrity():
    raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")


@dataclass(frozen=True)
class KeyBinding:
    key_hash: str
    session_id: str
    action_id: str
    action_revision: int
    payload_hash: str
    principal_id: str

    @property
    def fingerprint(self) -> str:
        return _identity("EXECUTE", self.session_id, self.action_id, self.action_revision,
                         self.payload_hash, self.principal_id)

    def record(self):
        return {**asdict(self), "fingerprint": self.fingerprint}


def _key_id(key):
    if not isinstance(key, str) or not key.strip() or len(key.encode("utf-8")) > 128:
        raise ValueError("An idempotency key needs 1 to 128 UTF-8 bytes and nonblank content")
    return _identity("key", key)


def _validate_binding(binding):
    texts = (binding.session_id, binding.action_id, binding.principal_id)
    if any(not isinstance(value, str) or not value.strip() for value in texts):
        raise ValueError("Invalid idempotency binding identity")
    if type(binding.action_revision) is not int or not 1 <= binding.action_revision < 2**63:
        raise ValueError("Invalid idempotency binding revision")
    if not all(map(_digest, (binding.key_hash, binding.payload_hash))):
        raise ValueError("Invalid idempotency binding digest")


def _one_record(history, statement, parameters):
    rows = history.query(statement, parameters)
    if len(rows) > 1:
        _integrity()
    return rows[0]["record"] if rows else None


def _stored_binding(history, binding):
    row = _one_record(history,
        "MATCH (k:ExecutionKey {session_id:$session,key_hash:$key}) "
        "RETURN properties(k) AS record LIMIT 2",
        {"session": history.session_id, "key": binding.key_hash},
    )
    if row is None:
        return None
    try:
        saved = KeyBinding(**{field: row[field] for field in asdict(binding)})
        _validate_binding(saved)
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY") from error
    if saved.record() != row:
        _integrity()
    return saved


def _check_bound_key(history, binding):
    _validate_binding(binding)
    if history.session_id != binding.session_id:
        _integrity()
    existing = _stored_binding(history, binding)
    if existing is not None and existing != binding:
        raise CommandRejected("DUPLICATE_KEY_CONFLICT")
    return existing is not None


def bound_key(history: History, payload, actor: str) -> KeyBinding:
    """Check prior association before comparing the requested action revision to storage."""
    binding = KeyBinding(_key_id(payload.idempotency_key), history.session_id, payload.action_id,
                         payload.action_revision, payload.payload_hash, actor)
    _check_bound_key(history, binding)
    return binding


def bind_key(history: History, binding: KeyBinding) -> None:
    """Durably bind a compatible key when its containing transaction commits."""
    if _check_bound_key(history, binding):
        return
    record = binding.record()
    saved = _one_record(history,
        "MATCH (a:Action {session_id:$session,action_id:$action}) "
        "WHERE a.action_revision=$revision AND a.payload_hash=$payload_hash "
        "CREATE (k:ExecutionKey) SET k += $fields RETURN properties(k) AS record",
        {"session": binding.session_id, "action": binding.action_id, "revision": binding.action_revision,
         "payload_hash": binding.payload_hash, "fields": record},
    )
    if saved != record:
        _integrity()


@dataclass(frozen=True)
class _Identities:
    receipt: str
    effect: str
    event: str


def _identities(history, action):
    return _Identities(*(_identity(kind, history.session_id, action.id) for kind in ("receipt", "effect", "event")))


def _exact_action(history, requested):
    action = Ref("Action", requested["action_id"])
    stored, _ = _action_target(history, action)
    if any(stored[field] != requested[field] for field in _ACTION_FIELDS):
        _integrity()
    return action, stored


def _effect_for_action(history, action, identities):
    params = {"session": history.session_id, "action": action.id, "effect": identities.effect}
    row = _one_record(history,
        "MATCH (e:SimulatedExecution {session_id:$session}) "
        "WHERE e.action_id=$action OR e.effect_id=$effect RETURN properties(e) AS record LIMIT 2",
        params,
    )
    incoming = _one_record(history,
        "MATCH (e:SimulatedExecution)-[:FOR_ACTION]->(a:Action {session_id:$session,action_id:$action}) "
        "RETURN properties(e) AS record LIMIT 2",
        {"session": history.session_id, "action": action.id},
    )
    if row != incoming:
        _integrity()
    return row


def _event_for_action(history, action, identities):
    event = history.get(Ref("ChangeEvent", identities.event))
    inbound = _one_record(history,
        "MATCH (e:ChangeEvent {event_type:$type})-[:TARGETS]->(a:Action {session_id:$session,action_id:$action}) "
        "RETURN properties(e) AS record LIMIT 2",
        {"session": history.session_id, "action": action.id, "type": _EVENT_TYPE},
    )
    if event != inbound:
        _integrity()
    return event


def _effect_fields(session, action, decision_id, stamp, sequence, identities):
    return {
        **{field: action[field] for field in _ACTION_FIELDS},
        "session_id": session, "effect_id": identities.effect, "receipt_id": identities.receipt,
        "event_id": identities.event, "decision_id": decision_id, "effective_at": stamp,
        "recorded_sequence": sequence,
    }


def _check_effect_links(history, action, identities):
    rows = history.query(
        "MATCH (e:SimulatedExecution {session_id:$session,effect_id:$effect})-[r]->(n) "
        "RETURN type(r) AS relation, labels(n) AS labels, n.session_id AS session, "
        "n.action_id AS action, n.receipt_id AS receipt LIMIT 3",
        {"session": history.session_id, "effect": identities.effect},
    )
    expected = (
        {"relation": "FOR_ACTION", "labels": ["Action"], "session": history.session_id,
         "action": action.id, "receipt": None},
        {"relation": "PRODUCED_RECEIPT", "labels": ["ExecutionReceipt"], "session": history.session_id,
         "action": action.id, "receipt": identities.receipt},
    )
    if len(rows) != len(expected) or any(row not in rows for row in expected):
        _integrity()
    owner = _one_record(history,
        "MATCH (e:SimulatedExecution)-[:PRODUCED_RECEIPT]->"
        "(r:ExecutionReceipt {session_id:$session,receipt_id:$receipt}) "
        "RETURN properties(e) AS record LIMIT 2",
        {"session": history.session_id, "receipt": identities.receipt},
    )
    if owner is None or (owner.get("session_id"), owner.get("effect_id")) != (history.session_id, identities.effect):
        _integrity()


def _event_details(identities, decision_id):
    return _json({"effect_id": identities.effect, "receipt_id": identities.receipt, "decision_id": decision_id})


def _check_event(history, action, event, receipt, decision, identities):
    _int64(event["recorded_sequence"])
    expected = {
        "session_id": history.session_id, "event_id": identities.event, "event_type": _EVENT_TYPE,
        "actor_id": decision["evaluation_principal_id"], "effective_at": receipt.effective_at,
        "recorded_at": receipt.effective_at, "recorded_sequence": receipt.recorded_sequence,
        "details": _event_details(identities, receipt.decision_id),
    }
    link = history.links(Ref("ChangeEvent", identities.event), "TARGETS")
    if event != expected or link != (Link("TARGETS", action),):
        _integrity()


def _validated_receipt(history, receipt, fields, identities):
    rows = _history_rows(history, fields)
    _check_index(fields, rows)
    verified = _receipt_record(history, receipt, rows)
    _int64(verified.action_revision)
    _int64(verified.recorded_sequence)
    if verified.commit_observed_at is not None:
        utc_time(verified.commit_observed_at)
    if verified.receipt_id != identities.receipt or verified.decision_id != fields["current_decision_id"]:
        _integrity()
    if receipt.get("proposal_id") != fields["proposal_id"] or receipt.get("effect_id") != identities.effect:
        _integrity()
    return verified, rows[-1]


def _verified_effect(history, action, fields, identities):
    receipt = _receipt_for_action(history, action)
    effect = _effect_for_action(history, action, identities)
    event = _event_for_action(history, action, identities)
    if receipt is None:
        if fields["state"] == "EXECUTED" or effect is not None or event is not None:
            _integrity()
        return None
    if fields["state"] != "EXECUTED" or effect is None or event is None:
        _integrity()
    verified, decision = _validated_receipt(history, receipt, fields, identities)
    _int64(effect["action_revision"])
    _int64(effect["recorded_sequence"])
    expected = _effect_fields(history.session_id, fields, verified.decision_id, verified.effective_at,
                              verified.recorded_sequence, identities)
    if effect != expected:
        _integrity()
    _check_effect_links(history, action, identities)
    _check_event(history, action, event, verified, decision, identities)
    return SimulatedReceipt(
        verified.receipt_id, identities.effect, action.id, fields["proposal_id"], verified.action_revision,
        verified.payload_hash, verified.decision_id, verified.effective_at, verified.recorded_sequence,
        verified.commit_observed_at,
    )


def find_effect(history: History, action: dict) -> SimulatedReceipt | None:
    """Prove one committed simulated effect, or absence without orphaned ledger evidence."""
    try:
        identity, fields = _exact_action(history, action)
        return _verified_effect(history, identity, fields, _identities(history, identity))
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY") from error


def _write_effect(history, action, fields, identities):
    rows = history.query(
        "MATCH (a:Action {session_id:$session,action_id:$action}), "
        "(r:ExecutionReceipt {session_id:$session,receipt_id:$receipt}) "
        "SET r.proposal_id=$proposal, r.effect_id=$effect "
        "CREATE (e:SimulatedExecution), (e)-[:FOR_ACTION]->(a), (e)-[:PRODUCED_RECEIPT]->(r) "
        "SET e += $fields RETURN e.effect_id AS effect",
        {"session": history.session_id, "action": action.id, "receipt": identities.receipt,
         "proposal": fields["proposal_id"], "effect": identities.effect, "fields": fields},
    )
    if rows != [{"effect": identities.effect}]:
        _integrity()


def _validated_decision(history, stored, decision):
    rows = _history_rows(history, stored)
    _check_index(stored, rows)
    row = _authorizing_decision(rows, decision.decision_id)
    names = ("action_id", "action_revision", "payload_hash", "effective_at", "evaluation_principal_id")
    if any(row[name] != getattr(decision, name) for name in names):
        _integrity()
    if stored["state"] != "VALIDATED" or stored["current_decision_id"] != decision.decision_id:
        _integrity()
    return row


def create_effect(history: History, action: dict, decision: DecisionRecord) -> SimulatedReceipt:
    """Append the effect in the current owner transaction, after fresh final validation."""
    try:
        target, stored = _exact_action(history, action)
        row = _validated_decision(history, stored, decision)
        identities = _identities(history, target)
        if _verified_effect(history, target, stored, identities) is not None:
            _integrity()

        joined = _MutationHistory(history._store)
        sequence = _last_sequence(history) + 1
        stamp = row["effective_at"]
        record_receipt(joined, RecordExecutionReceipt(identities.receipt, target.id,
                                                    decision.decision_id, sequence, stamp))
        fields = _effect_fields(history.session_id, stored, decision.decision_id, stamp, sequence, identities)
        _write_effect(history, target, fields, identities)
        _record_event(joined, ChangeEvent(
            identities.event, _EVENT_TYPE, target, row["evaluation_principal_id"], stamp, stamp,
            sequence, _event_details(identities, decision.decision_id),
        ))
        history.update(target, {"state": "EXECUTED"})
        receipt = find_effect(history, action)
        if receipt is None:
            _integrity()
        return receipt
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY") from error
