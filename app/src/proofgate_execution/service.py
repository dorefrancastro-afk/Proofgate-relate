"""Evaluate and record one simulated effect inside the caller's owner transaction."""
from dataclasses import dataclass
import re
from uuid import uuid4

from proofgate.commands import CommandRejected
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.persistence import _json, persist_evaluation, read_evaluation
from proofgate_evaluation.planning import plan_evaluation
from proofgate_graph.context import ChangeEvent, _last_sequence, _record_event, _text
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _int64
from proofgate_provenance.contracts import action_target
from proofgate_resolution.coordinator import _iso

from .ledger import bind_key, bound_key, create_effect, find_effect
from .model import ExecutionOutcome, RecoverExecution


_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class ExecutionContext:
    actor: str
    source: str
    anchors: tuple
    now: object
    cutoff: int
    budgets: dict


def _valid_target(command):
    _text(command.action_id)
    _int64(command.action_revision)
    if not isinstance(command.payload_hash, str) or not _DIGEST.fullmatch(command.payload_hash):
        raise CommandRejected("INVALID_COMMAND")


def _admit(reader, command, context):
    _valid_target(command)
    history = reader.history
    current = history.require(Ref("Action", command.action_id))
    action, _, proposal = action_target(
        history, current["action_id"], current["action_revision"], current["payload_hash"],
    )
    authority = _grant(
        reader, context.source, context.actor, "EXECUTE", proposal["scope_id"],
        context.now, context.cutoff, context.anchors,
    )
    key = bound_key(history, command, context.actor)
    if (command.action_revision, command.payload_hash) != (action["action_revision"], action["payload_hash"]):
        raise CommandRejected("VERSION_CONFLICT")
    return action, authority, key


def _access(history, action, saved, context, authority):
    identity = uuid4().hex
    when = _iso(context.now)
    body = {"receipt_id": saved.receipt_id, "decision_id": saved.decision_id,
            "evaluation_authority_refs": authority}
    event = ChangeEvent(
        identity, "SIMULATED_EXECUTION_ACCESSED", Ref("Action", action["action_id"]),
        context.actor, when, when, _last_sequence(history) + 1, _json(body),
    )
    _record_event(history, event)


def _existing(history, action, receipt, context, authority):
    try:
        ref = Ref("Decision", receipt.decision_id)
        decision = read_evaluation(history, history.require(ref), context.budgets)
    except CommandRejected:
        return ExecutionOutcome("UNKNOWN", error="EXECUTION_LEDGER_INTEGRITY")
    if decision.status != "VALIDATED" or decision.decision.evaluation_operation != "EXECUTE":
        return ExecutionOutcome("UNKNOWN", error="EXECUTION_LEDGER_INTEGRITY")
    _access(history, action, receipt, context, authority)
    return ExecutionOutcome("EXISTING", "EXECUTED", decision, receipt)


def _new_effect(reader, action, context, authority):
    history = reader.history
    decision_id = uuid4().hex
    plan = plan_evaluation(
        reader, action["action_id"], action["action_revision"], action["payload_hash"],
        context.now, context.cutoff, context.anchors, authority, decision_id,
    )
    decision = persist_evaluation(
        history, plan, action, decision_id, context.actor, "EXECUTE", authority, context.budgets,
    )
    if decision.status != "VALIDATED":
        return ExecutionOutcome("NONE", decision.status, decision)
    current = history.require(Ref("Action", action["action_id"]))
    saved = create_effect(history, current, decision.decision)
    return ExecutionOutcome("CREATED", "EXECUTED", decision, saved)


def execute(reader, command, context):
    history = reader.history
    action, authority, key = _admit(reader, command, context)
    receipt = find_effect(history, action)
    if receipt is not None:
        result = _existing(history, action, receipt, context, authority)
        if result.effect_outcome == "EXISTING" and not isinstance(command, RecoverExecution):
            bind_key(history, key)
        return result
    if isinstance(command, RecoverExecution):
        return ExecutionOutcome("NONE", action["state"])
    if action["state"] == "CANCELLED":
        raise CommandRejected("CANCELLED")
    bind_key(history, key)
    return _new_effect(reader, action, context, authority)
