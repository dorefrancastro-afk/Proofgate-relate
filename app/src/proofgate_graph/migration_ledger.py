"""Verify the complete execution ledger on a closed v1 migration source."""

from proofgate.commands import CommandRejected
from proofgate.replay_inspect import _ReadOnlyStore, _SnapshotHistory
from proofgate_evidence.integrity import EvidenceError
from proofgate_execution.ledger import KeyBinding, _stored_binding, find_effect

from .history import Ref
from .procurement import _action_target


_LEDGER_INTEGRITY = "MIGRATION_SOURCE_LEDGER_INTEGRITY"


def _verify_key(history, fields):
    try:
        projection = KeyBinding(**{name: value for name, value in fields.items() if name != "fingerprint"})
        saved = _stored_binding(history, projection)
        if saved != projection or projection.session_id != history.session_id:
            raise EvidenceError(_LEDGER_INTEGRITY)
        action, _ = _action_target(history, Ref("Action", projection.action_id))
        if (action["action_revision"], action["payload_hash"]) != (
            projection.action_revision, projection.payload_hash,
        ):
            raise EvidenceError(_LEDGER_INTEGRITY)
    except (CommandRejected, KeyError, TypeError, ValueError) as error:
        raise EvidenceError(_LEDGER_INTEGRITY) from error


def verify_migration_ledger(connection, graph, session):
    """Check receipts through the existing ledger and keys against their exact action."""
    history = _SnapshotHistory(_ReadOnlyStore(session, connection))
    nodes = graph.nodes.values()
    receipts = sum(find_effect(history, node.fields) is not None for node in nodes if node.label == "Action")
    ledger = graph.ledger()
    if receipts != ledger["receipts"] or receipts != ledger["effects"]:
        raise EvidenceError(_LEDGER_INTEGRITY)
    for node in nodes:
        if node.label == "ExecutionKey":
            _verify_key(history, node.fields)
