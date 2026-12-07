"""Read-only idempotency contract for the v2 simulation boundary.

The v2 store has the shared execution labels and constraints. The legacy
receipt reader and writer still require Action EXECUTES PurchaseProposal and
a legacy EXECUTE DecisionRecord. A v2 ActionRevision or VERIFY decision
cannot satisfy that contract. This module neither writes nor recovers a
receipt. It detects native rows that need a separate reconciliation path.
"""

from dataclasses import dataclass

from proofgate.commands import CommandRejected

from .ledger import _identity, _key_id


@dataclass(frozen=True)
class PackKeyBinding:
    key_hash: str
    workspace_id: str
    session_id: str
    scope_id: str
    principal_id: str
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    adapter: tuple[str, int]

    @property
    def fingerprint(self) -> str:
        return _identity(
            "pack-v2-execute", self.workspace_id, self.session_id, self.scope_id,
            self.principal_id, self.action_id, self.revision_id, self.action_revision,
            self.payload_hash, *self.adapter,
        )


def pack_key_binding(action, principal_id, adapter, key):
    try:
        digest = _key_id(key)
    except ValueError as error:
        raise CommandRejected("INVALID_IDEMPOTENCY_KEY") from error
    return PackKeyBinding(
        digest, action.workspace_id, action.session_id, action.scope_id, principal_id,
        action.action_id, action.revision_id, action.action_revision, action.payload_hash, adapter,
    )


def pack_effect_ids(binding):
    """Stable IDs per action across compatible request keys."""
    owner = binding.workspace_id, binding.session_id, binding.action_id
    return tuple(_identity(f"pack-v2-{kind}", *owner) for kind in ("receipt", "effect", "event"))


# The shared labels include historical rows without v2 workspace metadata.
_KEY_OCCUPANCY = (
    "MATCH (k:ExecutionKey {session_id:$session}) "
    "WHERE k.key_hash=$key OR k.action_id=$action RETURN 1 AS found LIMIT 1"
)
_EXECUTE_DECISION_OCCUPANCY = (
    "MATCH (d:Decision {session_id:$session,action_id:$action,evaluation_operation:'EXECUTE',status:'VALIDATED'}) "
    "WHERE $staged IS NULL OR d.decision_id IS NULL OR d.decision_id <> $staged RETURN 1 AS found LIMIT 1"
)
_EFFECT_OCCUPANCY = (
    "MATCH (r:ExecutionReceipt {session_id:$session}) "
    "WHERE r.action_id=$action OR r.receipt_id IN [$legacy_receipt,$receipt] RETURN 1 AS found LIMIT 1",
    "MATCH (e:SimulatedExecution {session_id:$session}) "
    "WHERE e.action_id=$action OR e.effect_id IN [$legacy_effect,$effect] RETURN 1 AS found LIMIT 1",
    "MATCH (n:ChangeEvent {session_id:$session}) "
    "WHERE n.event_id IN [$legacy_event,$event] RETURN 1 AS found LIMIT 1",
    "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action})"
    "-[:HAS_RECEIPT]->(r:ExecutionReceipt) RETURN 1 AS found LIMIT 1",
    "MATCH (e:SimulatedExecution)-[:FOR_ACTION]->"
    "(a:Action {workspace_id:$workspace,session_id:$session,action_id:$action}) RETURN 1 AS found LIMIT 1",
    "MATCH (e:ChangeEvent {event_type:'SIMULATED_EXECUTION'})-[:TARGETS]->"
    "(a:Action {workspace_id:$workspace,session_id:$session,action_id:$action}) RETURN 1 AS found LIMIT 1",
)


def requires_ledger_reconciliation(catalog, binding: PackKeyBinding, *, staged_decision_id=None) -> bool:
    """Detect pre-existing attempts. Only the current transaction's staged decision is excluded."""
    if not catalog._store._in_transaction:
        raise CommandRejected("READ_TRANSACTION_REQUIRED")
    if catalog._context != {"workspace": binding.workspace_id, "session": binding.session_id}:
        raise CommandRejected("SESSION_MISMATCH")
    params = {
        f"legacy_{kind}": _identity(kind, binding.session_id, binding.action_id)
        for kind in ("receipt", "effect", "event")
    }
    receipt, effect, event = pack_effect_ids(binding)
    params.update(action=binding.action_id, key=binding.key_hash, receipt=receipt, effect=effect, event=event,
                  staged=staged_decision_id)
    queries = (_KEY_OCCUPANCY, _EXECUTE_DECISION_OCCUPANCY, *_EFFECT_OCCUPANCY)
    return any(catalog._execute(query, **params) for query in queries)
