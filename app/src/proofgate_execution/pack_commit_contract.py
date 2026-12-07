"""Describe one atomic v2 execution attempt without authorizing or writing one."""

from dataclasses import dataclass

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import _read_proof
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _int64
from proofgate_graph.source_binding import _hex, _text
from proofgate_graph.validation import utc_time
from proofgate_packs.registry import SIMULATION_ADAPTERS
from proofgate_proposals.pack_actions import _canonical_body
from proofgate_provenance.routes import RouteEdge

from .ledger import _json
from .pack_final import PackFinalPreparation
from .pack_inspection import CurrentTargetObservation
from .pack_ledger import PackKeyBinding, pack_effect_ids


@dataclass(frozen=True)
class NativeRowRequirement:
    ref: Ref
    fields: tuple[tuple[str, int | str | None], ...]


@dataclass(frozen=True)
class PackCommitContract:
    rows: tuple[NativeRowRequirement, ...]
    links: tuple[RouteEdge, ...]


# These gates remain true even if a supplied projection is structurally exact.
_UNVERIFIED = ("DURABLE_EXECUTE_DECISION_UNVERIFIED", "PG35_PROVENANCE_ADMISSION_UNAVAILABLE")
_SUBJECT = ("workspace_id", "session_id", "scope_id", "action_id", "revision_id",
            "action_revision", "payload_hash")


def _identity_context(target, binding, decision_id):
    if type(target) is not CurrentTargetObservation or type(binding) is not PackKeyBinding:
        raise CommandRejected("PACK_EXECUTION_CONTRACT_INVALID")
    action, plan, cut = target.action, target.catalog, target.cut
    subject = {name: getattr(action, name) for name in _SUBJECT}
    _canonical_body(action)
    try:
        _text(decision_id)
        _text(binding.principal_id)
        _hex(binding.key_hash, 64)
        _hex(action.workspace_id, 32)
        _hex(action.revision_id, 32)  # Compact UUID5 from the action revision producer.
        _hex(action.payload_hash, 64)
        _int64(action.action_revision)
        _int64(binding.action_revision)
        sequence = _int64(cut.recorded_sequence, minimum=0)
        _int64(sequence + 1)
        if any(getattr(binding, name) != value for name, value in subject.items()):
            raise ValueError
        if (type(binding.adapter) is not tuple or len(binding.adapter) != 2
                or type(binding.adapter[1]) is not int or binding.adapter != target.adapter
                or binding.adapter not in SIMULATION_ADAPTERS
                or (plan.workspace_id, plan.session_id, plan.scope_id) != (
                    binding.workspace_id, binding.session_id, binding.scope_id,
                )
                or (utc_time(plan.effective_at), plan.knowledge_cutoff_sequence) != (
                    cut.effective_at, sequence,
                )):
            raise ValueError
    except (AttributeError, TypeError, ValueError) as error:
        raise CommandRejected("PACK_EXECUTION_CONTRACT_INVALID") from error
    return subject


def _row(ref, fields):
    return NativeRowRequirement(ref, tuple(sorted(fields.items())))


def _execution_refs(binding):
    return tuple(Ref(label, identity) for label, identity in zip(
        ("ExecutionReceipt", "SimulatedExecution", "ChangeEvent"), pack_effect_ids(binding), strict=True,
    ))


def plan_pack_commit(prepared: PackFinalPreparation, decision_id: str) -> PackCommitContract:
    """Describe a fresh attempt, separate from recovery of any historical receipt."""
    if type(prepared) is not PackFinalPreparation or decision_id == getattr(prepared.expected_coverage.decision, "id", None):
        raise CommandRejected("PACK_EXECUTION_CONTRACT_INVALID")
    return _commit_contract(prepared.target, prepared.idempotency, decision_id)


def _key_fields(binding):
    adapter_id, adapter_version = binding.adapter
    return {name: getattr(binding, name) for name in _SUBJECT} | {
        "adapter_id": adapter_id, "adapter_version": adapter_version,
        "key_hash": binding.key_hash, "principal_id": binding.principal_id, "fingerprint": binding.fingerprint,
    }


def _commit_contract(target, binding, decision_id):
    subject = _identity_context(target, binding, decision_id)
    plan, cut = target.catalog, target.cut
    action = Ref("Action", binding.action_id)
    revision = Ref("ActionRevision", binding.revision_id)
    decision = Ref("Decision", decision_id)
    key = Ref("ExecutionKey", binding.key_hash)
    receipt, effect, event = _execution_refs(binding)
    adapter_id, adapter_version = binding.adapter
    adapter = {"adapter_id": adapter_id, "adapter_version": adapter_version}
    cut_fields = {"effective_at": plan.effective_at, "knowledge_cutoff_sequence": cut.recorded_sequence}
    attempt = subject | adapter | cut_fields | {
        "decision_id": decision.id, "receipt_id": receipt.id, "effect_id": effect.id,
        "recorded_sequence": cut.recorded_sequence + 1,
    }
    return PackCommitContract(
        (
            _row(action, subject | {"state": "EXECUTED", "current_decision_id": decision.id}),
            _row(decision, subject | cut_fields | {
                "decision_id": decision.id, "evaluation_principal_id": binding.principal_id,
                "evaluation_authority_refs_json": _json(sorted(target.authority_version_ids)),
                "evaluation_operation": "EXECUTE", "status": "VALIDATED", "coverage_status": "COMPLETE",
                "pack_id": plan.pack_id, "pack_version": plan.pack_version, "pack_digest": plan.pack_digest,
                "scope_revision": plan.scope_revision,
            }),
            _row(key, _key_fields(binding)),
            _row(receipt, attempt),
            _row(effect, attempt | {"event_id": event.id}),
            _row(event, {"workspace_id": binding.workspace_id, "session_id": binding.session_id,
                         "event_id": event.id, "event_type": "SIMULATED_EXECUTION",
                         "actor_id": binding.principal_id, "effective_at": plan.effective_at,
                         "recorded_at": plan.effective_at, "recorded_sequence": cut.recorded_sequence + 1,
                         "details": _json({"decision_id": decision.id, "receipt_id": receipt.id,
                                           "effect_id": effect.id})}),
        ),
        (
            RouteEdge(action, "EXECUTES", revision), RouteEdge(action, "VERIFIED_BY", decision),
            RouteEdge(action, "HAS_RECEIPT", receipt), RouteEdge(receipt, "AUTHORIZED_BY", decision),
            RouteEdge(effect, "FOR_ACTION", action), RouteEdge(effect, "PRODUCED_RECEIPT", receipt),
            RouteEdge(event, "TARGETS", action),
        ),
    )


def _fields_match(requirement, fields):
    return type(fields) is dict and all(
        name in fields and type(fields[name]) is type(expected) and fields[name] == expected
        for name, expected in requirement.fields
    )


def _links_match(expected, links):
    observed = set(links)
    if not expected <= observed or len(observed) != len(links):
        return False
    outgoing = {(edge.source, edge.relation) for edge in expected if edge.relation != "VERIFIED_BY"}
    exclusive_incoming = {"HAS_RECEIPT", "PRODUCED_RECEIPT", "FOR_ACTION", "AUTHORIZED_BY"}
    incoming = {(edge.target, edge.relation) for edge in expected if edge.relation in exclusive_incoming}
    return not any(
        (edge.source, edge.relation) in outgoing or (edge.target, edge.relation) in incoming
        for edge in observed - expected
    )


def commit_projection_diagnostics(contract: PackCommitContract, rows, links) -> tuple[str, ...]:
    """Check supplied row/edge shape and always preserve provenance and custody blockers.

    The caller would have to prove how a native snapshot was selected. This
    check cannot infer commit, absence, completeness or permission from rows.
    """
    diagnostics = set(_UNVERIFIED)
    expected = {item.ref: item for item in contract.rows}
    try:
        observed = dict(rows)
        if len(rows) != len(observed) or observed.keys() != expected.keys():
            diagnostics.add("EXECUTION_ROW_CARDINALITY_UNVERIFIED")
    except (TypeError, ValueError):
        observed = {}
        diagnostics.add("EXECUTION_ROW_CARDINALITY_UNVERIFIED")
    try:
        if not _links_match(set(contract.links), links):
            diagnostics.add("EXECUTION_LINK_MISMATCH")
    except (AttributeError, TypeError, ValueError):
        diagnostics.add("EXECUTION_LINK_MISMATCH")
    if any(type(ref) is not Ref for ref in observed):
        diagnostics.add("EXECUTION_ROW_CARDINALITY_UNVERIFIED")
    for ref in expected.keys() & observed.keys():
        if not _fields_match(expected[ref], observed[ref]):
            diagnostics.add("DUPLICATE_KEY_CONFLICT" if ref.label == "ExecutionKey" else "EXECUTION_ROW_MISMATCH")
        elif ref.label == "Decision":
            try:
                _int64(observed[ref]["decision_sequence"])
                _read_proof(observed[ref])
            except (AttributeError, KeyError, TypeError, ValueError):
                diagnostics.add("EXECUTE_DECISION_PROOF_MISMATCH")
    return tuple(sorted(diagnostics))
