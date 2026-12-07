"""Isolated v2 writer for a future owner-controlled execution transaction.

The normal owner dispatches it only with an isolated demo release.
Other profiles retain the PG-35 guard.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Literal

from proofgate.api_protocol import TrustedContext
from proofgate_approvals.pack_authority import bound_action
from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import (
    _EXECUTION_BLOCKERS, _json, _persist_pack_execution, _prepared_coverage_plan, _read_proof,
)
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _text
from proofgate_graph.versioned import VersionedCatalog
from proofgate_proposals.operations import _require_open_action
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .demo_release import _release_proof
from .ledger import _identity
from .pack_admission import _prepare_execution_assessment, _resolve_reviewed_rule, _verify_historical_admission
from .pack_commit_contract import _commit_contract, _key_fields
from .pack_inspection import CurrentTargetObservation, _catalog_context, _operator_authority
from .pack_ledger import pack_effect_ids, pack_key_binding, requires_ledger_reconciliation


@dataclass(frozen=True)
class ExecutePackAction:
    action_id: str
    action_revision: int
    payload_hash: str
    scope_id: str
    idempotency_key: str = field(repr=False)


@dataclass(frozen=True)
class RecoverPackExecution(ExecutePackAction):
    """Observe a receipt through the same owner without attempting a write."""


@dataclass(frozen=True)
class PackExecutionOutcome:
    effect_outcome: Literal["NONE", "CREATED", "EXISTING", "UNKNOWN"]
    status: str | None = None
    decision_id: str | None = None
    receipt_id: str | None = None
    effect_id: str | None = None
    effective_at: str | None = None
    knowledge_cutoff_sequence: int | None = None
    error: str | None = None


def _require_write_owner(catalog):
    if (not isinstance(catalog, VersionedCatalog) or not catalog._store._in_transaction
            or not catalog._store._catalog_writable):
        raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")


def _require_compatible_key(catalog, binding):
    expected = _key_fields(binding)
    rows = catalog._execute(
        "MATCH (k:ExecutionKey {session_id:$session,key_hash:$key}) "
        "RETURN properties(k) AS record LIMIT 2", key=binding.key_hash,
    )
    if len(rows) > 1:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")
    if rows:
        record = rows[0]["record"]
        if any(type(record.get(name)) is not type(value) or record.get(name) != value
               for name, value in expected.items()):
            raise CommandRejected("DUPLICATE_KEY_CONFLICT")


_APPEND_SIMULATION = (
    "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action})"
    "-[:EXECUTES]->(v:ActionRevision {workspace_id:$workspace,session_id:$session,scope_id:$scope,revision_id:$revision}), "
    "(a)-[:VERIFIED_BY]->(d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,decision_id:$decision}) "
    "WHERE a.state='VALIDATED' AND a.current_decision_id=d.decision_id AND a.revision_id=v.revision_id "
    "AND a.action_revision=$number AND v.revision=$number AND d.action_revision=$number "
    "AND a.payload_hash=$digest AND v.payload_hash=$digest AND d.payload_hash=$digest "
    "AND d.action_id=a.action_id AND d.revision_id=v.revision_id "
    "AND d.evaluation_operation='EXECUTE' AND d.status='VALIDATED' AND d.coverage_status='COMPLETE' "
    "AND d.knowledge_cutoff_sequence=$cutoff AND d.effective_at=$at AND d.pack_digest=$pack_digest "
    "AND d.scope_revision=$scope_revision AND d.pack_version=$pack_version "
    "AND d.pack_id=$pack_id AND d.evaluation_principal_id=$principal "
    "AND d.evaluation_authority_refs_json=$operator_grants AND d.evaluation_contract_sha256=$proof_sha256 "
    "CREATE (k:ExecutionKey), (r:ExecutionReceipt), (e:SimulatedExecution), (n:ChangeEvent), "
    "(a)-[:HAS_RECEIPT]->(r), (r)-[:AUTHORIZED_BY]->(d), "
    "(e)-[:FOR_ACTION]->(a), (e)-[:PRODUCED_RECEIPT]->(r), (n)-[:TARGETS]->(a) "
    "SET k += $key_fields, r += $receipt, e += $effect, n += $event, a.state='EXECUTED' "
    "RETURN k.key_hash AS key, r.receipt_id AS receipt, e.effect_id AS effect"
)


def _append_parameters(target, binding, decision_id, proof_sha256):
    contract = _commit_contract(target, binding, decision_id)
    fields = {row.ref.label: dict(row.fields) for row in contract.rows}
    return dict(
        scope=binding.scope_id, action=binding.action_id, revision=binding.revision_id,
        decision=decision_id, number=binding.action_revision, digest=binding.payload_hash,
        cutoff=target.cut.recorded_sequence, at=target.catalog.effective_at,
        pack_id=target.catalog.pack_id, pack_digest=target.catalog.pack_digest, pack_version=target.catalog.pack_version,
        scope_revision=target.catalog.scope_revision, principal=binding.principal_id,
        operator_grants=_json(sorted(target.authority_version_ids)), proof_sha256=proof_sha256,
        key_fields=fields["ExecutionKey"], receipt=fields["ExecutionReceipt"],
        effect=fields["SimulatedExecution"], event=fields["ChangeEvent"],
    )


def _append_simulation(catalog, reader, target, binding, decision, reviewed_rule_sha256, *, demo=None):
    """Write only ledger rows, in the transaction that persisted the final decision."""
    _require_write_owner(catalog)
    demo_proof = _release_proof(demo, catalog, target.action, binding.principal_id, target.catalog, target.adapter)
    if _EXECUTION_BLOCKERS and demo_proof is None:
        raise CommandRejected(_EXECUTION_BLOCKERS[0])
    action_ref = Ref("Action", binding.action_id)
    decision_ref = Ref("Decision", decision.decision_id)
    if (decision.replayed or decision.status != "VALIDATED" or not decision.coverage.complete
            or reader.cutoff() != target.cut.recorded_sequence
            or (decision.action_id, decision.revision_id, decision.action_revision, decision.payload_hash)
            != (binding.action_id, binding.revision_id, binding.action_revision, binding.payload_hash)
            or RouteEdge(action_ref, "VERIFIED_BY", decision_ref) not in decision.coverage.observed_edges
            or requires_ledger_reconciliation(catalog, binding, staged_decision_id=decision.decision_id)):
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")
    row = read_pack_route_ref(catalog, decision_ref, expected_scope=binding.scope_id)
    if row is None:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")
    _verify_historical_admission(catalog, row, _read_proof(row), reviewed_rule_sha256, demo_proof=demo_proof)
    receipt, effect, _ = pack_effect_ids(binding)
    rows = catalog._execute(
        _APPEND_SIMULATION, **_append_parameters(target, binding, decision.decision_id,
                                                row["evaluation_contract_sha256"]),
    )
    if rows != [{"key": binding.key_hash, "receipt": receipt, "effect": effect}]:
        raise CommandRejected("EXECUTION_LEDGER_INTEGRITY")
    return receipt, effect


def execute_action(catalog, request, context, *, operator_sources, anchors, clock, request_id,
                   rule=None, reviewed_rule_sha256=None, required_binding=None, owner_admissions=None,
                   reviewed_rules=None, demo=None):
    """Stage the attempt. The owner must publish the result only after commit."""
    _require_write_owner(catalog)
    if (type(request) is not ExecutePackAction or type(context) is not TrustedContext
            or (context.workspace_id, context.session_id) != (catalog._context["workspace"], catalog._context["session"])
            or context.operation != "EXECUTE" or type(context.scopes) is not frozenset
            or type(request.scope_id) is not str or request.scope_id not in context.scopes
            or type(context.principal_id) is not str or not isinstance(operator_sources, Mapping)):
        raise CommandRejected("UNAUTHORIZED")
    source = operator_sources.get((context.principal_id, request.scope_id))
    if source is None:
        raise CommandRejected("UNAUTHORIZED")
    _text(request_id)
    reader = EvidenceReader(catalog._store)
    cut = owner_cut(reader, clock)
    authority = _operator_authority(reader, request.scope_id, context.principal_id, source, cut, anchors)
    action = bound_action(catalog, request)
    if action.state == "CANCELLED":
        raise CommandRejected("ACTION_TERMINAL")
    plan, adapter = _catalog_context(catalog, reader, action, cut, anchors, require_operator=True)
    target = CurrentTargetObservation(action, cut, plan, authority, adapter)
    demo_proof = _release_proof(demo, catalog, action, context.principal_id, plan, adapter)
    if demo_proof is not None:
        if any(value is not None for value in (rule, reviewed_rule_sha256, required_binding,
                                               owner_admissions, reviewed_rules)):
            raise CommandRejected("EXECUTION_APPLICABILITY_CONFLICT")
        rule = demo.rule()
        reviewed_rule_sha256 = rule.digest()
    binding = pack_key_binding(action, context.principal_id, adapter, request.idempotency_key)
    _require_compatible_key(catalog, binding)
    # A key is only created with its receipt and effect. Any surviving key
    # belongs to recovery, including a compatible binding without its ledger.
    if action.state == "EXECUTED" or requires_ledger_reconciliation(catalog, binding):
        return PackExecutionOutcome("UNKNOWN", error="EXECUTION_LEDGER_RECONCILIATION_REQUIRED")
    _require_open_action(reader.history, {"action_id": action.action_id, "state": action.state})

    rule, reviewed_rule_sha256 = _resolve_reviewed_rule(plan, rule, reviewed_rule_sha256, reviewed_rules)
    assessment, prepared = _prepare_execution_assessment(
        catalog, reader, target, context.principal_id, anchors, rule=rule,
        reviewed_rule_sha256=reviewed_rule_sha256, required_binding=required_binding,
        owner_admissions=owner_admissions,
    )
    if prepared is None:
        return PackExecutionOutcome("UNKNOWN", "REVIEW_REQUIRED", error=assessment.reason)

    decision_id = _identity("pack-v2-execute-decision", binding.fingerprint, binding.key_hash, request_id,
                            plan.effective_at, cut.recorded_sequence, reviewed_rule_sha256)
    coverage = _prepared_coverage_plan(prepared, decision_id)
    decision = _persist_pack_execution(
        catalog, prepared, coverage, principal_id=context.principal_id, authority_ids=authority,
        assessment=assessment, demo=demo,
    )
    result = {"decision_id": decision.decision_id, "effective_at": decision.effective_at,
              "knowledge_cutoff_sequence": decision.knowledge_cutoff_sequence}
    if decision.status == "BLOCKED":
        return PackExecutionOutcome("NONE", "BLOCKED", **result)
    blockers = _EXECUTION_BLOCKERS if demo_proof is None else ()
    if blockers or assessment.status != "EVIDENCE_SATISFIED" or decision.status != "VALIDATED":
        reason = next(iter(blockers), assessment.reason or "FINAL_EVIDENCE_INCOMPLETE")
        return PackExecutionOutcome("UNKNOWN", "REVIEW_REQUIRED", error=reason, **result)
    receipt, effect = _append_simulation(catalog, reader, target, binding, decision, reviewed_rule_sha256, demo=demo)
    return PackExecutionOutcome("CREATED", "EXECUTED", receipt_id=receipt, effect_id=effect, **result)
