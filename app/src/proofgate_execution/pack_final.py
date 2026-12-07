"""Prepare the v2 final control in the existing owner's read transaction.

A rule result and expected evidence edges are review material. This scope
has no observed final-decision coverage, authenticated DevOps admission,
v2 receipt writer, or operational command. Eventual execution has to
recompute its cut in the same transaction as any authorized writes.
"""

from dataclasses import dataclass, field
from typing import Literal

from proofgate_evaluation.declarative import PlanEvaluation
from proofgate_evaluation.pack_decisions import pack_check_ids
from proofgate_evaluation.pack_preparation import prepare_pack_evaluation
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan, build_pack_coverage_plan

from .ledger import _identity
from .pack_inspection import CurrentTargetObservation, inspect_current_target
from .pack_ledger import PackKeyBinding, pack_key_binding, requires_ledger_reconciliation


@dataclass(frozen=True)
class PackFinalPreparation:
    target: CurrentTargetObservation
    idempotency: PackKeyBinding
    evaluation: PlanEvaluation
    expected_coverage: PackCoveragePlan
    blockers: tuple[str, ...]
    prior_ledger_occupancy: Literal["OBSERVED", "NO_MATCH"]
    writes_performed: Literal[0] = field(default=0, init=False)


def prepare_pack_final_control(catalog, request, context, idempotency_key, *, operator_sources, anchors, clock):
    """Read the current target without staging a decision or resolving a prior attempt."""
    target = inspect_current_target(
        catalog, request, context, operator_sources=operator_sources, anchors=anchors, clock=clock,
    )
    action, plan, cut = target.action, target.catalog, target.cut
    binding = pack_key_binding(action, context.principal_id, target.adapter, idempotency_key)
    reconcile = requires_ledger_reconciliation(catalog, binding)
    occupancy = "OBSERVED" if reconcile else "NO_MATCH"

    # There is intentionally no way to provide fixture source pins, a revision
    # binding, or an external provenance assertion at this boundary.
    prepared = prepare_pack_evaluation(catalog, action, plan, cut, anchors)
    planned_id = _identity(
        "pack-v2-final-preview", binding.fingerprint, plan.effective_at, cut.recorded_sequence,
    )
    evidence_cut = EvidenceCut(
        action.workspace_id, action.session_id, action.scope_id, plan.effective_at, cut.recorded_sequence,
    )
    coverage = build_pack_coverage_plan(
        action, plan, planned_id, pack_check_ids(plan, planned_id),
        evidence=dict(prepared.evidence), evidence_cut=evidence_cut, approvals=prepared.approval_snapshot,
        approval_grants=dict(prepared.approval_grants),
    )
    blockers = ["FINAL_COVERAGE_UNOBSERVED", "PACK_EXECUTION_LEDGER_UNAVAILABLE"]
    if not coverage.complete:
        blockers.append("FINAL_EVIDENCE_CONTRACT_INCOMPLETE")
    if reconcile:
        blockers.append("EXECUTION_LEDGER_RECONCILIATION_REQUIRED")
    return PackFinalPreparation(target, binding, prepared.evaluation, coverage, tuple(blockers), occupancy)
