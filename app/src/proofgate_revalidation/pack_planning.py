"""Prepare a per-action rule schedule from authenticated inputs supplied by the owner."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from proofgate_evaluation.declarative import (
    ApprovalTarget, CompiledPlan, PlanCompilationError, _DISTINCT_APPROVALS, _RuleIdentity, _rule_key, recompile_plan,
)
from proofgate_graph.source_binding import _text
from proofgate_packs.manifest import ValidatedPack
from proofgate_provenance.pack_contract import EvidenceCut

from .pack_semantics import (
    EvidenceWitness, PrerequisiteWitness, ReuseProof, ReuseReview, RuleFingerprint,
    _binding, _cut, fingerprint_rule, inspect_rule_reuse,
)


@dataclass(frozen=True)
class RulePlanningEvidence:
    previous_outcome: str
    previous: RuleFingerprint | None
    prior_proof: ReuseProof | None
    current_proof: ReuseProof | None
    inputs: tuple[EvidenceWitness, ...]
    coverage_contract_sha256: str
    valid_from: str
    valid_to: str | None


@dataclass(frozen=True)
class RulePlanStep:
    rule: _RuleIdentity
    status: Literal["REUSE_CANDIDATE", "RECOMPUTE"]
    reason: str | None = None
    blocking_prerequisites: tuple[_RuleIdentity, ...] = ()


@dataclass(frozen=True)
class RuleRevalidationPlan:
    status: Literal["PREPARED", "ABSTAIN"]
    steps: tuple[RulePlanStep, ...] = ()
    reason: str | None = None
    cut: EvidenceCut | None = None
    target: ApprovalTarget | None = None
    pack_digest: str | None = None
    scope_revision: str | None = None


def _owner(cut):
    return cut.workspace_id, cut.session_id, cut.scope_id


def _verify_plan(pack, plan, target, cut):
    _cut(cut)
    plan_cut = EvidenceCut(plan.workspace_id, plan.session_id, plan.scope_id,
                           plan.effective_at, plan.knowledge_cutoff_sequence)
    _cut(plan_cut)
    if cut != plan_cut:
        raise PlanCompilationError("PLAN_CUT_MISMATCH")
    _binding(plan, target)
    return recompile_plan(pack, plan)


def _witness_problem(plan, supplied):
    identities = {(rule.rule_id, rule.version) for rule in plan.rules}
    for key, evidence in supplied.items():
        if not _rule_key(key) or key not in identities or type(evidence) is not RulePlanningEvidence:
            return "RULE_EVIDENCE_BINDING_INVALID"
        if any(type(proof) is ReuseProof and proof.storage != "OK"
               for proof in (evidence.prior_proof, evidence.current_proof)):
            return "STORAGE_UNVERIFIED"
    return None


def _review(plan, target, rule, evidence, prerequisites, evaluator_version, cut):
    if rule.operator == _DISTINCT_APPROVALS:
        return ReuseReview("RECOMPUTE", "APPROVAL_LEDGER_REQUIRES_FRESH_EVALUATION"), None
    if evidence is None:
        return ReuseReview("RECOMPUTE", "PROOF_MISSING"), None
    current = None
    if evidence.previous_outcome == "PASS" and type(evidence.previous) is RuleFingerprint:
        try:
            _cut(evidence.previous.cut)
            if _owner(evidence.previous.cut) != _owner(cut):
                return ReuseReview("RECOMPUTE", "HISTORICAL_CONTEXT_MISMATCH"), None
            current = fingerprint_rule(
                plan, target, rule.rule_id, inputs=evidence.inputs, prerequisites=prerequisites,
                valid_from=evidence.valid_from, valid_to=evidence.valid_to,
                coverage_contract_sha256=evidence.coverage_contract_sha256, evaluator_version=evaluator_version,
            )
        except (AttributeError, TypeError, ValueError):
            return ReuseReview("RECOMPUTE", "FINGERPRINT_OR_WITNESS_INVALID"), None
    return inspect_rule_reuse(evidence.previous_outcome, evidence.previous, current,
                              prior_proof=evidence.prior_proof, current_proof=evidence.current_proof), current


def prepare_rule_revalidation(
    pack: ValidatedPack, plan: CompiledPlan, target: ApprovalTarget, *,
    cut: EvidenceCut, evaluator_version: str, evidence: Mapping[_RuleIdentity, RulePlanningEvidence],
) -> RuleRevalidationPlan:
    """Plan one action after the owner verifies scope, catalog and native witnesses.

    Absence of a rule witness schedules that rule and its descendants for
    recomputation. A bad plan or storage uncertainty stops this preparation.
    Batch completeness, fallback execution and authorization belong to the
    owner. A reuse candidate is only a planned disposition.
    """
    if type(plan) is not CompiledPlan or not isinstance(evidence, Mapping):
        return RuleRevalidationPlan("ABSTAIN", reason="PLAN_OR_EVIDENCE_UNAVAILABLE")
    try:
        plan = _verify_plan(pack, plan, target, cut)
        _text(evaluator_version)
        if len(evidence) > len(plan.rules):
            return RuleRevalidationPlan("ABSTAIN", reason="RULE_EVIDENCE_BINDING_INVALID")
        supplied = dict(evidence)
        problem = _witness_problem(plan, supplied)
    except PlanCompilationError as error:
        return RuleRevalidationPlan("ABSTAIN", reason=error.code)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return RuleRevalidationPlan("ABSTAIN", reason="PLAN_CONTEXT_INVALID")
    if problem:
        return RuleRevalidationPlan("ABSTAIN", reason=problem)

    steps, compatible = [], {}
    for rule in plan.rules:
        identity = (rule.rule_id, rule.version)
        blocked = tuple(parent for parent in rule.requires if parent not in compatible)
        if blocked:
            steps.append(RulePlanStep(identity, "RECOMPUTE", "PREREQUISITE_RECOMPUTE_REQUIRED", blocked))
            continue
        prerequisites = tuple(PrerequisiteWitness(*parent, compatible[parent].sha256, "PASS")
                              for parent in rule.requires)
        review, current = _review(plan, target, rule, supplied.get(identity), prerequisites, evaluator_version, cut)
        if review.status == "ABSTAIN":
            return RuleRevalidationPlan("ABSTAIN", reason=review.reason)
        if review.status == "COMPATIBLE":
            compatible[identity] = current
            steps.append(RulePlanStep(identity, "REUSE_CANDIDATE"))
        else:
            steps.append(RulePlanStep(identity, "RECOMPUTE", review.reason))
    return RuleRevalidationPlan("PREPARED", tuple(steps), cut=cut, target=target, pack_digest=plan.pack_digest,
                                scope_revision=plan.scope_revision)
