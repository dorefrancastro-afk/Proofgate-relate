"""Store decisions, reused check provenance, and the derived index atomically."""
from dataclasses import replace
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_evaluation import EvaluationResult
from proofgate_evaluation.model import EVALUATOR_VERSION, decision_status
from proofgate_evaluation.persistence import (
    _finalize, _full_contract, _json, _prior_limitations, _proof_document, _reasons,
    read_evaluation,
)
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import ReadCheckResult, RecordDecision, _check_index, _history_rows, read_check, record_check, record_decision
from proofgate_provenance.coverage import compare

from .model import RevalidationReport


def latest_evaluation(history, action, budgets):
    rows = _history_rows(history, action)
    _check_index(action, rows)
    if rows:
        latest = rows[-1]
        return latest, _known_evaluation(history, latest, budgets)
    return None, None


def _known_evaluation(history, row, budgets):
    if row["evaluator_version"] != EVALUATOR_VERSION:
        return None
    try:
        return read_evaluation(history, row, budgets)
    except CommandRejected:
        return None


def _witness(row):
    data = row.get("revalidation_json")
    if data is None:
        return None
    if not isinstance(data, str) or sha256(data.encode()).hexdigest() != row.get("revalidation_sha256"):
        raise CommandRejected("EVIDENCE_INTEGRITY")
    witness = json.loads(data)
    if witness["schema"] != 1:
        raise CommandRejected("INCOMPATIBLE_REVALIDATION")
    return witness


def known_fingerprints(row):
    if row is None:
        return {}
    witness = _witness(row)
    return {} if witness is None else witness["fingerprints"]


def _record_checks(history, plan):
    reused = set(plan.reused_check_ids)
    return tuple(
        read_check(history, ReadCheckResult(check.check_id)) if check.check_id in reused
        else record_check(history, check)
        for check in plan.checks
    )


def _write_witness(history, decision, payload):
    raw = _json(payload)
    params = {
        "session": history.session_id, "decision": decision.decision_id,
        "raw": raw, "digest": sha256(raw.encode()).hexdigest(),
    }
    rows = history.query(
        "MATCH (d:Decision {session_id:$session, decision_id:$decision}) "
        "WHERE d.revalidation_sha256 IS NULL "
        "SET d.revalidation_json=$raw, d.revalidation_sha256=$digest "
        "RETURN d.decision_id AS id",
        params,
    )
    if rows != [{"id": decision.decision_id}]:
        raise CommandRejected("EVIDENCE_INTEGRITY")


def _details(prior, previous, plan):
    old_rules = set() if previous is None else {check.rule_id for check in previous.checks}
    current_rules = {check.rule_id for check in plan.checks}
    return {
        "schema": 1, "previous_decision_id": None if prior is None else prior["decision_id"],
        "reused_check_ids": plan.reused_check_ids, "recomputed_check_ids": plan.recomputed_check_ids,
        "reuse_rejections": plan.reuse_rejections, "fingerprints": plan.fingerprints,
        "retired_rules": tuple(sorted(old_rules - current_rules)),
    }


def _revalidation(evaluation, details):
    return RevalidationReport(
        evaluation, details["previous_decision_id"],
        tuple(details["reused_check_ids"]), tuple(details["recomputed_check_ids"]),
        tuple(tuple(item) for item in details["reuse_rejections"]), tuple(details["retired_rules"]),
    )


def stage_decision(history, plan, action, decision_id, principal, operation, authority):
    coverage = plan.coverage_plan
    return record_decision(history, RecordDecision(
        decision_id=decision_id, action_id=action["action_id"],
        action_revision=action["action_revision"], payload_hash=action["payload_hash"],
        status="REVIEW_REQUIRED", evaluator_version=EVALUATOR_VERSION,
        evaluated_at=coverage.effective_at, effective_at=coverage.effective_at,
        knowledge_cutoff_sequence=coverage.knowledge_cutoff_sequence,
        evaluation_principal_id=principal, evaluation_operation=operation, evaluation_authority_refs=authority,
        dependencies=tuple(Ref("CheckResult", check.check_id) for check in plan.checks),
        scope_revision_ids=plan.scope_revisions, coverage_status="INCOMPLETE",
    ))


def persist_revalidation(history, plan, action, decision_id, principal, authority, budgets, prior, previous):
    # Resolve yesterday's index before staging today's index in the same transaction.
    inherited = set(_prior_limitations(history, action, budgets))
    inherited.discard("PRIOR_EVALUATION_UNVERIFIED")
    checks = _record_checks(history, plan)
    staged = stage_decision(
        history, plan, action, decision_id, principal, "VERIFY", authority,
    )
    contract = _full_contract(plan.coverage_plan, staged)
    contract = replace(contract, limitations=tuple(sorted(set(contract.limitations).union(inherited))))
    coverage = compare(history, contract, **budgets)
    decision = _finalize(
        history, staged, decision_status(checks, coverage.complete),
        _reasons(checks, coverage), coverage, _proof_document(contract, coverage, plan, checks),
    )
    evaluation = EvaluationResult(decision, checks, replace(coverage, durable=True),
                                  plan.policy_versions, plan.evidence_version_ids)
    details = _details(prior, previous, plan)
    _write_witness(history, decision, details)
    return _revalidation(evaluation, details)


def read_revalidation(history, row, budgets):
    details = _witness(row)
    if details is None:
        raise CommandRejected("REFERENCE_MISSING")
    result = read_evaluation(history, row, budgets)
    return _revalidation(result, details)
