"""Save the evaluation and its independent route contract in the owner's transaction."""
from contextlib import nullcontext
from dataclasses import asdict, replace
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import (
    ReadCheckResult, RecordDecision, _check_index, _decision_record, _history_rows, read_check,
    record_check, record_decision,
)
from proofgate_proposals.operations import _MutationHistory
from proofgate_provenance.coverage import compare
from proofgate_provenance.model import CoveragePlan
from proofgate_provenance.routes import RouteEdge

from .model import EVALUATOR_VERSION, EvaluationResult, decision_status


class EvaluationHistory(_MutationHistory):
    """Permit PG06 reads to share the same transaction as the evaluation writes."""

    def read(self):
        return nullcontext()


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def decision_identity(session_id, request_id):
    return sha256(_json(["proofgate:evaluation:v1", session_id, request_id]).encode()).hexdigest()


def _encode_edges(edges):
    return [[edge.source.label, edge.source.id, edge.relation, edge.target.label, edge.target.id]
            for edge in edges]


def _decode_edges(payload):
    return tuple(RouteEdge(Ref(a, b), relation, Ref(c, d)) for a, b, relation, c, d in payload)


def _full_contract(plan, decision):
    decision_ref = Ref("Decision", decision.decision_id)
    action_ref = Ref("Action", decision.action_id)
    extra = [RouteEdge(action_ref, "VERIFIED_BY", decision_ref)]
    extra.extend(RouteEdge(decision_ref, "DEPENDS_ON", ref) for ref in decision.dependencies)
    extra.extend(RouteEdge(decision_ref, "USES_SCOPE", Ref("ScopeRegistry", identity))
                 for identity in decision.scope_revision_ids)
    return replace(
        plan, roots=(action_ref,), decision_id=decision.decision_id,
        expected_edges=tuple(sorted(set(plan.expected_edges).union(extra))),
    )


def _check_fingerprint(check):
    return sha256(_json(asdict(check)).encode()).hexdigest()


def _proof_document(contract, coverage, plan, checks):
    body = {
        "version": 1,
        "expected": _encode_edges(contract.expected_edges),
        "observed_at_record": _encode_edges(coverage.observed_edges),
        "limitations": contract.limitations,
        "record_limitations": coverage.limitations,
        "rule_versions": contract.rule_versions,
        "policy_versions": plan.policy_versions,
        "evidence_version_ids": plan.evidence_version_ids,
        "check_fingerprints": {check.check_id: _check_fingerprint(check) for check in checks},
    }
    raw = _json(body)
    return raw, sha256(raw.encode()).hexdigest()


def _load_proof(row):
    raw = row.get("evaluation_contract_json")
    if raw is None or sha256(raw.encode()).hexdigest() != row.get("evaluation_contract_sha256"):
        raise CommandRejected("EVIDENCE_INTEGRITY")
    proof = json.loads(raw)
    if proof["version"] != 1:
        raise CommandRejected("INCOMPATIBLE_EVALUATION")
    return proof


def _saved_contract(record, proof):
    return CoveragePlan(
        action_id=record.action_id, action_revision=record.action_revision, payload_hash=record.payload_hash,
        session_id=record.session_id, effective_at=record.effective_at,
        knowledge_cutoff_sequence=record.knowledge_cutoff_sequence, scope_revisions=record.scope_revision_ids,
        roots=(Ref("Action", record.action_id),), decision_id=record.decision_id,
        expected_edges=_decode_edges(proof["expected"]), limitations=tuple(proof["limitations"]),
        rule_versions=tuple(tuple(version) for version in proof["rule_versions"]),
    )


def _prior_limitations(history, action, budgets):
    rows = _history_rows(history, action)
    _check_index(action, rows)
    if not rows:
        return ()
    latest = rows[-1]
    if latest["evaluator_version"] != EVALUATOR_VERSION:
        return ("PRIOR_EVALUATION_UNVERIFIED",)
    try:
        decision = _decision_record(history, latest)
        proof = _load_proof(latest)
        observed = compare(history, _saved_contract(decision, proof), **budgets)
    except CommandRejected:
        return ("PRIOR_EVALUATION_INTEGRITY",)
    _, check_limits = _read_checks(history, decision, proof["check_fingerprints"])
    original = set(_decode_edges(proof["observed_at_record"]))
    if check_limits or original - set(observed.observed_edges):
        new_limits = set(observed.limitations) - set(proof["record_limitations"])
        return tuple(sorted({"PRIOR_EVALUATION_INTEGRITY", *check_limits, *new_limits}))
    return ()


def _finalize(history, decision, status, reasons, report, proof):
    raw, digest = proof
    params = {
        "session": history.session_id,
        "decision": decision.decision_id,
        "fields": {
            "status": status, "coverage_status": report.coverage_status,
            "reason_codes_json": _json(reasons), "evaluation_contract_json": raw,
            "evaluation_contract_sha256": digest,
        },
    }
    matched = history.query(
        "MATCH (d:Decision {session_id:$session, decision_id:$decision}) "
        "WHERE d.evaluation_contract_sha256 IS NULL "
        "SET d += $fields RETURN d.decision_id AS id", params,
    )
    if matched != [{"id": decision.decision_id}]:
        raise CommandRejected("EVIDENCE_INTEGRITY")
    history.update(Ref("Action", decision.action_id), {"state": status})
    return replace(decision, status=status, reason_codes=reasons, coverage_status=report.coverage_status)


def _stage_decision(history, plan, action, decision_id, principal, operation, authority_refs):
    when = plan.coverage_plan.effective_at
    return record_decision(history, RecordDecision(
        decision_id=decision_id,
        action_id=action["action_id"], action_revision=action["action_revision"], payload_hash=action["payload_hash"],
        status="REVIEW_REQUIRED", evaluator_version=EVALUATOR_VERSION, evaluated_at=when, effective_at=when,
        knowledge_cutoff_sequence=plan.coverage_plan.knowledge_cutoff_sequence,
        evaluation_principal_id=principal, evaluation_operation=operation, evaluation_authority_refs=authority_refs,
        dependencies=tuple(Ref("CheckResult", check.check_id) for check in plan.checks),
        scope_revision_ids=plan.scope_revisions, coverage_status="INCOMPLETE",
    ))


def _reasons(checks, coverage):
    return tuple(sorted(set(coverage.limitations).union(
        reason for check in checks for reason in check.reason_codes
    )))


def persist_evaluation(history, plan, action, decision_id, principal, operation, authority_refs, budgets):
    prior_limitations = _prior_limitations(history, action, budgets)
    checks = tuple(record_check(history, check) for check in plan.checks)
    staged = _stage_decision(history, plan, action, decision_id, principal, operation, authority_refs)
    contract = _full_contract(plan.coverage_plan, staged)
    contract = replace(contract, limitations=tuple(sorted(set(contract.limitations).union(prior_limitations))))
    coverage = compare(history, contract, **budgets)
    record = _finalize(history, staged, decision_status(checks, coverage.complete),
                       _reasons(checks, coverage), coverage, _proof_document(contract, coverage, plan, checks))
    return EvaluationResult(record, checks, replace(coverage, durable=True),
                            plan.policy_versions, plan.evidence_version_ids)


def _read_checks(history, decision, fingerprints):
    checks = []
    limitations = set()
    claimed = {reference.id for reference in decision.dependencies if reference.label == "CheckResult"}
    if set(fingerprints) != claimed:
        limitations.add("CHECK_EVIDENCE_INTEGRITY")
    for identity in sorted(claimed):
        try:
            check = read_check(history, ReadCheckResult(identity))
        except CommandRejected:
            limitations.add("CHECK_EVIDENCE_INTEGRITY")
            continue
        if _check_fingerprint(check) != fingerprints.get(identity):
            limitations.add("CHECK_EVIDENCE_INTEGRITY")
            continue
        checks.append(check)
    return tuple(sorted(checks, key=lambda check: check.rule_id)), limitations


def read_evaluation(history, row, budgets):
    record = _decision_record(history, row)
    proof = _load_proof(row)
    coverage = compare(history, _saved_contract(record, proof), **budgets)
    checks, check_limits = _read_checks(history, record, proof["check_fingerprints"])
    limitations = tuple(sorted(set(coverage.limitations).union(proof["record_limitations"], check_limits)))
    coverage = replace(coverage, limitations=limitations, complete=not limitations,
                       durable=not check_limits)
    return EvaluationResult(record, checks, coverage, tuple(proof["policy_versions"]),
                            tuple(proof["evidence_version_ids"]))
