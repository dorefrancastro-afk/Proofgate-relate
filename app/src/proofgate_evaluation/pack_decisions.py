"""Persist v2 decisions, checks and their independent route proof atomically."""

from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_packs.catalog import _rule_reference
from proofgate_proposals.pack_actions import read_action
from proofgate_provenance.pack_contract import (
    EvidenceCut, PackCoveragePlan, _selector_chain, _selector_context, build_pack_coverage_plan,
)
from proofgate_provenance.pack_coverage import PackRouteComparison, compare_pack_routes
from proofgate_provenance.pack_routes import _node, read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.storage import EvidenceReader

from .model import decision_status
from .pack_preparation import PreparedPackEvaluation
from .persistence import _decode_edges, _encode_edges


_EVALUATOR = "proofgate.declarative.v2"
_PROOF_VERSION = 1
_TERMINAL = {"CANCELLED", "EXECUTED"}
_DECISION_QUERY = (
    "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action}) "
    "RETURN properties(d) AS decision ORDER BY d.decision_sequence DESC LIMIT 2"
)

# Execution needs independently verified native PG-35 evidence. No runtime
# input can supply this admission in the current build.
_EXECUTION_BLOCKERS = ("PG35_PROVENANCE_ADMISSION_UNAVAILABLE",)


@dataclass(frozen=True)
class CheckReplyBinding:
    """Private coordinates retained from the same native row as its check body."""

    check_id: str
    decision_id: str
    body_sha256: str


@dataclass(frozen=True)
class PackDecision:
    decision_id: str
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    effective_at: str
    knowledge_cutoff_sequence: int
    status: str
    coverage: PackRouteComparison
    checks: tuple[dict, ...]
    obligations: tuple[dict, ...]
    replayed: bool = False
    check_bindings: tuple[CheckReplyBinding, ...] = field(default=(), repr=False, compare=False)

    def as_report(self):
        """Preserve the report fields independently of private reply bindings."""
        return asdict(self, dict_factory=lambda pairs: {
            key: value for key, value in pairs if key != "check_bindings"
        })


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return sha256(value.encode("utf-8")).hexdigest()


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def pack_check_id(workspace_id, session_id, decision_id, rule_id, rule_version, rule_sha256):
    """Derive the same check identity for a native or documentary subject."""
    return _digest(_json([_EVALUATOR, workspace_id, session_id, decision_id,
                          rule_id, rule_version, rule_sha256]))


def pack_check_ids(plan, decision_id: str) -> dict[tuple[str, int], str]:
    """Name the complete declared check set before any graph reads or writes."""
    if not _text(decision_id):
        raise ValueError("An exact Decision identity is required")
    return {
        (rule.rule_id, rule.version): pack_check_id(
            plan.workspace_id, plan.session_id, decision_id, rule.rule_id, rule.version, rule.rule_sha256,
        )
        for rule in plan.rules
    }


def _context(prepared):
    action = prepared.action
    return {"workspace_id": action.workspace_id, "session_id": action.session_id, "scope_id": action.scope_id}


def _subject(prepared):
    action = prepared.action
    return {"action_id": action.action_id, "revision_id": action.revision_id,
            "action_revision": action.action_revision, "payload_hash": action.payload_hash}


def _rule_keys(plan):
    return tuple((rule.rule_id, rule.version, rule.rule_sha256) for rule in plan.rules)


def _check_contract(prepared, contract, decision_id):
    action, plan = prepared.action, prepared.plan
    ids = pack_check_ids(plan, decision_id)
    rows = tuple((item.rule_id, item.rule_version, item.rule_sha256) for item in contract.checks)
    checks = tuple((item.rule_id, item.version, item.rule_sha256) for item in prepared.evaluation.checks)
    if not rows or rows != _rule_keys(plan) or rows != checks:
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    for item in contract.checks:
        expected_rule = _rule_reference(plan.pack_id, item.rule_id, item.rule_version).identity
        if (item.check != Ref("CheckResult", ids[item.rule_id, item.rule_version])
                or item.rule != Ref("RuleVersion", expected_rule)):
            raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    actual = (contract.root, contract.revision, contract.action_revision, contract.payload_hash,
              contract.pack_id, contract.pack_version, contract.pack_digest, contract.scope_revision)
    expected = (Ref("Action", action.action_id), Ref("ActionRevision", action.revision_id),
                action.action_revision, action.payload_hash, plan.pack_id, plan.pack_version, plan.pack_digest,
                plan.scope_revision)
    if actual != expected:
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    return ids


def _verify_context(catalog, prepared, contract):
    action, plan, cut = prepared.action, prepared.plan, prepared.cut
    context = _context(prepared)
    if (catalog._context != {"workspace": action.workspace_id, "session": action.session_id}
            or context != {"workspace_id": plan.workspace_id, "session_id": plan.session_id, "scope_id": plan.scope_id}
            or contract.cut != EvidenceCut(**context, effective_at=plan.effective_at,
                                           knowledge_cutoff_sequence=plan.knowledge_cutoff_sequence)):
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    if (utc_time(plan.effective_at), plan.knowledge_cutoff_sequence) != (cut.effective_at, cut.recorded_sequence):
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    if EvidenceReader(catalog._store).cutoff() != cut.recorded_sequence:
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    if read_action(catalog, action.action_id, action.scope_id) != action:
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")


def _authority(catalog, ids, scope):
    if type(ids) is not tuple or not ids or not all(_text(identity) for identity in ids):
        raise CommandRejected("UNAUTHORIZED")
    refs = tuple(sorted({Ref("SourceVersion", identity) for identity in ids}))
    for ref in refs:
        row = read_pack_route_ref(catalog, ref, expected_scope=scope)
        if row is None or row.get("kind") != "AUTHORITY":
            raise CommandRejected("UNAUTHORIZED")
    return refs


def _create(catalog, ref, fields):
    # All labels and keys come from closed internal references assembled by the writer.
    rows = catalog._execute(
        f"CREATE (n:{ref.label}) SET n += $fields RETURN 1 AS created", fields=fields,
    )
    if rows != [{"created": 1}]:
        raise CommandRejected("EVIDENCE_INTEGRITY")


def _link(catalog, edge, scope):
    source = _node("a", edge.source.label, "source")
    target = _node("b", edge.target.label, "target")
    if read_pack_route_ref(catalog, edge.target, expected_scope=scope) is None:
        raise CommandRejected("EVIDENCE_INTEGRITY")
    rows = catalog._execute(
        f"MATCH {source}, {target} CREATE (a)-[:{edge.relation}]->(b) RETURN 1 AS created",
        source=edge.source.id, target=edge.target.id,
    )
    if rows != [{"created": 1}]:
        raise CommandRejected("EVIDENCE_INTEGRITY")


def _next_sequence(catalog, subject):
    rows = catalog._execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action}) "
        "OPTIONAL MATCH (a)-[:VERIFIED_BY]->(d:Decision) "
        "RETURN a.current_decision_id AS indexed, properties(d) AS decision "
        "ORDER BY d.decision_sequence DESC LIMIT 2", action=subject["action_id"],
    )
    if not rows:
        raise CommandRejected("EVIDENCE_INTEGRITY")
    row = rows[0]
    if row["decision"] is None and row["indexed"] is None:
        return 1
    decision = row["decision"] or {}
    sequence = decision.get("decision_sequence")
    if (not _text(row["indexed"]) or row["indexed"] != decision.get("decision_id")
            or any(decision.get(key) != value for key, value in subject.items())
            or decision.get("workspace_id") != catalog._context["workspace"]
            or decision.get("session_id") != catalog._context["session"]
            or type(sequence) is not int or not 1 <= sequence < 2**63 - 1):
        raise CommandRejected("EVIDENCE_INTEGRITY")
    if len(rows) == 2:
        prior = rows[1]["decision"] or {}
        if (prior.get("decision_id") == decision["decision_id"]
                or type(prior.get("decision_sequence")) is not int
                or prior["decision_sequence"] != sequence - 1):
            raise CommandRejected("EVIDENCE_INTEGRITY")
    return sequence + 1


def _check_fields(prepared, rule, result, check_id, decision_id):
    evidence = result.check
    body = _json(asdict(evidence))
    return _context(prepared) | _subject(prepared) | {
        "check_id": check_id, "decision_id": decision_id,
        "rule_id": rule.rule_id, "rule_revision": rule.version, "rule_sha256": rule.rule_sha256,
        "evaluator_version": _EVALUATOR, "evaluated_at": prepared.plan.effective_at,
        "effective_at": prepared.plan.effective_at, "knowledge_cutoff_sequence": prepared.cut.recorded_sequence,
        "outcome": evidence.outcome, "check_result_json": body, "check_result_sha256": _digest(body),
    }


def _check_edges(prepared, rule, check, ref, ids):
    revision = Ref("ActionRevision", prepared.action.revision_id)
    rule_ref = Ref("RuleVersion", _rule_reference(prepared.plan.pack_id, rule.rule_id, rule.version).identity)
    prerequisites = tuple(Ref("CheckResult", ids[identity]) for identity in rule.requires)
    # Approval authorities and events remain in the exact result. Their native
    # evidence path traverses the Approval, rather than adding duplicate direct routes.
    input_label = "Approval" if rule.operator == ("distinct_approvals", 1) else "SourceVersion"
    inputs = {item for item in check.input_refs if item.label == input_label}
    if rule.approval_threshold is not None:
        selected = dict(prepared.evidence).get(rule.approval_threshold.evidence_type)
        if selected is not None and selected.resolution.selected_version_id is not None:
            threshold = Ref("SourceVersion", selected.resolution.selected_version_id)
            if threshold in check.input_refs:
                inputs.add(threshold)
    return tuple(RouteEdge(ref, "DEPENDS_ON", target) for target in sorted({revision, rule_ref, *prerequisites, *inputs}))


def _native_chain_matches(catalog, prepared, chain, evidence):
    versions = {name: evidence[name].version for item, _ in chain for name in (item.child_type, item.parent_type)}
    for version in versions.values():
        row = read_pack_route_ref(catalog, Ref("SourceVersion", version.source_version_id),
                                  expected_scope=prepared.action.scope_id)
        fields = ("source_id", "kind", "scope_id", "origin", "content_hash", "valid_from", "valid_to")
        if (row is None or any(row.get(key) != getattr(version, key) for key in fields)
                or row.get("supersedes_version_id") != version.supersedes):
            return False
    return True


def _selector_edges(catalog, prepared, rule, result, ref, selectors):
    links, _ = selectors
    if not links:
        return set()
    evidence = dict(prepared.evidence)
    fields = (*rule.inputs, *(field for field in (rule.approval_condition, rule.approval_threshold)
                             if field is not None))
    edges = set()
    for field in fields:
        name = field.evidence_type
        if name not in links:
            continue
        try:
            chain = _selector_chain(prepared.plan, ref, field.slot, name, evidence, selectors,
                                    prepared.required_binding)
            if chain[0][0].child not in result.check.input_refs or not _native_chain_matches(
                catalog, prepared, chain, evidence,
            ):
                continue
        except (AttributeError, CommandRejected, KeyError, TypeError, ValueError):
            continue
        edges.update(RouteEdge(ref, "DEPENDS_ON", item.parent) for item, _ in chain)
    return edges


def _stage_checks(catalog, prepared, decision, ids, *, selector_coverage=False):
    checks = []
    selectors = _selector_context(prepared.selector_links, prepared.evidence_requests) if selector_coverage else ({}, {})
    for rule, result in zip(prepared.plan.rules, prepared.evaluation.checks, strict=True):
        ref = Ref("CheckResult", ids[rule.rule_id, rule.version])
        fields = _check_fields(prepared, rule, result, ref.id, decision.id)
        _create(catalog, ref, fields)
        edges = set(_check_edges(prepared, rule, result.check, ref, ids))
        edges.update(_selector_edges(catalog, prepared, rule, result, ref, selectors))
        for edge in sorted(edges):
            _link(catalog, edge, prepared.action.scope_id)
        checks.append(fields)
    return tuple(checks)


def _observed(catalog, source, decision_id, scope, expected, inherited, budgets):
    observed = compare_pack_routes(catalog, source, expected, expected_scope=scope, decision_id=decision_id, **budgets)
    return replace(observed, limitations=tuple(sorted(set(observed.limitations).union(inherited))))


def _record(catalog, prepared, ref, principal, operation, authority):
    plan = prepared.plan
    subject = _subject(prepared)
    row = _context(prepared) | subject | {
        "decision_id": ref.id, "decision_sequence": _next_sequence(catalog, subject),
        "status": "REVIEW_REQUIRED", "coverage_status": "INCOMPLETE",
        "evaluator_version": _EVALUATOR, "evaluated_at": plan.effective_at, "effective_at": plan.effective_at,
        "knowledge_cutoff_sequence": prepared.cut.recorded_sequence,
        "evaluation_principal_id": principal, "evaluation_operation": operation,
        "evaluation_authority_refs_json": _json([item.id for item in authority]),
        "pack_id": plan.pack_id, "pack_version": plan.pack_version, "pack_digest": plan.pack_digest,
        "scope_revision": plan.scope_revision,
    }
    _create(catalog, ref, row)
    return row


def _finalize(catalog, row, proof):
    raw = _json(proof)
    result = catalog._execute(
        "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action}) "
        "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,decision_id:$decision}) "
        "WHERE d.evaluation_contract_sha256 IS NULL "
        "SET d += $fields, a.current_decision_id=$decision, a.state=$status "
        "RETURN d.decision_id AS id",
        action=row["action_id"], decision=row["decision_id"], status=row["status"],
        fields=row | {"evaluation_contract_json": raw, "evaluation_contract_sha256": _digest(raw)},
    )
    if result != [{"id": row["decision_id"]}]:
        raise CommandRejected("EVIDENCE_INTEGRITY")


def _result(row, coverage, checks, obligations, replayed=False):
    status = row["status"]
    if status == "VALIDATED" and not coverage.complete:
        status = "REVIEW_REQUIRED"
    bindings = tuple(
        CheckReplyBinding(check["check_id"], check["decision_id"], check["check_result_sha256"]) for check in checks
    ) if row.get("evaluation_operation") == "VERIFY" else ()
    return PackDecision(
        row["decision_id"], row["action_id"], row["revision_id"], row["action_revision"], row["payload_hash"],
        row["effective_at"], row["knowledge_cutoff_sequence"], status, coverage,
        tuple(json.loads(check["check_result_json"]) for check in checks), tuple(obligations), replayed,
        check_bindings=bindings,
    )


def _coverage_contract_version(proof):
    if "coverage_contract_version" not in proof and "selector_dependencies" not in proof:
        return 1
    version = proof.get("coverage_contract_version")
    if (type(version) is int and version == 2 and type(proof.get("selector_dependencies")) is list
            and (proof["record"].get("evaluation_operation") == "VERIFY"
                 or (proof["record"].get("evaluation_operation") == "EXECUTE"
                     and type(proof.get("execution_evidence")) is dict))):
        return 2
    raise ValueError("Unknown selector coverage contract")


def _read_proof(row):
    raw = row.get("evaluation_contract_json")
    if not isinstance(raw, str) or _digest(raw) != row.get("evaluation_contract_sha256"):
        raise CommandRejected("EVIDENCE_INTEGRITY")
    try:
        proof = json.loads(raw)
        record = proof["record"]
        if type(proof["version"]) is not int or proof["version"] != _PROOF_VERSION or type(record) is not dict:
            raise ValueError
        for key, value in record.items():
            actual = row.get(key)
            if type(actual) is not type(value) or actual != value:
                raise ValueError
        _coverage_contract_version(proof)
        return proof
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("EVIDENCE_INTEGRITY") from error


def _replay(catalog, prepared, row, principal, operation, budgets):
    requested = _subject(prepared) | {"evaluation_principal_id": principal, "evaluation_operation": operation}
    if any(row.get(key) != value for key, value in requested.items()):
        raise CommandRejected("VERSION_CONFLICT")
    return _restore_decision(catalog, prepared.action, row, _read_proof(row), budgets)


def _restore_decision(catalog, action, row, proof, budgets):
    checks = []
    for identity, fingerprint in proof["checks"]:
        actual = read_pack_route_ref(catalog, Ref("CheckResult", identity), expected_scope=action.scope_id)
        if actual is None or _digest(_json(actual)) != fingerprint:
            raise CommandRejected("EVIDENCE_INTEGRITY")
        checks.append(actual)
    coverage = _observed(catalog, Ref("Action", action.action_id), row["decision_id"], action.scope_id,
                         _decode_edges(proof["expected"]), proof["limitations"], budgets)
    return _result(row, coverage, checks, proof["obligations"], replayed=True)


def _read_current_decision(catalog, row, scope, cut):
    history = catalog._execute(_DECISION_QUERY, scope=scope, action=row["action_id"])
    if not history:
        raise CommandRejected("DECISION_MISSING")
    saved = history[0]["decision"]
    number = saved.get("decision_sequence")
    checked = ("action_id", "revision_id", "action_revision", "payload_hash")
    previous = history[1]["decision"].get("decision_sequence") if len(history) == 2 else 0
    if (saved["decision_id"] != row.get("current_decision_id") or type(number) is not int or number < 1
            or any(row.get(key) != saved.get(key) for key in checked)
            or type(previous) is not int or previous != number - 1):
        raise CommandRejected("DECISION_INDEX_INCONSISTENT")
    sequence = saved.get("knowledge_cutoff_sequence")
    if (type(sequence) is not int or not 0 <= sequence <= cut.recorded_sequence
            or utc_time(saved["effective_at"]) > cut.effective_at):
        raise CommandRejected("DECISION_CUT_UNPROVEN")
    return saved


def read_current_pack_verify(catalog, action_id, scope_id, cut):
    """Read one scoped, current VERIFY and corroborate its saved native proof."""
    if not catalog._store._in_transaction or catalog._store._catalog_writable:
        raise CommandRejected("READ_TRANSACTION_REQUIRED")
    action = read_action(catalog, action_id, scope_id)
    row = read_pack_route_ref(catalog, Ref("Action", action.action_id), expected_scope=scope_id)
    if row is None:
        raise CommandRejected("INTEGRITY_ERROR")
    if row.get("current_decision_id") is None:
        raise CommandRejected("REFERENCE_MISSING")
    saved = _read_current_decision(catalog, row, scope_id, cut)
    if saved.get("evaluation_operation") != "VERIFY":
        raise CommandRejected("REFERENCE_MISSING")
    proof = _read_proof(saved)
    budgets = {"max_nodes": 2000, "max_edges": 6000}
    if not 0 < len(proof["checks"]) <= budgets["max_nodes"] or len(proof["expected"]) > budgets["max_edges"]:
        raise CommandRejected("EVIDENCE_INTEGRITY")
    decision = _restore_decision(catalog, action, saved, proof, budgets)
    if (decision.status != saved["status"]
            or ("COMPLETE" if decision.coverage.complete else "INCOMPLETE") != saved["coverage_status"]
            or _encode_edges(decision.coverage.observed_edges) != proof["observed"]
            or [_encode_edges(path) for path in decision.coverage.validated_paths] != proof["paths"]):
        raise CommandRejected("EVIDENCE_INTEGRITY")
    return decision


def _proof(row, contract, observed, checks, obligations):
    proof = {
        "version": _PROOF_VERSION, "record": row, "expected": _encode_edges(observed.expected_edges),
        "expected_at_plan": _encode_edges(contract.expected_edges), "observed": _encode_edges(observed.observed_edges),
        "paths": [_encode_edges(path) for path in observed.validated_paths],
        "limitations": observed.limitations, "plan_limitations": [asdict(item) for item in contract.limitations],
        "checks": [(item["check_id"], _digest(_json(item))) for item in checks],
        "planned_inputs": [asdict(item) for item in contract.checks], "obligations": obligations,
    }
    if contract.coverage_version == 2:
        proof["coverage_contract_version"] = 2
        proof["selector_dependencies"] = [asdict(item) for item in contract.selector_dependencies]
    return proof


def _evidence_obligations(prepared, coverage_plan):
    evidence_codes = {"EVIDENCE_MISSING", "EVIDENCE_UNPROVEN", "INPUT_UNPROVEN", "DEPENDENCY_UNPROVEN",
                      "SELECTOR_DEPENDENCY_UNPROVEN"}
    requirements = {}
    for limitation in coverage_plan.limitations:
        if limitation.code not in evidence_codes or not limitation.rule_id:
            continue
        key = limitation.rule_id, limitation.rule_version
        requirements.setdefault(key, []).append(limitation)
    return [
        _subject(prepared) | {
            "code": "EVIDENCE_REQUIRED", "rule_id": rule_id, "rule_version": version,
            "input_slots": sorted({item.input_slot for item in items if item.input_slot}),
            "reasons": sorted({item.code for item in items}),
            "next_action": "PROVIDE_EXACT_BOUND_EVIDENCE",
        }
        for (rule_id, version), items in sorted(requirements.items())
    ]


def _prepared_coverage_plan(prepared, decision_id):
    action, plan = prepared.action, prepared.plan
    evidence_cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id,
                               plan.effective_at, prepared.cut.recorded_sequence)
    return build_pack_coverage_plan(
        action, plan, decision_id, pack_check_ids(plan, decision_id),
        evidence=dict(prepared.evidence), evidence_cut=evidence_cut, approvals=prepared.approval_snapshot,
        approval_grants=dict(prepared.approval_grants), required_binding=prepared.required_binding,
        selector_links=prepared.selector_links, evidence_requests=prepared.evidence_requests,
    )


def persist_prepared_verify(catalog, prepared, decision_id, *, principal_id, authority_ids, temporal_context=None):
    """Bind the shared evaluator's VERIFY to its independently specified coverage."""
    coverage = _prepared_coverage_plan(prepared, decision_id)
    return persist_pack_evaluation(catalog, prepared, coverage, principal_id=principal_id,
                                   authority_ids=authority_ids, temporal_context=temporal_context)


def persist_pack_evaluation(catalog, prepared, coverage_plan, *, principal_id: str, authority_ids: tuple[str, ...],
                            operation: str = "VERIFY", max_nodes: int = 2000, max_edges: int = 6000,
                            temporal_context=None) -> PackDecision:
    """Stage exact evidence and finalize verification in the caller's owner transaction."""
    if operation != "VERIFY":
        raise CommandRejected("UNAUTHORIZED")
    return _persist_pack_decision(
        catalog, prepared, coverage_plan, principal_id, authority_ids, "VERIFY",
        {"max_nodes": max_nodes, "max_edges": max_edges}, temporal_context=temporal_context,
    )


def _persist_pack_execution(catalog, prepared, coverage_plan, *, principal_id, authority_ids, assessment, demo=None):
    """Record the final attempt, including any gateway limitation, in the current owner transaction."""
    return _persist_pack_decision(
        catalog, prepared, coverage_plan, principal_id, authority_ids, "EXECUTE",
        {"max_nodes": 2000, "max_edges": 6000}, execution_assessment=assessment, demo=demo,
    )


def _persist_pack_decision(catalog, prepared, coverage_plan, principal_id, authority_ids, operation, budgets, *,
                           temporal_context=None, execution_assessment=None, demo=None):
    if not isinstance(catalog, VersionedCatalog) or not catalog._store._catalog_writable:
        raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")
    if not _text(principal_id):
        raise CommandRejected("UNAUTHORIZED")
    if type(prepared) is not PreparedPackEvaluation or type(coverage_plan) is not PackCoveragePlan:
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    _verify_context(catalog, prepared, coverage_plan)
    blockers, execution_evidence = (), None
    if operation == "EXECUTE":
        from proofgate_execution.demo_release import _release_proof
        from proofgate_execution.pack_admission import _execution_proof_evidence

        execution_evidence = _execution_proof_evidence(prepared, principal_id, execution_assessment)
        release = _release_proof(demo, catalog, prepared.action, principal_id, prepared.plan)
        blockers = _EXECUTION_BLOCKERS
        if release is not None:
            execution_evidence["demo_release"] = release
            blockers = ()
        if execution_assessment.status == "REVIEW_REQUIRED":
            blockers = tuple(dict.fromkeys((*blockers, execution_assessment.reason)))
    ref = coverage_plan.decision
    if type(ref) is not Ref or ref.label != "Decision" or not _text(ref.id):
        raise CommandRejected("EVALUATION_CONTRACT_MISMATCH")
    ids = _check_contract(prepared, coverage_plan, ref.id)
    action = prepared.action
    authority = _authority(catalog, authority_ids, action.scope_id)
    prior = read_pack_route_ref(catalog, ref, expected_scope=action.scope_id)
    if prior is not None:
        if (execution_evidence is not None
                and _json(_read_proof(prior).get("execution_evidence")) != _json(execution_evidence)):
            raise CommandRejected("EXECUTION_ASSESSMENT_MISMATCH")
        return _replay(catalog, prepared, prior, principal_id, operation, budgets)
    if action.state in _TERMINAL:
        raise CommandRejected("TERMINAL_ACTION")

    selector_coverage = coverage_plan.coverage_version == 2
    checks = _stage_checks(catalog, prepared, ref, ids, selector_coverage=selector_coverage)
    row = _record(catalog, prepared, ref, principal_id, operation, authority)
    root = Ref("Action", action.action_id)
    _link(catalog, RouteEdge(root, "VERIFIED_BY", ref), action.scope_id)
    for check in checks:
        _link(catalog, RouteEdge(ref, "DEPENDS_ON", Ref("CheckResult", check["check_id"])), action.scope_id)
    authority_edges = tuple(RouteEdge(ref, "DEPENDS_ON", item) for item in authority)
    for edge in authority_edges:
        _link(catalog, edge, action.scope_id)

    expected = tuple(sorted((*coverage_plan.expected_edges, *authority_edges)))
    observed = _observed(catalog, root, ref.id, action.scope_id, expected,
                         (*blockers, *(item.code for item in coverage_plan.limitations)), budgets)
    status = decision_status((item.check for item in prepared.evaluation.checks),
                             coverage_plan.complete and observed.complete)
    # Use the same JSON representation on the first response and after reopening.
    obligations = [asdict(item) for item in prepared.evaluation.obligations]
    obligations.extend(_evidence_obligations(prepared, coverage_plan))
    if blockers:
        obligations.append(_subject(prepared) | {
            "code": "EVIDENCE_REQUIRED", "reasons": list(blockers),
            "next_action": "VERIFY_EXECUTION_PROVENANCE",
        })
    obligations = json.loads(_json(obligations))
    row |= {"status": status, "coverage_status": "COMPLETE" if observed.complete else "INCOMPLETE"}
    proof = _proof(row, coverage_plan, observed, checks, obligations)
    if execution_evidence is not None:
        proof["execution_evidence"] = execution_evidence
    if operation == "VERIFY":
        from .pack_rule_coverage import _capture_rule_coverage
        from .pack_witness import capture_original_verify_checks

        capture = capture_original_verify_checks(catalog, prepared, coverage_plan, observed, authority)
        proof["verify_check_observation"] = asdict(capture)
        rule_coverage = _capture_rule_coverage(catalog, prepared, coverage_plan, capture)
        proof["verify_rule_coverage"] = asdict(rule_coverage)
        if temporal_context is not None:
            from .pack_temporal_evidence import _SELECTOR_CHAIN_KEY, _capture_temporal_evidence

            temporal, chain_diagnostics = _capture_temporal_evidence(
                catalog, prepared, coverage_plan, capture, rule_coverage, temporal_context, principal_id,
            )
            proof["verify_temporal_evidence"] = temporal
            if chain_diagnostics is not None:
                proof[_SELECTOR_CHAIN_KEY] = chain_diagnostics
    _finalize(catalog, row, proof)
    return _result(row, observed, checks, obligations)
