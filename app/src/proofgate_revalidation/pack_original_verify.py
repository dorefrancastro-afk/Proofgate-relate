"""Verify the original PG-11 observation inside an admitted PG-13 read."""

from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from typing import Literal

from proofgate.commands import CommandRejected
from proofgate_evaluation.declarative import ApprovalTarget, _DISTINCT_APPROVALS
from proofgate_evaluation.pack_decisions import _coverage_contract_version, _json, _read_proof
from proofgate_evaluation.pack_rule_coverage import VerifyRuleCoverage, _rule_coverage_for_plan
from proofgate_evaluation.persistence import _decode_edges
from proofgate_evaluation.pack_temporal_evidence import (
    OriginalValidityBound, VerifyTemporalContext, _TemporalVerifyInputs, _compose_temporal_evidence,
    _SELECTOR_CHAIN_KEY, _observe_original_validity, _observe_selector_ancestors, _selector_chain_diagnostics,
)
from proofgate_evaluation.pack_witness import CapturedVerifyChecks, OriginalCheckAnchor, OriginalCheckWitness
from proofgate_evidence.integrity import EvidenceError
from proofgate_evidence.v2_history import (
    _VerifiedHistoricalCheck, _historical_coverage, _historical_plan, _historical_verify_grant, _proof_at_cut, _verified_check_rows,
    _verify_routes,
)
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_impact.pack_impact import _decision, _require
from proofgate_provenance.pack_contract import EvidenceCut, SelectorDependency
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.work_unit import WorkCut

from .pack_semantics import VersionWitness


_CAPTURE_KEY = "verify_check_observation"
_COVERAGE_KEY = "verify_rule_coverage"
_TEMPORAL_KEY = "verify_temporal_evidence"
_TEMPORAL_INTEGRITY = "PRIOR_VERIFY_TEMPORAL_INTEGRITY"


@dataclass(frozen=True)
class PriorTemporalRuleReview:
    rule_id: str
    rule_version: int
    check_id: str
    status: Literal["INCOMPLETE", "BEFORE_OBSERVED_BOUND", "RECHECK_DUE"]
    recheck_at: str | None
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class PriorSelectorRuleBinding:
    anchor: OriginalCheckAnchor
    rule_id: str
    rule_version: int
    rule_sha256: str
    coverage_sha256: str
    pack_digest: str


@dataclass(frozen=True)
class PriorSelectorChainReview:
    """Diagnostic bound on the original chain, never a reuse witness."""

    evidence_type: str
    status: Literal["INCOMPLETE", "BEFORE_OBSERVED_BOUND", "RECHECK_DUE"]
    recheck_at: str | None
    sources: tuple[VersionWitness, ...]
    reason: str | None
    rule_bindings: tuple[PriorSelectorRuleBinding, ...] = ()


@dataclass(frozen=True)
class PriorSelectorRoutes:
    """Per-check causal paths verified against the original native graph."""

    binding: PriorSelectorRuleBinding
    verify_paths_sha256: str
    dependencies: tuple[SelectorDependency, ...]
    paths: tuple[tuple[RouteEdge, ...], ...]


@dataclass(frozen=True)
class PriorVerifyObservation:
    status: Literal["NO_PRIOR_VERIFY", "ANCHOR_MISSING", "ANCHOR_UNPROVEN", "MATCHED_INCOMPLETE"]
    decision_id: str | None = None
    cut: WorkCut | None = None
    check_ids: tuple[str, ...] = ()
    rule_coverage: VerifyRuleCoverage | None = None
    temporal_status: Literal["MISSING", "LEGACY", "UNPROVEN", "MATCHED"] = "MISSING"
    temporal_rules: tuple[PriorTemporalRuleReview, ...] = ()
    validity_bounds: tuple[OriginalValidityBound, ...] = ()
    target: ApprovalTarget | None = None
    selector_chain_status: Literal["MISSING", "UNPROVEN", "MATCHED"] = "MISSING"
    selector_chains: tuple[PriorSelectorChainReview, ...] = ()
    selector_routes: tuple[PriorSelectorRoutes, ...] = ()
    verified_checks: tuple[_VerifiedHistoricalCheck, ...] = ()
    scope_revision: str | None = None
    evaluation_principal_id: str | None = None


def _original_decision(catalog, action, current):
    scope = action.scope_id
    row = read_pack_route_ref(catalog, Ref("Action", action.action_id), expected_scope=scope)
    _require(row is not None, "ACTION_CONTEXT_MISMATCH")
    try:
        return _decision(catalog, row, scope, current)
    except CommandRejected as error:
        if error.code == "DECISION_MISSING" and row.get("current_decision_id") is None:
            return None
        raise


def _native_grant_digests(catalog, authority, scope):
    grants = []
    for ref in authority:
        row = read_pack_route_ref(catalog, ref, expected_scope=scope)
        _require(row is not None and row["kind"] == "AUTHORITY", "PRIOR_VERIFY_INTEGRITY")
        grants.append(VersionWitness(ref, row["content_hash"]))
    return tuple(grants)


def _temporal_version(proof):
    if _TEMPORAL_KEY not in proof:
        return 0
    section = proof[_TEMPORAL_KEY]
    _require(type(section) is dict and type(section.get("version")) is int
             and section["version"] in (1, 2) and section.get("reuse_evidence") == "INCOMPLETE",
             _TEMPORAL_INTEGRITY)
    return section["version"]


def _temporal_reviews(expected, current):
    reviews = []
    for row in expected["rules"]:
        boundary = row["recheck_at"]
        status = "INCOMPLETE"
        if boundary is not None:
            status = "RECHECK_DUE" if current.effective_at >= utc_time(boundary) else "BEFORE_OBSERVED_BOUND"
        reviews.append(PriorTemporalRuleReview(row["rule_id"], row["rule_version"], row["check_id"],
                                               status, boundary, tuple(row["reasons"])))
    return tuple(reviews)


def _selector_chain_reviews(proof, inputs, temporal, records, current, *, catalog=None, context=None):
    saved = proof[_SELECTOR_CHAIN_KEY]
    version = saved.get("version") if type(saved) is dict else None
    if type(version) is not int:
        return "UNPROVEN", ()
    if version == 1:
        rebuilt = _selector_chain_diagnostics(inputs, temporal)
    elif version == 2 and catalog is not None and context is not None:
        rebuilt = _observe_selector_ancestors(catalog, inputs, temporal, context)
    else:
        return "UNPROVEN", ()
    if rebuilt is None or _json(saved) != _json(rebuilt):
        return "UNPROVEN", ()
    reviews = []
    bindings = {}
    if temporal["reason"] is None:
        for rule, row, record in zip(inputs.plan.rules, temporal["rules"], records, strict=True):
            if row["coverage_sha256"] is not None:
                binding = PriorSelectorRuleBinding(
                    record.anchor, rule.rule_id, rule.version, rule.rule_sha256,
                    row["coverage_sha256"], inputs.plan.pack_digest,
                )
                for name in row["evidence_types"]:
                    bindings.setdefault(name, []).append(binding)
    for chain in rebuilt["chains"]:
        boundary = chain["observed_recheck_at"]
        status = "INCOMPLETE"
        if boundary is not None:
            status = "RECHECK_DUE" if current.effective_at >= utc_time(boundary) else "BEFORE_OBSERVED_BOUND"
        sources = tuple(VersionWitness(Ref("SourceVersion", source["source_version_id"]), source["content_sha256"])
                        for source in chain["sources"])
        name = chain["evidence_type"]
        reviews.append(PriorSelectorChainReview(name, status, boundary, sources, chain["reason"],
                                                tuple(bindings.get(name, ()))))
    return "MATCHED", tuple(reviews)


def _checked_selector_routes(proof, contract, records, history, verify_paths_sha256):
    if contract.coverage_version != 2 or not contract.selector_dependencies or history is None:
        return ()
    dependencies_by_check = defaultdict(list)
    for item in contract.selector_dependencies:
        dependencies_by_check[item.check].append(item)
    source_paths_by_check = defaultdict(list)
    # _verify_routes already compared these archived paths with Relate.
    action_path = RouteEdge(contract.root, "VERIFIED_BY", contract.decision)
    for encoded in proof["paths"]:
        if len(encoded) != 3:
            continue
        path = _decode_edges(encoded)
        _, middle, end = path
        if (path[0] == action_path and middle.source == contract.decision and middle.relation == "DEPENDS_ON"
                and end.source == middle.target and end.relation == "DEPENDS_ON"
                and end.target.label == "SourceVersion"):
            source_paths_by_check[middle.target].append(path)
    result = []
    for check, record, digest in zip(contract.checks, records, history.rules, strict=True):
        dependencies = tuple(dependencies_by_check[check.check])
        if not dependencies or digest.coverage_sha256 is None or digest.check_id != check.check.id:
            continue
        targets = {ref for item in dependencies for ref in (item.child, item.parent)}
        paths = tuple(path for path in source_paths_by_check[check.check] if path[-1].target in targets)
        if len(paths) != len(targets) or {path[-1].target for path in paths} != targets:
            continue
        binding = PriorSelectorRuleBinding(record.anchor, check.rule_id, check.rule_version, check.rule_sha256,
                                           digest.coverage_sha256, contract.pack_digest)
        result.append(PriorSelectorRoutes(binding, verify_paths_sha256, dependencies, paths))
    return tuple(result)


def _match_capture(catalog, reader, saved, current, anchors, limits):
    proof, original = _proof_at_cut(saved, current)
    temporal_version = _temporal_version(proof)
    action, plan = _historical_plan(catalog, reader, saved, original, anchors)
    authority, authorizing_query = _historical_verify_grant(reader, saved, original, anchors)
    requests = [] if temporal_version == 2 else None
    selector_status = "UNPROVEN" if _SELECTOR_CHAIN_KEY in proof else "MISSING"
    selector_links = [] if temporal_version == 2 and selector_status == "UNPROVEN" else None
    selector_chains = ()
    coverage, _, evidence, approvals, approval_grants = _historical_coverage(
        catalog, reader, action, saved, plan, original, anchors, evidence_requests=requests,
        selector_links=selector_links, coverage_version=_coverage_contract_version(proof),
    )
    _require(len(plan.rules) <= limits.max_nodes, "ROUTE_TRUNCATED")
    decision = Ref("Decision", saved["decision_id"])
    cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id, saved["effective_at"],
                      original.recorded_sequence)
    checks, records, validity_inputs = [], [], []
    verified_rows = tuple(_verified_check_rows(catalog, saved, plan, proof))
    for rule, row in zip(plan.rules, verified_rows, strict=True):
        check = row.observation
        checks.append(check)
        anchor = OriginalCheckAnchor(cut, decision, Ref("CheckResult", check.check_id), check.row_sha256)
        reason = ("CHECK_REQUIRES_FRESH_EVALUATION" if check.outcome != "PASS" or rule.operator == _DISTINCT_APPROVALS
                  else "OWNER_MATERIAL_MISSING")
        records.append(OriginalCheckWitness(anchor, reason=reason))
        if rule.operator == ("valid_at", 1):
            validity_inputs.append((rule, row, anchor))
    verify_paths_sha256 = _verify_routes(catalog, saved, proof, coverage, authority, limits=limits)
    grants = _native_grant_digests(catalog, authority, action.scope_id)
    capture = CapturedVerifyChecks(tuple(records), grants)
    _require(_json(proof[_CAPTURE_KEY]) == _json(asdict(capture)), "PRIOR_VERIFY_INTEGRITY")
    historical = None
    if _COVERAGE_KEY in proof:
        historical = _rule_coverage_for_plan(catalog, action, plan, evidence, coverage, verify_authority=grants,
                                             strict_reads=True)
        _verify_coverage_section(proof, historical)
    status, temporal_rules = ("LEGACY" if temporal_version == 1 else "MISSING"), ()
    if temporal_version == 2:
        _require(historical is not None, _TEMPORAL_INTEGRITY)
        inputs = _TemporalVerifyInputs(
            action, plan, original, approvals, approval_grants, tuple(sorted(evidence.items())), tuple(requests),
            tuple(item.outcome for item in checks), tuple(selector_links or ()),
        )
        temporal_context = VerifyTemporalContext(authorizing_query, anchors)
        expected = _compose_temporal_evidence(
            catalog, inputs, coverage, capture, historical, temporal_context,
            saved["evaluation_principal_id"], historical=True,
        )
        _require(_json(proof[_TEMPORAL_KEY]) == _json(expected), _TEMPORAL_INTEGRITY)
        status = "MATCHED" if expected["reason"] is None else "UNPROVEN"
        temporal_rules = _temporal_reviews(expected, current)
        if selector_links is not None:
            selector_status, selector_chains = _selector_chain_reviews(
                proof, inputs, expected, records, current, catalog=catalog, context=temporal_context,
            )
    # Keep the payload observation out of the persisted v1/v2 proof and its
    # recheck schedule. It cannot stand in for source, authority or catalog time.
    by_check = {item.check_id: item for item in historical.rules} if historical is not None else {}
    by_type = {item.evidence_type: item for item in requests or ()}
    bounds = tuple(
        _observe_original_validity(plan, rule, row, anchor, by_check.get(anchor.check.id), evidence, by_type)
        for rule, row, anchor in validity_inputs
    )
    return PriorVerifyObservation("MATCHED_INCOMPLETE", decision.id, original,
                                  tuple(item.check_id for item in checks), historical, status, temporal_rules, bounds,
                                  selector_chain_status=selector_status, selector_chains=selector_chains,
                                  verified_checks=verified_rows, scope_revision=plan.scope_revision,
                                  evaluation_principal_id=saved["evaluation_principal_id"],
                                  selector_routes=_checked_selector_routes(
                                      proof, coverage, records, historical, verify_paths_sha256,
                                  ))


def _verify_coverage_section(proof, expected):
    if _COVERAGE_KEY in proof:
        _require(_json(proof[_COVERAGE_KEY]) == _json(asdict(expected)), "PRIOR_VERIFY_COVERAGE_INTEGRITY")


def _inspect_prior_verify(catalog, reader, action, current, anchors, limits):
    """Compare the original observation at its own cut without attesting current validity."""
    saved = _original_decision(catalog, action, current)
    if saved is None:
        target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
        return PriorVerifyObservation("NO_PRIOR_VERIFY", target=target)
    identity = saved["decision_id"]
    try:
        target = ApprovalTarget(saved["action_id"], saved["revision_id"], saved["action_revision"], saved["payload_hash"])
        proof = _read_proof(saved)
        selector_status = "UNPROVEN" if _SELECTOR_CHAIN_KEY in proof else "MISSING"
        if _CAPTURE_KEY not in proof:
            _require(_COVERAGE_KEY not in proof, "PRIOR_VERIFY_COVERAGE_INTEGRITY")
            _require(_TEMPORAL_KEY not in proof, _TEMPORAL_INTEGRITY)
            return PriorVerifyObservation("ANCHOR_MISSING", identity, target=target,
                                          selector_chain_status=selector_status)
        _require(saved["evaluation_operation"] == "VERIFY"
                 and saved["evaluated_at"] == saved["effective_at"], "PRIOR_VERIFY_INTEGRITY")
        unproven = asdict(CapturedVerifyChecks(reason="ORIGINAL_VERIFY_UNPROVEN"))
        if _json(proof[_CAPTURE_KEY]) == _json(unproven):
            _verify_coverage_section(proof, VerifyRuleCoverage(reason="ORIGINAL_VERIFY_UNPROVEN"))
            temporal_version = _temporal_version(proof)
            if temporal_version == 2:
                temporal = proof[_TEMPORAL_KEY]
                _require(temporal.get("reason") == "ORIGINAL_VERIFY_UNPROVEN" and temporal.get("rules") == [],
                         _TEMPORAL_INTEGRITY)
            status = ("MISSING", "LEGACY", "UNPROVEN")[temporal_version]
            return PriorVerifyObservation("ANCHOR_UNPROVEN", identity, temporal_status=status, target=target,
                                          selector_chain_status=selector_status)
        return replace(_match_capture(catalog, reader, saved, current, anchors, limits), target=target)
    except EvidenceError:
        raise CommandRejected("PRIOR_VERIFY_INTEGRITY") from None
