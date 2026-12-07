"""Bind semantic material supplied by the owner to its original VERIFY checks.

Capture runs in the owner's original VERIFY transaction. An exact record
of the original observation is distinct from a semantic fingerprint or
a grant to reuse the check.
"""

from dataclasses import asdict, dataclass
import json
from typing import Literal

from proofgate.commands import CommandRejected
from proofgate_graph.commands import BoundSourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex, _text, encode_binding
from proofgate_provenance.coverage import _valid_path
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan, _rule_edges, _source_binding
from proofgate_provenance.pack_coverage import PackRouteComparison
from proofgate_provenance.pack_routes import read_pack_route_ref, validate_pack_dependency_dag
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.model import SourceAuthorityObservation
from proofgate_resolution.work_unit import WorkCut
from proofgate_revalidation.pack_semantics import (
    EvidenceWitness, PrerequisiteWitness, RuleFingerprint, VersionWitness, _cut, _read_fingerprint, fingerprint_rule,
)

from .declarative import ApprovalTarget, _DISTINCT_APPROVALS
from .pack_decisions import _EVALUATOR, _check_contract, _check_edges, _check_fields, _context, _digest, _json, _subject
from .pack_preparation import PreparedPackEvaluation


@dataclass(frozen=True)
class OriginalCheckAnchor:
    cut: EvidenceCut
    decision: Ref
    check: Ref
    row_sha256: str


@dataclass(frozen=True)
class OwnerCheckMaterial:
    """Verified inputs delivered by the owner, not evidence asserted by an API client."""

    anchor: OriginalCheckAnchor
    inputs: tuple[EvidenceWitness, ...]
    valid_from: str
    valid_to: str | None
    horizon_evidence_sha256: str
    coverage_contract_sha256: str


@dataclass(frozen=True)
class OriginalCheckWitness:
    anchor: OriginalCheckAnchor
    fingerprint: RuleFingerprint | None = None
    reason: str | None = None
    horizon_evidence_sha256: str | None = None
    coverage_contract_sha256: str | None = None


@dataclass(frozen=True)
class VerifyWitnessPreparation:
    checks: tuple[OriginalCheckWitness, ...] = ()
    reason: str | None = None


@dataclass(frozen=True)
class CapturedVerifyChecks:
    """Optional original observation stored in the native Decision proof."""

    checks: tuple[OriginalCheckWitness, ...] = ()
    verify_authority: tuple[VersionWitness, ...] = ()
    reuse_evidence: Literal["INCOMPLETE"] = "INCOMPLETE"
    reason: str | None = None
    version: int = 1


def _coverage(contract, observed, authority):
    if (type(observed) is not PackRouteComparison or not contract.complete or not observed.complete
            or observed.missing_edges or observed.unexpected_edges or observed.reversed_edges or observed.mismatched_refs):
        return False
    declared = (*contract.expected_edges, *(RouteEdge(contract.decision, "DEPENDS_ON", ref) for ref in authority))
    validate_pack_dependency_dag(contract.root, declared)
    expected = set(declared)
    if any(len(edges) != len(expected) or set(edges) != expected
           for edges in (observed.expected_edges, observed.observed_edges)):
        return False
    consumers = {edge.source for edge in expected}
    paths = observed.validated_paths
    return (all(_valid_path(path, (contract.root,), expected, consumers) for path in paths)
            and {edge for path in paths for edge in path} == expected)


def _original_verify(prepared, contract, decision, observed, checks):
    action, plan = prepared.action, prepared.plan
    cut = contract.cut
    instant, sequence = _cut(cut)
    context = _context(prepared)
    owner_and_cut = EvidenceCut(plan.workspace_id, plan.session_id, plan.scope_id,
                                plan.effective_at, plan.knowledge_cutoff_sequence)
    _cut(owner_and_cut)
    if (type(prepared.cut) is not WorkCut or cut != owner_and_cut
            or context != {key: getattr(cut, key) for key in context}
            or (instant, sequence) != (prepared.cut.effective_at, prepared.cut.recorded_sequence)
            or type(prepared.cut.recorded_sequence) is not int):
        raise ValueError
    if type(contract.decision) is not Ref or contract.decision.label != "Decision":
        raise ValueError
    identity = contract.decision.id
    _text(identity)
    ids = _check_contract(prepared, contract, identity)
    expected = context | _subject(prepared) | {
        "decision_id": identity, "evaluation_operation": "VERIFY", "evaluated_at": cut.effective_at,
        "effective_at": cut.effective_at, "knowledge_cutoff_sequence": sequence, "evaluator_version": _EVALUATOR,
        "pack_id": plan.pack_id, "pack_version": plan.pack_version, "pack_digest": plan.pack_digest,
        "scope_revision": plan.scope_revision,
    }
    if type(decision) is not dict or _json({key: decision.get(key) for key in expected}) != _json(expected):
        raise ValueError
    _text(decision["evaluation_principal_id"])
    # A persisted contract belongs to a previously finalized decision. Do
    # not pair a replayed record with current evaluation facts.
    if decision.get("evaluation_contract_sha256") or decision.get("evaluation_contract_json"):
        raise ValueError
    raw_authority = json.loads(decision["evaluation_authority_refs_json"])
    if type(raw_authority) is not list:
        raise ValueError
    authority = tuple(Ref("SourceVersion", ref) for ref in raw_authority)
    if not authority or len(set(authority)) != len(authority):
        raise ValueError
    for ref in authority:
        _text(ref.id)
    if not _coverage(contract, observed, authority):
        raise ValueError
    required = {RouteEdge(contract.root, "EXECUTES", contract.revision),
                RouteEdge(contract.root, "VERIFIED_BY", contract.decision)}
    declared = set(contract.expected_edges)
    if not required <= declared:
        raise ValueError
    if type(checks) is not tuple or len(checks) != len(plan.rules):
        raise ValueError
    identities = {(item.rule_id, item.rule_version): (item.check, item.rule) for item in contract.checks}
    anchors = []
    for rule, check, native in zip(plan.rules, prepared.evaluation.checks, checks, strict=True):
        ref = Ref("CheckResult", ids[rule.rule_id, rule.version])
        fields = _check_fields(prepared, rule, check, ref.id, identity)
        if type(native) is not dict or _json(native) != _json(fields):
            raise ValueError
        _, _, catalog_edges = _rule_edges(rule, identities, contract.decision, contract.revision)
        required = catalog_edges.union(_check_edges(prepared, rule, check.check, ref, ids))
        if not required <= declared:
            raise ValueError
        anchors.append(OriginalCheckAnchor(cut, contract.decision, ref, _digest(_json(native))))
    return ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash), anchors


def _matches_authority(plan, selected, source, supplied):
    observations = selected.authority_observations
    if type(observations) is not tuple or not observations:
        return False
    events = set(selected.resolution.event_ids)
    references = set(selected.resolution.authority_version_ids)
    if any(type(item) is not SourceAuthorityObservation or item.event_id not in events
           or item.authority_version_id not in references
           or type(item.recorded_sequence) is not int or not 1 <= item.recorded_sequence <= plan.knowledge_cutoff_sequence
           for item in observations):
        return False
    if not any(item.event_type == "PUBLISH_SOURCE" and item.target == source for item in observations):
        return False
    # The resolution also lists authority IDs from future or excluded events.
    # Only observations from the authorized, effective prefix supply a digest.
    recorded = {(Ref("SourceVersion", item.authority_version_id), item.authority_content_hash) for item in observations}
    return recorded == {(item.reference, item.sha256) for item in supplied.authority}


def _matches_input(plan, selected, supplied):
    version = selected.version
    resolution = selected.resolution
    if (type(version) is not BoundSourceVersionRecord
            or (version.evidence_binding.session_id, version.evidence_binding.scope_id) != (plan.session_id, plan.scope_id)
            or resolution.status != "RESOLVED" or resolution.selected_version_id != version.source_version_id
            or supplied.source.reference != Ref("SourceVersion", version.source_version_id)
            or supplied.source.sha256 != version.content_hash
            or (supplied.valid_from, supplied.valid_to) != (version.valid_from, version.valid_to)):
        return False
    # The native binding contract applies only to bound evidence.
    _source_binding(plan, version, resolution, resolution.required_binding)
    binding = encode_binding(version.evidence_binding, asdict(version), workspace_id=plan.workspace_id)
    return (supplied.binding_sha256 == binding["binding_sha256"]
            and _matches_authority(plan, selected, supplied.source.reference, supplied))


def _fingerprint(prepared, target, rule, material, parents):
    _hex(material.horizon_evidence_sha256, 64)
    _hex(material.coverage_contract_sha256, 64)
    supplied = {item.slot: item for item in material.inputs}
    selected = dict(prepared.evidence)
    for field in rule.inputs:
        if field.evidence_type is not None and not _matches_input(
            prepared.plan, selected[field.evidence_type], supplied[field.slot],
        ):
            raise ValueError
    fingerprint = fingerprint_rule(
        prepared.plan, target, rule.rule_id, inputs=material.inputs, prerequisites=parents,
        valid_from=material.valid_from, valid_to=material.valid_to,
        coverage_contract_sha256=material.coverage_contract_sha256, evaluator_version=_EVALUATOR,
    )
    if not _read_fingerprint(fingerprint)[2]:
        raise ValueError
    return fingerprint


def prepare_original_verify_witnesses(
    prepared: PreparedPackEvaluation, contract: PackCoveragePlan, decision: dict,
    observed: PackRouteComparison, native_checks: tuple[dict, ...], *,
    material: tuple[OwnerCheckMaterial, ...] = (),
) -> VerifyWitnessPreparation:
    """Prepare linked material before finalization and discard it on an unconfirmed commit."""
    if type(prepared) is not PreparedPackEvaluation or type(contract) is not PackCoveragePlan:
        return VerifyWitnessPreparation(reason="ORIGINAL_VERIFY_MISSING")
    try:
        target, anchors = _original_verify(prepared, contract, decision, observed, native_checks)
        if type(material) is not tuple or len(material) > len(anchors):
            raise ValueError
        available = frozenset(anchors)
        by_anchor = {item.anchor: item for item in material if type(item) is OwnerCheckMaterial}
        if len(by_anchor) != len(material) or not by_anchor.keys() <= available:
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError, CommandRejected, RecursionError):
        return VerifyWitnessPreparation(reason="ORIGINAL_VERIFY_UNPROVEN")

    witnesses, accepted = [], {}
    for rule, outcome, anchor in zip(prepared.plan.rules, prepared.evaluation.checks, anchors, strict=True):
        facts = by_anchor.get(anchor)
        if outcome.check.outcome != "PASS" or rule.operator == _DISTINCT_APPROVALS:
            witnesses.append(OriginalCheckWitness(anchor, reason="CHECK_REQUIRES_FRESH_EVALUATION"))
        elif facts is None:
            witnesses.append(OriginalCheckWitness(anchor, reason="OWNER_MATERIAL_MISSING"))
        elif any(parent not in accepted for parent in rule.requires):
            witnesses.append(OriginalCheckWitness(anchor, reason="PREREQUISITE_WITNESS_MISSING"))
        else:
            parents = tuple(PrerequisiteWitness(*key, accepted[key].sha256, "PASS") for key in rule.requires)
            try:
                fingerprint = _fingerprint(prepared, target, rule, facts, parents)
            except (AttributeError, KeyError, TypeError, ValueError, CommandRejected, RecursionError):
                witnesses.append(OriginalCheckWitness(anchor, reason="OWNER_MATERIAL_UNPROVEN"))
                continue
            accepted[rule.rule_id, rule.version] = fingerprint
            witnesses.append(OriginalCheckWitness(anchor, fingerprint, horizon_evidence_sha256=facts.horizon_evidence_sha256,
                                                  coverage_contract_sha256=facts.coverage_contract_sha256))
    return VerifyWitnessPreparation(tuple(witnesses))


def capture_original_verify_checks(catalog, prepared, contract, observed, authority):
    """Read back staged native rows before the original VERIFY is finalized."""
    unproven = CapturedVerifyChecks(reason="ORIGINAL_VERIFY_UNPROVEN")
    if not contract.complete or not observed.complete:
        return unproven
    scope = prepared.action.scope_id

    def read(ref):
        return read_pack_route_ref(catalog, ref, expected_scope=scope)

    try:
        decision = read(contract.decision)
        if decision is None or json.loads(decision["evaluation_authority_refs_json"]) != [ref.id for ref in authority]:
            return unproven
        native_checks = tuple(read(item.check) for item in contract.checks)
        captured = prepare_original_verify_witnesses(prepared, contract, decision, observed, native_checks)
        if captured.reason is not None:
            return unproven

        # These are the native VERIFY grants, not the hashes of any approval,
        # evidence-source authority or unobserved lifetime of the rule.
        grants = []
        for ref in authority:
            row = read(ref)
            if row is None or row.get("kind") != "AUTHORITY":
                return unproven
            _hex(row["content_hash"], 64)
            grants.append(VersionWitness(ref, row["content_hash"]))
    except (CommandRejected, KeyError, TypeError, ValueError):
        return unproven
    return CapturedVerifyChecks(captured.checks, tuple(grants))
