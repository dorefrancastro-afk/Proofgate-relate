"""Capture normalized coverage of the checks observed in the original VERIFY."""

from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from proofgate.commands import CommandRejected
from proofgate_graph.history import Ref
from proofgate_provenance.pack_contract import EvidenceCut
from proofgate_provenance.pack_routes import read_pack_route_ref

from .pack_decisions import _EVALUATOR, _digest, _json


_FORMAT = "proofgate.verify-rule-coverage.v1"


@dataclass(frozen=True)
class RuleCoverageDigest:
    rule_id: str
    rule_version: int
    check_id: str
    coverage_sha256: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class VerifyRuleCoverage:
    cut: EvidenceCut | None = None
    rules: tuple[RuleCoverageDigest, ...] = ()
    reason: str | None = None
    reuse_evidence: Literal["INCOMPLETE"] = "INCOMPLETE"
    version: int = 1


def _require(condition):
    if not condition:
        raise ValueError("Native rule coverage is unproven")


def _fields(rule):
    return (*rule.inputs, *(field for field in (rule.approval_condition, rule.approval_threshold)
                            if field is not None))


def _source_version(ref, row):
    return (ref.id, row["kind"], row.get("scope_id"), row.get("origin"), row["content_hash"],
            row.get("binding_sha256"), row["valid_from"], row.get("valid_to"),
            row.get("supersedes_version_id"))


def _source_input(selected, direct_sources, authorities, events, read, cut):
    version = selected.version
    resolution = selected.resolution
    ref = Ref("SourceVersion", version.source_version_id)
    _require(ref in direct_sources and resolution.status == "RESOLVED"
             and resolution.selected_version_id == ref.id)
    row = read(ref)
    _require(row["content_hash"] == version.content_hash)
    publications = []
    for observation in selected.authority_observations:
        grant = Ref("SourceVersion", observation.authority_version_id)
        _require(grant in authorities and Ref("ChangeEvent", observation.event_id) in events
                 and 1 <= observation.recorded_sequence <= cut.knowledge_cutoff_sequence)
        if observation.event_type == "PUBLISH_SOURCE" and observation.target == ref:
            _require(read(grant)["content_hash"] == observation.authority_content_hash)
            publications.append((observation.event_id, grant.id, observation.authority_content_hash))
    _require(bool(publications))
    return ref, (_source_version(ref, row), tuple(sorted(set(publications))))


def _normalize_ref(ref, check_aliases, decision):
    if ref.label == "CheckResult":
        return ("CHECK_RULE", *check_aliases[ref])
    if ref.label == "Decision":
        _require(ref == decision)
        return ("VERIFY_DECISION",)
    return ("NATIVE", ref.label, ref.id)


def _normalized_edges(edges, check_aliases, decision):
    return tuple(sorted(
        (_normalize_ref(edge.source, check_aliases, decision), edge.relation,
         _normalize_ref(edge.target, check_aliases, decision))
        for edge in edges
    ))


def _material(rule, check, adjacency, evidence, read, cut, dependencies):
    direct = adjacency[check.check]
    sources = {edge.target for edge in direct if edge.target.label == "SourceVersion"}
    approvals = {edge.target for edge in direct if edge.target.label == "Approval"}
    authority_refs, event_refs = set(check.authority_refs), set(check.event_refs)
    authority = []
    for ref in sorted(authority_refs):
        row = read(ref)
        _require(row["kind"] == "AUTHORITY")
        authority.append(_source_version(ref, row))

    inputs, bound_sources = [], set()
    for field in _fields(rule):
        binding = None
        if field.evidence_type is not None:
            ref, binding = _source_input(
                evidence[field.evidence_type], sources, authority_refs, event_refs, read, cut,
            )
            bound_sources.add(ref)
        inputs.append((field.slot, field.evidence_type, field.name, field.schema.hex(), binding))
    ancestry = []
    for dependency in dependencies:
        child = evidence[dependency.child_type].version
        _require(dependency.child == Ref("SourceVersion", child.source_version_id)
                 and dependency.child_sha256 == child.content_hash and dependency.child in bound_sources)
        parent, binding = _source_input(evidence[dependency.parent_type], sources, authority_refs, event_refs, read, cut)
        _require((parent, evidence[dependency.parent_type].version.content_hash)
                 == (dependency.parent, dependency.parent_sha256))
        bound_sources.add(parent)
        ancestry.append((dependency.input_slot, dependency.depth, dependency.child_type, dependency.parent_type,
                         dependency.selector_field, dependency.child.id, dependency.child_sha256, binding))
    _require(bound_sources == sources)
    approval_rows = tuple((ref.id, _digest(_json(read(ref)))) for ref in sorted(approvals))
    edges = (*direct, *adjacency[check.rule], *(edge for ref in approvals for edge in adjacency[ref]))
    material = (tuple(inputs), tuple(authority), tuple(sorted(ref.id for ref in event_refs)), approval_rows)
    if ancestry:
        material += (tuple(ancestry),)
    return material, edges


def _capture_rule_coverage(catalog, prepared, contract, capture):
    """Digest only exact native coverage already acknowledged by the capture.

    The surrounding section retains the exact cut and check IDs. These are
    observation fields and excluded from the coverage digest.
    """
    if capture.reason is not None:
        return VerifyRuleCoverage(reason="ORIGINAL_VERIFY_UNPROVEN")
    cut = contract.cut
    expected_anchors = tuple((check.check, contract.decision, cut) for check in contract.checks)
    anchors = tuple((item.anchor.check, item.anchor.decision, item.anchor.cut) for item in capture.checks)
    if anchors != expected_anchors or not anchors:
        return VerifyRuleCoverage(reason="ORIGINAL_VERIFY_UNPROVEN")

    return _rule_coverage_for_plan(catalog, prepared.action, prepared.plan, dict(prepared.evidence), contract,
                                   verify_authority=capture.verify_authority)


def _rule_coverage_for_plan(catalog, action, plan, evidence, contract, *, verify_authority, strict_reads=False):
    """Normalize a compiled plan and native referenced facts. This does not observe its routes."""
    cut = contract.cut
    if not contract.complete:
        return VerifyRuleCoverage(cut, reason="RULE_COVERAGE_PLAN_UNPROVEN")
    context = (cut.workspace_id, cut.session_id, cut.scope_id, plan.action_type, plan.environment,
               plan.pack_id, plan.pack_version, plan.pack_digest, _EVALUATOR,
               action.action_id, action.revision_id, action.action_revision, action.payload_hash,
               action.schema_id, action.schema_version)
    issued_under = tuple(sorted((grant.reference.id, grant.sha256) for grant in verify_authority))
    check_aliases = {item.check: (item.rule_id, item.rule_version, item.rule_sha256) for item in contract.checks}
    ancestry = defaultdict(list)
    for dependency in contract.selector_dependencies:
        ancestry[dependency.check].append(dependency)
    adjacency = defaultdict(list)
    for edge in contract.expected_edges:
        adjacency[edge.source].append(edge)

    cache = {}

    def read(ref):
        if ref not in cache:
            row = read_pack_route_ref(catalog, ref, expected_scope=cut.scope_id)
            if row is None and strict_reads:
                raise CommandRejected("RULE_COVERAGE_NATIVE_REFERENCE_MISSING")
            _require(row is not None)
            cache[ref] = row
        return cache[ref]

    digest_by_rule = {}
    records = []
    for rule, check in zip(plan.rules, contract.checks, strict=True):
        identity = rule.rule_id, rule.version
        digest = None
        reason = None
        try:
            parents = tuple((parent, digest_by_rule[parent]) for parent in sorted(rule.requires))
            material, edges = _material(rule, check, adjacency, evidence, read, cut, ancestry[check.check])
            decision_edge = tuple(edge for edge in adjacency[contract.decision] if edge.target == check.check)
            routes = _normalized_edges((*adjacency[contract.root], *decision_edge, *edges),
                                       check_aliases, contract.decision)
            compiled = (check_aliases[check.check], rule.operator, rule.parameters.hex(), rule.selector.hex())
            digest = _digest(_json((_FORMAT, context, compiled, parents, material, issued_under, routes)))
        except CommandRejected:
            if strict_reads:
                raise
            reason = "RULE_COVERAGE_INPUT_UNPROVEN"
        except (AttributeError, KeyError, TypeError, ValueError):
            reason = "RULE_COVERAGE_INPUT_UNPROVEN"
        else:
            digest_by_rule[identity] = digest
        records.append(RuleCoverageDigest(*identity, check.check.id, digest, reason))
    return VerifyRuleCoverage(cut, tuple(records))
