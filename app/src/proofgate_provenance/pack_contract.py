"""Build expected v2 authorization routes from the owner's compiled inputs."""

from collections.abc import Mapping
from dataclasses import dataclass
import json

from proofgate_evaluation.declarative import (
    ApprovalTarget, CompiledPlan, SelectedEvidence, _DISTINCT_APPROVALS, _DRIFT, _HANDLERS,
    _NATIVE_APPROVAL_INPUT, _action_matches, _checked_approvals, _drift_record, _evidence_document,
    _matches_revision, _observed_binding, _revoked_record, _text, _typed,
)
from proofgate_evaluation.rules import _matches_resolution
from proofgate_graph.commands import BoundSourceVersionRecord, SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _int64
from proofgate_graph.source_binding import _hex, binding_required
from proofgate_graph.validation import utc_time
from proofgate_packs.catalog import _rule_reference
from proofgate_proposals.pack_actions import PackAction, _action_identity, _canonical_body
from proofgate_resolution.model import BoundSourceResolution, ResolveBoundSource, ResolveSource, SourceResolution

from .pack_routes import validate_pack_dependency_dag
from .routes import RouteEdge


@dataclass(frozen=True)
class EvidenceCut:
    workspace_id: str
    session_id: str
    scope_id: str
    effective_at: str
    knowledge_cutoff_sequence: int


@dataclass(frozen=True, order=True)
class CoverageLimitation:
    code: str
    rule_id: str = ""
    rule_version: int = 0
    input_slot: str = ""


@dataclass(frozen=True)
class PlannedCheck:
    rule_id: str
    rule_version: int
    rule_sha256: str
    check: Ref
    rule: Ref
    authority_refs: tuple[Ref, ...] = ()
    event_refs: tuple[Ref, ...] = ()


@dataclass(frozen=True, order=True)
class SelectorDependency:
    check: Ref
    input_slot: str
    depth: int
    child_type: str
    parent_type: str
    selector_field: str
    child: Ref
    parent: Ref
    child_sha256: str
    parent_sha256: str


@dataclass(frozen=True)
class PackCoveragePlan:
    root: Ref | None = None
    revision: Ref | None = None
    decision: Ref | None = None
    cut: EvidenceCut | None = None
    action_revision: int | None = None
    payload_hash: str | None = None
    pack_id: str | None = None
    pack_version: int | None = None
    pack_digest: str | None = None
    scope_revision: str | None = None
    expected_edges: tuple[RouteEdge, ...] = ()
    checks: tuple[PlannedCheck, ...] = ()
    limitations: tuple[CoverageLimitation, ...] = ()
    depth_bound: int = 0
    coverage_version: int = 1
    selector_dependencies: tuple[SelectorDependency, ...] = ()

    @property
    def complete(self) -> bool:
        return bool(self.expected_edges) and not self.limitations


@dataclass(frozen=True)
class _SourceProof:
    ref: Ref
    fields: dict
    authorities: tuple[Ref, ...]
    events: tuple[Ref, ...]


def _invalid(code):
    return PackCoveragePlan(limitations=(CoverageLimitation(code),))


def _body_at_plan(action, plan, required_binding):
    if type(action) is not PackAction or type(plan) is not CompiledPlan:
        raise ValueError
    owner = (action.workspace_id, action.session_id, action.scope_id, action.action_type, action.pack_id)
    if owner != (plan.workspace_id, plan.session_id, plan.scope_id, plan.action_type, plan.pack_id):
        raise ValueError
    _int64(action.action_revision)
    _int64(plan.knowledge_cutoff_sequence, minimum=0)
    _hex(plan.workspace_id, 32)
    _hex(plan.pack_digest, 64)
    utc_time(plan.effective_at)
    if action.pack_version > plan.pack_version:
        raise ValueError
    if action.pack_version == plan.pack_version and action.pack_digest != plan.pack_digest:
        raise ValueError
    identity = _action_identity(plan.workspace_id, plan.session_id, action.logical_proposal_id,
                                action.action_revision, action)
    body = _canonical_body(action)
    if identity != (action.revision_id, action.action_id) or not _action_matches(plan, body, required_binding):
        raise ValueError
    return body


def _rule_identity(value):
    return type(value) is tuple and len(value) == 2 and _text(value[0]) and type(value[1]) is int


def _planned_identities(plan, check_ids):
    if not isinstance(check_ids, Mapping) or not plan.rules or not all(map(_rule_identity, check_ids)):
        raise ValueError
    result = {}
    for rule in plan.rules:
        identity = (rule.rule_id, rule.version)
        if identity in result or not set(rule.requires) <= result.keys() or not _text(check_ids[identity]):
            raise ValueError
        _hex(rule.rule_sha256, 64)
        rule_id = _rule_reference(plan.pack_id, *identity).identity
        result[identity] = Ref("CheckResult", check_ids[identity]), Ref("RuleVersion", rule_id)
    identities = {check.id for check, _ in result.values()}
    if result.keys() != check_ids.keys() or len(identities) != len(result):
        raise ValueError
    return result


def _refs(label, values):
    if type(values) is not tuple or not values or not all(_text(value) for value in values):
        raise ValueError
    return tuple(sorted({Ref(label, value) for value in values}))


def _source_binding(plan, version, resolution, required_binding):
    if not isinstance(version, BoundSourceVersionRecord) or not isinstance(resolution, BoundSourceResolution):
        raise ValueError
    observed = _observed_binding(version, plan.workspace_id)
    if not observed.revision == resolution.required_binding == required_binding:
        raise ValueError
    if resolution.observed_bindings != (observed,):
        raise ValueError
    return observed.revision


def _source_proof(plan, name, origins, selected, required_binding):
    if type(selected) is not SelectedEvidence or not isinstance(selected.resolution, SourceResolution):
        raise ValueError
    resolution, version = selected.resolution, selected.version
    if not isinstance(version, SourceVersionRecord):
        raise ValueError
    authorities = _refs("SourceVersion", resolution.authority_version_ids)
    events = _refs("ChangeEvent", resolution.event_ids)
    document = _evidence_document(plan, name, origins, version)
    if binding_required(version.kind):
        fields = document.get("payload")
        if type(fields) is not dict:
            raise ValueError
    else:
        fields = document
    ref = Ref("SourceVersion", version.source_version_id)
    if resolution.status == "MISSING" and resolution.reasons == (_DRIFT,):
        binding = _drift_record(plan, name, origins, selected, required_binding).revision
    elif resolution.status == "REVOKED":
        ref = _revoked_record(plan, name, origins, selected, required_binding=required_binding)
        binding = required_binding if binding_required(version.kind) else None
    else:
        binding = None
        if (resolution.status != "RESOLVED" or resolution.selected_version_id != ref.id
                or resolution.candidate_ids != (ref.id,) or not _matches_resolution(version, resolution, ref)):
            raise ValueError
        if binding_required(version.kind):
            binding = _source_binding(plan, version, resolution, required_binding)
    if binding is not None and not _matches_revision(fields, binding):
        raise ValueError
    return _SourceProof(ref, fields, authorities, events)


def _selector_context(selector_links, evidence_requests):
    links = {child: (parent, field) for child, parent, field in selector_links}
    requests = {item.evidence_type: item for item in evidence_requests}
    if len(links) != len(selector_links) or len(requests) != len(evidence_requests):
        raise ValueError("Selector declarations or requests are ambiguous")
    return links, requests


def _selected_source(plan, name, evidence, requests):
    request = requests[name].request
    selected = evidence[name]
    version = selected.version
    if (type(request) not in (ResolveSource, ResolveBoundSource)
            or selected.resolution.status != "RESOLVED"
            or (request.scope_id, request.kind, request.source_id) != (plan.scope_id, name.upper(), version.source_id)
            or request.pinned_version_id not in (None, version.source_version_id)):
        raise ValueError("Selector request does not match the resolved source")
    return selected


def _selector_chain(plan, check, slot, name, evidence, context, required_binding):
    links, requests = context
    origins = dict(plan.evidence_origins)
    seen, chain = {name}, []
    while name in links:
        parent, field = links[name]
        if parent in seen or requests[name].parent_evidence_type != parent:
            raise ValueError("Selector chain is ambiguous")
        child = _selected_source(plan, name, evidence, requests)
        selected = _selected_source(plan, parent, evidence, requests)
        proof = _source_proof(plan, parent, origins[parent], selected, required_binding)
        if not any(observed.event_type == "PUBLISH_SOURCE" and observed.target == proof.ref
                   and Ref("ChangeEvent", observed.event_id) in proof.events
                   and Ref("SourceVersion", observed.authority_version_id) in proof.authorities
                   and 1 <= observed.recorded_sequence <= plan.knowledge_cutoff_sequence
                   for observed in selected.authority_observations):
            raise ValueError("Selector ancestor publication is unproven")
        if proof.fields[field] != child.version.source_id or requests[name].request.pinned_version_id is not None:
            raise ValueError("Selector field does not bind the child source")
        dependency = SelectorDependency(
            check, slot, len(chain), name, parent, field,
            Ref("SourceVersion", child.version.source_version_id), proof.ref,
            child.version.content_hash, selected.version.content_hash,
        )
        chain.append((dependency, proof))
        seen.add(parent)
        name = parent
    if chain and requests[name].parent_evidence_type is not None:
        raise ValueError("Selector chain is incomplete")
    return tuple(chain)


def _declared_inputs(rule, body, evidence, checked_cut, plan, required_binding, *, check, selectors, fields=None):
    refs, authorities, events, limitations, dependencies = set(), set(), set(), [], []
    origins = dict(plan.evidence_origins)
    for field in rule.inputs if fields is None else fields:
        facts = body
        name = field.evidence_type
        if name is not None:
            if name not in evidence:
                limitations.append(_issue(rule, "EVIDENCE_MISSING", field.slot))
                continue
            if not checked_cut:
                limitations.append(_issue(rule, "EVIDENCE_CUT_MISMATCH", field.slot))
                continue
            try:
                proof = _source_proof(plan, name, origins[name], evidence[name], required_binding)
            except (AttributeError, KeyError, TypeError, ValueError):
                code = "SELECTOR_DEPENDENCY_UNPROVEN" if name in selectors[0] else "EVIDENCE_UNPROVEN"
                limitations.append(_issue(rule, code, field.slot))
                continue
            refs.add(proof.ref)
            authorities.update(proof.authorities)
            events.update(proof.events)
            facts = proof.fields
        try:
            _typed(facts[field.name], json.loads(field.schema))
        except (KeyError, TypeError, ValueError):
            limitations.append(_issue(rule, "INPUT_UNPROVEN", field.slot))
            continue
        if name in selectors[0]:
            try:
                chain = _selector_chain(plan, check, field.slot, name, evidence, selectors, required_binding)
            except (AttributeError, KeyError, TypeError, ValueError):
                limitations.append(_issue(rule, "SELECTOR_DEPENDENCY_UNPROVEN", field.slot))
                continue
            for dependency, ancestor in chain:
                refs.add(ancestor.ref)
                authorities.update(ancestor.authorities)
                events.update(ancestor.events)
                dependencies.append(dependency)
    if rule.operator == ("required_dependency", 1) and not refs and not limitations:
        limitations.append(_issue(rule, "DEPENDENCY_UNPROVEN", "value"))
    return refs, authorities, events, limitations, dependencies


def _issue(rule, code, slot=""):
    return CoverageLimitation(code, rule.rule_id, rule.version, slot)


def _primary_grant(witness, grants):
    primary = grants.get(witness.approval_ref)
    if primary is None and len(witness.authority_refs) == 1:
        primary = witness.authority_refs[0]
    return primary if type(primary) is Ref and primary in witness.authority_refs else None


def _approval_edges(action, plan, rule, check, revision, snapshot, grants, required_binding):
    if rule.inputs != (_NATIVE_APPROVAL_INPUT,):
        return set(), set(), set(), [_issue(rule, "APPROVAL_INPUT_UNSUPPORTED", "approvals")]
    target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
    approval = _checked_approvals(plan, target, snapshot, required_binding)
    if approval.problem is not None:
        return set(), set(), set(), [_issue(rule, approval.problem, "approvals")]
    roles = set(json.loads(rule.parameters)["roles"])
    edges, authorities, events, limitations = set(), set(), set(), []
    for witness in approval.witnesses:
        if roles.isdisjoint(witness.roles):
            continue
        ref = witness.approval_ref
        edges.update((RouteEdge(check, "DEPENDS_ON", ref), RouteEdge(ref, "APPROVES", revision)))
        primary = _primary_grant(witness, grants)
        if primary is None:
            limitations.append(_issue(rule, "APPROVAL_GRANT_UNPROVEN", "approvals"))
        else:
            edges.add(RouteEdge(ref, "AUTHORIZED_BY", primary))
        authorities.update(witness.authority_refs)
        events.update(witness.event_refs)
    return edges, authorities, events, limitations


def _rule_edges(rule, identities, decision, revision):
    check, version = identities[rule.rule_id, rule.version]
    result = {RouteEdge(decision, "DEPENDS_ON", check), RouteEdge(check, "DEPENDS_ON", revision),
              RouteEdge(check, "DEPENDS_ON", version)}
    for dependency in rule.requires:
        prior_check, prior_rule = identities[dependency]
        result.update((RouteEdge(check, "DEPENDS_ON", prior_check), RouteEdge(version, "REQUIRES_RULE", prior_rule)))
    return check, version, result


def build_pack_coverage_plan(action: PackAction, plan: CompiledPlan, decision_id: str,
                             check_ids: Mapping[tuple[str, int], str], *, evidence=None, evidence_cut=None,
                             approvals=None, approval_grants=None, required_binding=None,
                             selector_links=(), evidence_requests=()) -> PackCoveragePlan:
    """Derive obligations independently of check outcomes and observed relationships.

    The native owner supplies the immutable action, compiled selection, input
    resolutions and matching knowledge cut. A separate route observation
    verifies these edges. An incomplete plan cannot establish coverage.
    """
    try:
        body = _body_at_plan(action, plan, required_binding)
    except (AttributeError, TypeError, ValueError):
        return _invalid("ACTION_PLAN_MISMATCH")
    if not _text(decision_id):
        return _invalid("DECISION_IDENTITY_INVALID")
    try:
        identities = _planned_identities(plan, check_ids)
    except (AttributeError, KeyError, TypeError, ValueError):
        return _invalid("CHECK_IDENTITIES_INVALID")

    try:
        selectors = _selector_context(selector_links, evidence_requests)
    except (AttributeError, TypeError, ValueError):
        return _invalid("CONTRACT_INVALID")
    evidence = evidence if isinstance(evidence, Mapping) else {}
    grants = approval_grants if isinstance(approval_grants, Mapping) else {}
    cut = EvidenceCut(plan.workspace_id, plan.session_id, plan.scope_id, plan.effective_at,
                      plan.knowledge_cutoff_sequence)
    checked_cut = (type(evidence_cut) is EvidenceCut and type(evidence_cut.knowledge_cutoff_sequence) is int
                   and evidence_cut == cut)
    root = Ref("Action", action.action_id)
    revision = Ref("ActionRevision", action.revision_id)
    decision = Ref("Decision", decision_id)
    edges = {RouteEdge(root, "EXECUTES", revision), RouteEdge(root, "VERIFIED_BY", decision)}
    checks, limitations, dependencies = [], set(), []
    for rule in plan.rules:
        check, ref, required_edges = _rule_edges(rule, identities, decision, revision)
        edges.update(required_edges)
        if rule.operator == _DISTINCT_APPROVALS:
            extra, authorities, events, missing = _approval_edges(
                action, plan, rule, check, revision, approvals, grants, required_binding,
            )
            edges.update(extra)
            if rule.approval_condition is not None:
                fields = (rule.approval_condition,)
                if rule.approval_threshold is not None:
                    fields += (rule.approval_threshold,)
                source_refs, source_authorities, source_events, missing_condition, chain = _declared_inputs(
                    rule, body, evidence, checked_cut, plan, required_binding, check=check, selectors=selectors,
                    fields=fields,
                )
                dependencies.extend(chain)
                edges.update(RouteEdge(check, "DEPENDS_ON", source) for source in source_refs)
                authorities.update(source_authorities)
                events.update(source_events)
                missing.extend(missing_condition)
        elif rule.operator in _HANDLERS:
            sources, authorities, events, missing, chain = _declared_inputs(
                rule, body, evidence, checked_cut, plan, required_binding, check=check, selectors=selectors,
            )
            dependencies.extend(chain)
            edges.update(RouteEdge(check, "DEPENDS_ON", source) for source in sources)
        else:
            authorities, events, missing = (), (), [_issue(rule, "OPERATOR_UNSUPPORTED")]
        limitations.update(missing)
        checks.append(PlannedCheck(rule.rule_id, rule.version, rule.rule_sha256,
                                   check, ref, tuple(sorted(authorities)), tuple(sorted(events))))
    ordered = tuple(sorted(edges))
    try:
        depth = validate_pack_dependency_dag(root, ordered)
    except (AttributeError, TypeError, ValueError):
        return _invalid("CONTRACT_INVALID")
    return PackCoveragePlan(root, revision, decision, cut, action.action_revision, action.payload_hash,
                            plan.pack_id, plan.pack_version, plan.pack_digest, plan.scope_revision,
                            ordered, tuple(checks), tuple(sorted(limitations)), depth,
                            2 if selector_links else 1, tuple(sorted(dependencies)))
