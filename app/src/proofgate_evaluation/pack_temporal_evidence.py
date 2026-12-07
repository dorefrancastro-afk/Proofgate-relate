"""Compose partial temporal observations for the original native VERIFY."""

from dataclasses import asdict, dataclass, replace
from datetime import datetime
import json
from typing import Literal

from relate import Error as RelateError

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_approvals.pack_approval_timing import _observe_approval_times
from proofgate_approvals.pack_ledger import ApprovalSnapshot
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_packs.catalog import _stamp
from proofgate_packs.catalog_timing import _observe_catalog_timing
from proofgate_proposals.pack_actions import PackAction
from proofgate_resolution.horizon import _observe_temporal_bounds
from proofgate_resolution.model import AuthorityAnchor, ResolveAuthority, ResolveBoundSource, ResolveSource
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut
from proofgate_revalidation.pack_semantics import VersionWitness

from .declarative import CompiledPlan, SelectedEvidence, _DISTINCT_APPROVALS, _evidence_payload, _typed, _valid_at
from .pack_decisions import _json
from .pack_preparation import EvidenceSelectionRequest
from .pack_rule_coverage import _fields
from .pack_witness import OriginalCheckAnchor


_SELECTOR_CHAIN_KEY = "verify_selector_chain_diagnostics"


@dataclass(frozen=True)
class OriginalValidityBound:
    """An exclusive payload endpoint at the original cut, separate from a reuse horizon."""

    anchor: OriginalCheckAnchor
    rule_id: str
    rule_version: int
    rule_sha256: str
    status: Literal["INCOMPLETE", "OBSERVED_INPUT_BOUND"] = "INCOMPLETE"
    valid_until: str | None = None
    source: VersionWitness | None = None
    reason: str | None = None


def _observe_original_validity(plan, rule, verified, anchor, coverage, evidence, requests):
    """Project valid_at@1 within the existing historical owner's verified read."""
    check = verified.observation
    missing = OriginalValidityBound(anchor, rule.rule_id, rule.version, rule.rule_sha256,
                                    reason="RULE_TEMPORAL_INPUT_UNPROVEN")
    if check.outcome != "PASS":
        return replace(missing, reason="CHECK_NOT_PASS_AT_CUT")
    if coverage is None or coverage.coverage_sha256 is None:
        return missing
    if ((coverage.rule_id, coverage.rule_version, coverage.check_id) != (rule.rule_id, rule.version, check.check_id)
            or anchor.check != Ref("CheckResult", check.check_id) or anchor.row_sha256 != check.row_sha256
            or (check.rule_id, check.rule_revision, check.rule_sha256) != (rule.rule_id, rule.version, rule.rule_sha256)
            or (plan.workspace_id, plan.session_id, plan.scope_id, plan.effective_at, plan.knowledge_cutoff_sequence)
            != (anchor.cut.workspace_id, anchor.cut.session_id, anchor.cut.scope_id,
                anchor.cut.effective_at, anchor.cut.knowledge_cutoff_sequence)):
        return missing

    fields = {field.slot: field for field in rule.inputs}
    if (rule.operator != ("valid_at", 1) or len(rule.inputs) != 2 or set(fields) != {"valid_from", "valid_to"}
            or fields["valid_from"].evidence_type != fields["valid_to"].evidence_type):
        return missing
    source_type = fields["valid_from"].evidence_type
    request = requests.get(source_type)
    if source_type is None or request is None or request.parent_evidence_type is not None:
        return missing
    try:
        selected = evidence[source_type]
        payload, ref = _evidence_payload(plan, source_type, dict(plan.evidence_origins)[source_type], None, selected)
        values = {slot: _typed(payload[field.name], json.loads(field.schema)) for slot, field in fields.items()}
        matched = _valid_at(values, {}, (ref,), anchor.cut.effective_at)
        if matched.outcome == "PASS" and _json(asdict(matched)) == _json(verified.body):
            return replace(missing, status="OBSERVED_INPUT_BOUND", valid_until=_stamp(utc_time(values["valid_to"])),
                           source=VersionWitness(ref, selected.version.content_hash), reason=None)
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    return missing


@dataclass(frozen=True)
class VerifyTemporalContext:
    authority: ResolveAuthority
    anchors: tuple[AuthorityAnchor, ...]


@dataclass(frozen=True)
class _TemporalVerifyInputs:
    action: PackAction
    plan: CompiledPlan
    cut: WorkCut
    approval_snapshot: ApprovalSnapshot | None
    approval_grants: tuple[tuple[Ref, Ref], ...]
    evidence: tuple[tuple[str, SelectedEvidence], ...]
    evidence_requests: tuple[EvidenceSelectionRequest, ...]
    outcomes: tuple[str, ...]
    selector_links: tuple[tuple[str, str, str], ...] = ()


def _observation(value):
    return asdict(value, dict_factory=lambda pairs: {
        key: _stamp(item) if isinstance(item, datetime) else item for key, item in pairs
    })


def _authority_version(reader, cut, context, witnesses, principal_id, scope_id, *, historical):
    command = context.authority
    if (type(command) is not ResolveAuthority
            or (command.actor_id, command.operation, command.scope_id) != (principal_id, "VERIFY", scope_id)):
        return None
    try:
        resolved = Resolution(reader, cut.effective_at, cut.recorded_sequence,
                              context.anchors, historical=historical).authority(command)
    except (CommandRejected, KeyError, RelateError, StoreUnavailable, TimeoutError, TypeError, ValueError):
        return None
    actual = {resolved.selected_version_id, *resolved.authority_version_ids}
    if resolved.status == "RESOLVED" and actual == {item.reference.id for item in witnesses}:
        return resolved.selected_version_id
    return None


def _catalog_observation(catalog, prepared, contract, context):
    observed = _observe_catalog_timing(catalog, contract.pack_id, contract.cut.scope_id, prepared.cut,
                                       anchors=context.anchors)
    current = observed.current
    if current is None:
        return None, None, observed.reason or "CATALOG_HORIZON_UNPROVEN"
    context_at_cut = observed.cut, observed.workspace_id, observed.session_id, observed.scope_id, observed.pack_id
    expected = (prepared.cut, contract.cut.workspace_id, contract.cut.session_id, contract.cut.scope_id,
                contract.pack_id)
    if (context_at_cut != expected
            or (current.event_ref, current.version, current.digest)
            != (Ref("ChangeEvent", contract.scope_revision), contract.pack_version, contract.pack_digest)):
        return None, None, "CATALOG_VERIFY_BINDING_UNPROVEN"
    if observed.status == "INCOMPLETE" and observed.next_activation is None:
        return _observation(observed), None, observed.reason or "CATALOG_HORIZON_UNPROVEN"
    successor = observed.next_activation
    if (observed.status != "BOUNDED_AT_CUT" or successor is None
            or not current.recorded_sequence < successor.recorded_sequence <= prepared.cut.recorded_sequence
            or successor.effective_at <= prepared.cut.effective_at):
        return None, None, "CATALOG_VERIFY_BINDING_UNPROVEN"
    return _observation(observed), _stamp(successor.effective_at), None


def _source_observation(reader, prepared, selection, selected, context, authority_version):
    result = {"evidence_type": selection.evidence_type, "request": asdict(selection.request),
              "parent_evidence_type": selection.parent_evidence_type, "bounds": None}
    bounds = _observe_temporal_bounds(reader, selection.request, context.authority, prepared.cut,
                                      anchors=context.anchors)
    action = prepared.action
    observed = (bounds.cut, bounds.workspace_id, bounds.session_id, bounds.scope_id,
                bounds.source_version_id, bounds.authority_version_id)
    expected = (prepared.cut, action.workspace_id, action.session_id, action.scope_id,
                selected.resolution.selected_version_id, authority_version)
    if observed != expected or bounds.source_status != "RESOLVED" or bounds.authority_status != "RESOLVED":
        return result | {"reason": bounds.reason or "SOURCE_TIME_BINDING_UNPROVEN"}
    # A bound on the selected source omits changes in the selector's parent.
    reason = ("SELECTOR_DEPENDENCY_HORIZON_UNPROVEN" if selection.parent_evidence_type is not None
              else bounds.reason)
    return result | {"bounds": _observation(bounds), "reason": reason}


def _approval_observation(catalog, prepared, context):
    times = _observe_approval_times(catalog, prepared.action, prepared.cut, anchors=context.anchors)
    action = prepared.action
    observed = (times.cut, times.workspace_id, times.session_id, times.scope_id,
                times.action_id, times.revision_id, times.action_revision, times.payload_hash)
    expected = (prepared.cut, action.workspace_id, action.session_id, action.scope_id,
                action.action_id, action.revision_id, action.action_revision, action.payload_hash)
    snapshot = prepared.approval_snapshot
    if observed != expected or snapshot is None or not snapshot.complete:
        return None, times.reason or "APPROVAL_TIME_BINDING_UNPROVEN"

    active = {row.approval_ref: row for row in times.approvals if row.state == "ACTIVE_AT_CUT"}
    if set(active) != {row.approval_ref for row in snapshot.witnesses}:
        return None, "APPROVAL_TIME_BINDING_UNPROVEN"
    grants = dict(prepared.approval_grants)
    for witness in snapshot.witnesses:
        row = active[witness.approval_ref]
        if ((row.actor_id, row.roles, row.authority_ref)
                != (witness.actor_id, witness.roles, grants.get(witness.approval_ref))
                or row.intent_ref not in witness.event_refs):
            return None, "APPROVAL_TIME_BINDING_UNPROVEN"
    return _observation(times), times.reason


def _source_types(rule):
    return sorted({field.evidence_type for field in _fields(rule) if field.evidence_type is not None})


def _rule_observation(rule, covered, anchor, outcome, sources, approval_reason, catalog_at, catalog_reason, prior):
    reasons, boundaries = set(), []
    if catalog_at is None:
        reasons.add(catalog_reason or "CATALOG_HORIZON_UNPROVEN")
    else:
        boundaries.append(catalog_at)
    if covered.coverage_sha256 is None:
        reasons.add(covered.reason or "RULE_COVERAGE_INPUT_UNPROVEN")
    if outcome != "PASS":
        reasons.add("CHECK_NOT_PASS_AT_CUT")
    evidence_types = _source_types(rule)
    for name in evidence_types:
        observation = sources.get(name)
        if observation is None:
            reasons.add("SOURCE_TIME_UNPROVEN")
        elif observation["reason"] is not None:
            reasons.add(observation["reason"])
        else:
            bounds = observation["bounds"]
            if bounds is None or bounds["status"] != "BOUNDED_AT_CUT" or bounds["recheck_at"] is None:
                reasons.add("SOURCE_TIME_UNPROVEN")
            else:
                boundaries.append(bounds["recheck_at"])
    prerequisites = []
    for identity in sorted(rule.requires):
        parent = prior.get(identity)
        if parent is None:
            prerequisites.append({"rule_id": identity[0], "rule_version": identity[1], "temporal_status": "INCOMPLETE"})
        else:
            prerequisites.append({key: parent[key] for key in (
                "rule_id", "rule_version", "check_id", "check_row_sha256", "coverage_sha256", "check_outcome",
                "temporal_status", "recheck_at",
            )})
        if parent is None or parent["recheck_at"] is None:
            reasons.add("PREREQUISITE_HORIZON_UNPROVEN")
        else:
            boundaries.append(parent["recheck_at"])
    uses_approvals = rule.operator == _DISTINCT_APPROVALS
    if uses_approvals:
        reasons.add("APPROVAL_REQUIRES_FRESH_EVALUATION")
        if approval_reason is not None:
            reasons.add(approval_reason)
    if rule.operator == ("valid_at", 1):
        # Input payload validity and the enclosing source lifetime are distinct.
        reasons.add("RULE_TEMPORAL_INPUT_UNPROVEN")
    if not evidence_types:
        reasons.add("VERIFY_AUTHORITY_TIME_UNPROVEN")
    recheck = None if reasons else min(boundaries, key=utc_time)
    return asdict(covered) | {
        "check_row_sha256": anchor.row_sha256, "check_outcome": outcome, "evidence_types": evidence_types,
        "prerequisites": prerequisites, "uses_approvals": uses_approvals,
        "temporal_status": "INCOMPLETE" if recheck is None else "BOUNDED_AT_CUT", "recheck_at": recheck,
        "reasons": sorted(reasons), "reuse_evidence": "INCOMPLETE",
    }


def _selected_chain_member(name, plan, selection, selected, origin):
    request, version = selection.request, selected.version
    if (type(request) not in (ResolveSource, ResolveBoundSource) or selected.resolution.status != "RESOLVED"
            or (request.scope_id, request.kind, request.source_id) != (plan.scope_id, name.upper(), version.source_id)
            or request.pinned_version_id not in (None, version.source_version_id)):
        raise ValueError("Selector source does not match the original request")
    binding = request.required_binding if type(request) is ResolveBoundSource else None
    return _evidence_payload(plan, name, origin, binding, selected)[0]


def _selector_chain(member, *, prepared, links, requests, sources, temporal):
    """Bind a chain using inputs and temporal bounds already obtained by VERIFY."""
    missing = {"evidence_type": member, "status": "INCOMPLETE", "observed_recheck_at": None,
               "sources": [], "reason": "SELECTOR_CHAIN_UNPROVEN"}
    if temporal["reason"] is not None or not temporal["verify_authority_version_id"]:
        return missing
    if (len(links), len(requests), len(sources)) != (
            len(prepared.selector_links), len(prepared.evidence_requests), len(temporal["sources"])):
        return missing
    cut, subject = prepared.cut, prepared.action
    context = (subject.workspace_id, subject.session_id, subject.scope_id)
    expected_cut = dict(zip(("workspace_id", "session_id", "scope_id"), context, strict=True)) | {
        "effective_at": _stamp(cut.effective_at), "knowledge_cutoff_sequence": cut.recorded_sequence,
    }
    selected = dict(prepared.evidence)
    if temporal["cut"] != expected_cut or len(selected) != len(prepared.evidence):
        return missing
    origins = dict(prepared.plan.evidence_origins)
    seen, path, deadlines = set(), [], []
    expected_link = None
    while member is not None:
        if member in seen:
            return missing
        seen.add(member)
        try:
            request, row = requests[member], sources[member]
            choice = selected[member]
            payload = _selected_chain_member(member, prepared.plan, request, choice, origins[member])
            parent, field = links.get(member, (None, None))
            if expected_link is not None:
                parent_field, logical_id = expected_link
                if payload[parent_field] != logical_id:
                    return missing
            if (request.parent_evidence_type != parent or row["parent_evidence_type"] != parent
                    or row["request"] != asdict(request.request)
                    or (parent is not None and request.request.pinned_version_id is not None)):
                return missing
            bound = row["bounds"]
            observed = (bound["workspace_id"], bound["session_id"], bound["scope_id"], bound["cut"],
                        bound["source_version_id"], bound["authority_version_id"])
            expected = (
                *context, _observation(cut),
                choice.version.source_version_id, temporal["verify_authority_version_id"],
            )
            reason = "SELECTOR_DEPENDENCY_HORIZON_UNPROVEN" if parent is not None else None
            if (observed != expected or row["reason"] != reason
                    or (bound["status"], bound["source_status"], bound["authority_status"], bound["reuse_evidence"])
                    != ("BOUNDED_AT_CUT", "RESOLVED", "RESOLVED", "INCOMPLETE")):
                return missing
            deadline = utc_time(bound["recheck_at"])
            if deadline <= cut.effective_at:
                return missing
        except (AttributeError, KeyError, TypeError, ValueError):
            return missing
        path.append({"evidence_type": member, "source_version_id": choice.version.source_version_id,
                     "content_sha256": choice.version.content_hash, "observed_recheck_at": bound["recheck_at"]})
        deadlines.append(deadline)
        expected_link = field, request.request.source_id
        member = parent
    return missing | {"status": "OBSERVED_CHAIN_BOUND", "observed_recheck_at": _stamp(min(deadlines)),
                      "sources": path, "reason": None}


def _selector_chain_diagnostics(prepared, temporal, *, ancestor_sources=None):
    if not prepared.selector_links:
        return None
    cut = temporal["cut"]
    links = {child: (parent, field) for child, parent, field in prepared.selector_links}
    requests = {item.evidence_type: item for item in prepared.evidence_requests}
    version = 1
    if ancestor_sources is not None:
        version = 2
        temporal = temporal | {"sources": [*temporal["sources"], *ancestor_sources]}
    sources = {item["evidence_type"]: item for item in temporal["sources"]}
    return {
        "version": version, "cut": cut, "decision": temporal["decision"], "reuse_evidence": "INCOMPLETE",
        "chains": [_selector_chain(name, prepared=prepared, links=links, requests=requests, sources=sources,
                                   temporal=temporal) for name in sorted(links)],
    }


def _selector_ancestor_names(prepared, temporal):
    parents = {child: parent for child, parent, _ in prepared.selector_links}
    if len(parents) != len(prepared.selector_links):
        return set()
    observed = {row["evidence_type"] for row in temporal["sources"]}
    needed = observed.copy()
    pending = list(observed)
    while pending:
        parent = parents.get(pending.pop())
        if parent is not None and parent not in needed:
            needed.add(parent)
            pending.append(parent)
    return needed - observed


def _observe_selector_ancestors(catalog, prepared, temporal, context):
    """Observe only selected ancestors of sources already anchored to rule coverage."""
    authority = temporal["verify_authority_version_id"]
    ancestors = _selector_ancestor_names(prepared, temporal)
    if temporal["reason"] is not None or not authority or not ancestors:
        return _selector_chain_diagnostics(prepared, temporal)
    evidence = dict(prepared.evidence)
    reader = EvidenceReader(catalog._store)
    sources = [
        _source_observation(reader, prepared, request, evidence[request.evidence_type], context, authority)
        for request in prepared.evidence_requests
        if request.evidence_type in ancestors and request.evidence_type in evidence
        and evidence[request.evidence_type].resolution.status == "RESOLVED"
    ]
    return _selector_chain_diagnostics(prepared, temporal, ancestor_sources=sources)


def _capture_temporal_evidence(catalog, prepared, contract, capture, coverage, context, principal_id):
    """Capture recheck observations at the exact cut, without issuing a reuse witness."""
    inputs = _TemporalVerifyInputs(
        prepared.action, prepared.plan, prepared.cut, prepared.approval_snapshot, prepared.approval_grants,
        prepared.evidence, prepared.evidence_requests, tuple(item.check.outcome for item in prepared.evaluation.checks),
    )
    temporal = _compose_temporal_evidence(
        catalog, inputs, contract, capture, coverage, context, principal_id, historical=False,
    )
    return temporal, _observe_selector_ancestors(catalog, prepared, temporal, context)


def _compose_temporal_evidence(catalog, prepared, contract, capture, coverage, context, principal_id, *, historical):
    """Project facts at an already verified cut, with outcomes supplied by the owner."""
    action = prepared.action
    base = {
        "version": 2, "reuse_evidence": "INCOMPLETE", "cut": asdict(contract.cut),
        "decision": asdict(contract.decision), "action_id": action.action_id, "revision_id": action.revision_id,
        "action_revision": action.action_revision, "payload_hash": action.payload_hash,
        "verify_authority_version_id": None, "rules": [], "sources": [], "approvals": None, "catalog": None,
    }
    if capture.reason is not None or coverage.reason is not None or coverage.cut != contract.cut:
        return base | {"reason": "ORIGINAL_VERIFY_UNPROVEN"}
    reader = EvidenceReader(catalog._store)
    authority = _authority_version(reader, prepared.cut, context, capture.verify_authority,
                                   principal_id, action.scope_id, historical=historical)
    if authority is None:
        return base | {"reason": "VERIFY_AUTHORITY_TIME_UNPROVEN"}

    catalogue, catalog_at, catalog_reason = _catalog_observation(catalog, prepared, contract, context)
    coverage_by_rule = {(rule.rule_id, rule.rule_version): rule for rule in coverage.rules}
    anchors = {item.anchor.check.id: item.anchor for item in capture.checks}
    proof_rules = tuple(rule for rule in prepared.plan.rules
                        if coverage_by_rule[(rule.rule_id, rule.version)].coverage_sha256 is not None)
    source_names = {name for rule in proof_rules for name in _source_types(rule)}
    evidence = dict(prepared.evidence)
    sources = {
        selection.evidence_type: _source_observation(
            reader, prepared, selection, evidence[selection.evidence_type], context, authority,
        )
        for selection in prepared.evidence_requests
        if selection.evidence_type in source_names
    }
    approvals, approval_reason = None, "APPROVAL_TIME_UNPROVEN"
    if any(rule.operator == _DISTINCT_APPROVALS for rule in proof_rules):
        approvals, approval_reason = _approval_observation(catalog, prepared, context)
    prior = {}
    for rule, outcome in zip(prepared.plan.rules, prepared.outcomes, strict=True):
        identity = rule.rule_id, rule.version
        covered = coverage_by_rule[identity]
        proven = covered.coverage_sha256 is not None
        prior[identity] = _rule_observation(
            rule, covered, anchors[covered.check_id], outcome,
            sources if proven else {}, approval_reason if proven else "APPROVAL_TIME_UNPROVEN",
            catalog_at, catalog_reason, prior,
        )
    return base | {"verify_authority_version_id": authority, "rules": list(prior.values()),
                   "sources": list(sources.values()), "approvals": approvals, "catalog": catalogue, "reason": None}
