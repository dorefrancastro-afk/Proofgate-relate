"""Prepare a read-only declarative evaluation from one native owner transaction."""

from dataclasses import dataclass, field

from proofgate.commands import CommandRejected
from proofgate_approvals.pack_ledger import ApprovalSnapshot, approval_snapshot
from proofgate_graph.context import _text
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import RevisionBinding, _revision as _validate_revision, binding_required
from proofgate_packs.catalog import CompileCatalogPlan, _resolve_catalog, _stored_pack
from proofgate_proposals.pack_actions import PackAction, _canonical_body, _require_transaction, read_action
from proofgate_proposals.pack_intake import require_action_contract
from proofgate_resolution.coordinator import _trusted_time
from proofgate_resolution.model import (
    BoundSourceResolution, ResolveBoundSource, ResolveSource, SourceAuthorityObservation, SourceResolution,
)
from proofgate_resolution.pg35_admissions import OwnerEvidenceAdmissions
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

from .declarative import (
    ApprovalTarget, CompiledPlan, PlanEvaluation, SelectedEvidence, _DISTINCT_APPROVALS, _DRIFT,
    _evidence_payload, evaluate_plan,
)


@dataclass(frozen=True)
class BoundEvidenceSource:
    """Local owner fixture selection, never a selector supplied by an action or agent."""

    evidence_type: str
    source_id: str
    pinned_version_id: str | None = None


@dataclass(frozen=True)
class EvidenceSelectionRequest:
    evidence_type: str
    request: ResolveSource | ResolveBoundSource
    parent_evidence_type: str | None = None


@dataclass(frozen=True)
class PreparedPackEvaluation:
    action: PackAction
    plan: CompiledPlan
    cut: WorkCut
    approval_snapshot: ApprovalSnapshot | None
    approval_grants: tuple[tuple[Ref, Ref], ...]
    evidence: tuple[tuple[str, SelectedEvidence], ...]
    evaluation: PlanEvaluation
    evidence_requests: tuple[EvidenceSelectionRequest, ...] = ()
    selector_links: tuple[tuple[str, str, str], ...] = ()  # child, parent, field
    predicate_calls: int | None = field(default=None, repr=False, compare=False)
    reused_rules: tuple[tuple[str, int], ...] = ()
    required_binding: RevisionBinding | None = None


def _checked_action(catalog, action):
    workspace, session = catalog._context["workspace"], catalog._context["session"]
    if type(action) is not PackAction or (action.workspace_id, action.session_id) != (workspace, session):
        raise CommandRejected("ACTION_CONTEXT_MISMATCH")
    if read_action(catalog, action.action_id, action.scope_id) != action:
        raise CommandRejected("ACTION_CONTEXT_MISMATCH")
    return _canonical_body(action)


def _action_contract(catalog, action, version, digest):
    pack = _stored_pack(catalog, {"pack_id": action.pack_id, "version": version, "digest": digest})
    return pack, require_action_contract(pack, action)


def _checked_plan(catalog, reader, action, fields, plan, cut, anchors):
    if type(plan) is not CompiledPlan:
        raise CommandRejected("CATALOG_PLAN_MISMATCH")
    command = CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, fields.get("environment"))
    if _resolve_catalog(catalog, command, cut, reader, anchors) != plan:
        raise CommandRejected("CATALOG_PLAN_MISMATCH")
    pack, origin = _action_contract(catalog, action, action.pack_version, action.pack_digest)
    if (action.pack_version, action.pack_digest) != (plan.pack_version, plan.pack_digest):
        pack, current = _action_contract(catalog, action, plan.pack_version, plan.pack_digest)
        if current != origin:
            raise CommandRejected("ACTION_SCHEMA_MISMATCH")
    return pack


# A historical manifest predates declared selectors. Scope its compatibility
# rule to its exact version bytes rather than to the evidence type's name.
_LEGACY_SELECTORS = {
    "69dee3a098ca390e8f680615e09ee569ff41b5d2df327fab5bcc20f61efa77e4": {
        "quote": {"mode": "ACTION_VERSION", "field": "quote_version_id"},
    },
}


def _selector_contracts(pack, scope):
    documents = pack.documents
    selectors = {}
    historical = _LEGACY_SELECTORS.get(pack.digest, {})
    for name, metadata in pack.manifest["evidence_types"].items():
        if scope in metadata["scopes"]:
            selection = documents[metadata["schema"]].get("selection", historical.get(name))
            if selection is not None:
                selectors[name] = selection
    return selectors


def _evidence_names(plan, selectors):
    required = {item.evidence_type for rule in plan.rules for item in rule.inputs if item.evidence_type}
    for rule in plan.rules:
        threshold = getattr(rule, "approval_threshold", None)
        if threshold is not None and threshold.evidence_type is not None:
            required.add(threshold.evidence_type)
    pending = list(required)
    while pending:
        selector = selectors.get(pending.pop())
        if selector is not None and selector["mode"] == "EVIDENCE_SOURCE":
            parent = selector["evidence_type"]
            if parent not in required:
                required.add(parent)
                pending.append(parent)
    return required


def _explicit_sources(names, selectors, sources):
    if type(sources) is not tuple:
        raise CommandRejected("INVALID_EVIDENCE_SELECTION")
    records = {}
    for source in sources:
        if type(source) is not BoundEvidenceSource or type(source.evidence_type) is not str:
            raise CommandRejected("INVALID_EVIDENCE_SELECTION")
        name = source.evidence_type
        if name not in names or name in selectors or not binding_required(name.upper()) or name in records:
            raise CommandRejected("INVALID_EVIDENCE_SELECTION")
        _text(source.source_id)
        if source.pinned_version_id is not None:
            _text(source.pinned_version_id)
        records[name] = source
    return records


def _revokes(reviewed, result, exclusion, version, scope, at):
    event = reviewed.event
    targets = (Ref("SourceVersion", version.source_version_id), Ref("Source", version.source_id))
    return (reviewed.verdict == "AUTHORIZED" and event.event_type == "REVOKE_SOURCE"
            and event.target in targets and event.target_scope in (None, scope)
            and event.effective_at <= at and event.event_id in exclusion.event_ids
            and event.event_id in result.event_ids and reviewed.authority_version_id is not None
            and reviewed.authority_version_id in result.authority_version_ids)


def _revoked_selection(reader, resolution, request, result):
    exclusions = tuple(item for item in result.exclusions if item.reason == "SOURCE_REVOKED")
    if len(exclusions) != 1:
        return SelectedEvidence(result)
    (exclusion,) = exclusions
    version = reader.version(exclusion.version_id)
    if version is None or (version.kind, version.source_id) != (request.kind, request.source_id):
        return SelectedEvidence(result)
    for reviewed in resolution.events:
        if _revokes(reviewed, result, exclusion, version, request.scope_id, resolution.at):
            return SelectedEvidence(result, version, revocation=reviewed)
    return SelectedEvidence(result)


def _resolved_selection(reader, resolution, request):
    (item,) = resolution.run(request).requirements
    result = item.resolution
    if result.status == "REVOKED":
        return _revoked_selection(reader, resolution, request, result)
    version_id = result.selected_version_id if result.status == "RESOLVED" else None
    if (isinstance(result, BoundSourceResolution) and result.reasons == (_DRIFT,)
            and len(result.observed_bindings) == 1):
        version_id = result.observed_bindings[0].version_id
    version = reader.version(version_id) if version_id is not None else None
    observations = ()
    if result.status == "RESOLVED" and version is not None:
        observations = _source_authority_observations(resolution, result)
    return SelectedEvidence(result, version, authority_observations=observations)


def _source_authority_observations(resolution, selected):
    event_ids = set(selected.event_ids)
    refs = set(selected.authority_version_ids)
    return tuple(
        SourceAuthorityObservation(
            item.event.event_id, item.event.event_type, item.event.target, item.event.recorded_sequence,
            item.authority_version_id, item.authority_content_hash,
        )
        for item in resolution.events
        if (item.event.event_id in event_ids and item.event.effective_at <= resolution.at
            and item.verdict == "AUTHORIZED" and item.authority_version_id in refs
            and item.authority_content_hash is not None)
    )


def _unknown(reason):
    return SelectedEvidence(SourceResolution(None, "UNKNOWN", reasons=(reason,)))


@dataclass
class _EvidenceSelector:
    reader: EvidenceReader
    resolution: Resolution
    plan: CompiledPlan
    fields: dict
    required: RevisionBinding | None
    selectors: dict
    explicit: dict
    origins: dict
    selected: dict = field(default_factory=dict)
    pending: set = field(default_factory=set)
    requests: dict[str, EvidenceSelectionRequest] = field(default_factory=dict)

    def resolve(self, name):
        if name in self.pending:
            raise CommandRejected("INVALID_EVIDENCE_SELECTION")
        if name not in self.selected:
            self.pending.add(name)
            try:
                self.selected[name] = self._declared(name)
            finally:
                self.pending.remove(name)
        return self.selected[name]

    def _declared(self, name):
        fixture = self.explicit.get(name)
        if fixture is not None:
            return self._source(name, fixture.source_id, fixture.pinned_version_id)
        selector = self.selectors.get(name)
        if selector is None:
            return None
        match selector["mode"]:
            case "ACTION_VERSION":
                return self._pinned(name, self.fields.get(selector["field"]))
            case "ACTION_SOURCE":
                return self._source(name, self.fields.get(selector["field"]))
            case "EVIDENCE_SOURCE":
                identity = self._linked_identity(selector)
                if identity is None:
                    return _unknown("EVIDENCE_LINK_UNPROVEN")
                return self._source(name, identity, parent=selector["evidence_type"])
            case "SCOPE_SOURCE":
                identity = selector["sources"].get(self.plan.scope_id)
                return self._scope_source(name, identity)
        raise CommandRejected("INVALID_EVIDENCE_SELECTION")

    def _linked_identity(self, selector):
        parent = selector["evidence_type"]
        selected = self.resolve(parent)
        if selected is None or selected.resolution.status != "RESOLVED":
            return None
        try:
            data, _ = _evidence_payload(self.plan, parent, self.origins[parent], self.required, selected)
            return _text(data[selector["field"]])
        except (KeyError, TypeError, ValueError):
            return None

    def _pinned(self, name, identity):
        if not isinstance(identity, str) or not identity:
            return None
        version = self.reader.version(identity)
        if version is None or version.kind != name.upper():
            return None
        return self._source(name, version.source_id, identity)

    def _scope_source(self, name, identity):
        selected = self._source(name, identity)
        version = selected.version if selected is not None else None
        if version is not None and version.scope_id != self.plan.scope_id:
            return _unknown("EVIDENCE_SCOPE_UNPROVEN")
        return selected

    def _source(self, name, identity, pinned=None, *, parent=None):
        if not isinstance(identity, str) or not identity:
            return None
        kind, scope = name.upper(), self.plan.scope_id
        if binding_required(kind):
            if self.required is None:
                return _unknown("EVIDENCE_BINDING_REQUIRED")
            request = ResolveBoundSource(identity, scope, kind, self.required, pinned)
        else:
            request = ResolveSource(identity, scope, kind, pinned)
        self.requests[name] = EvidenceSelectionRequest(name, request, parent)
        return _resolved_selection(self.reader, self.resolution, request)


def _select_evidence(reader, resolution, fields, plan, pack, sources, required, *, requests=None, selector_links=None):
    selectors = _selector_contracts(pack, plan.scope_id)
    names = _evidence_names(plan, selectors)
    explicit = _explicit_sources(names, selectors, sources)
    builder = _EvidenceSelector(reader, resolution, plan, fields, required, selectors, explicit, dict(plan.evidence_origins))
    for name in sorted(names):
        builder.resolve(name)
    if requests is not None:
        requests.extend(builder.requests[name] for name in sorted(builder.requests))
    if selector_links is not None:
        selector_links.extend(
            (name, selectors[name]["evidence_type"], selectors[name]["field"])
            for name in sorted(names)
            if name in selectors and selectors[name]["mode"] == "EVIDENCE_SOURCE"
        )
    return {name: selected for name, selected in builder.selected.items() if selected is not None}


def _native_approvals(catalog, reader, action, plan, cut, anchors):
    if not any(rule.operator == _DISTINCT_APPROVALS for rule in plan.rules):
        return None, ()
    view = approval_snapshot(catalog, reader, action, cut.effective_at, cut.recorded_sequence, anchors)
    grants = []
    for witness in view.witnesses:
        row = reader.history.require(witness.approval_ref)
        grant = Ref("SourceVersion", _text(row["authority_version_id"]))
        if grant not in witness.authority_refs:
            raise CommandRejected("INTEGRITY_ERROR")
        grants.append((witness.approval_ref, grant))
    return view, tuple(grants)


def prepare_pack_evaluation(catalog, action: PackAction, plan: CompiledPlan, cut: WorkCut, anchors, *,
                            sources: tuple[BoundEvidenceSource, ...] = (),
                            required_binding: RevisionBinding | None = None,
                            owner_admissions: OwnerEvidenceAdmissions | None = None,
                            _check_cache=None, _reader=None) -> PreparedPackEvaluation:
    """Evaluate proven facts for the current native cut without recording a decision."""
    _require_transaction(catalog)
    reader = EvidenceReader(catalog._store) if _reader is None else _reader
    if reader.store is not catalog._store:
        raise CommandRejected("EVALUATION_SNAPSHOT_MISMATCH")
    if type(cut) is not WorkCut or type(cut.recorded_sequence) is not int or cut.recorded_sequence != reader.cutoff():
        raise CommandRejected("STALE_EVALUATION_CUT")
    _trusted_time(lambda: cut.effective_at)
    if required_binding is not None:
        _validate_revision(required_binding)
    fields = _checked_action(catalog, action)
    if owner_admissions is not None and (
        type(owner_admissions) is not OwnerEvidenceAdmissions or required_binding is None or sources
        or (owner_admissions.workspace_id, owner_admissions.session_id, owner_admissions.scope_id)
        != (action.workspace_id, action.session_id, action.scope_id)
    ):
        raise CommandRejected("VERIFY_EVIDENCE_TARGET_MISMATCH")
    pack = _checked_plan(catalog, reader, action, fields, plan, cut, anchors)
    resolution = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=True,
                            owner_admissions=owner_admissions)
    requests, selector_links = [], []
    evidence = _select_evidence(reader, resolution, fields, plan, pack, sources, required_binding,
                                requests=requests, selector_links=selector_links)
    snapshot, grants = _native_approvals(catalog, reader, action, plan, cut, anchors)
    target = ApprovalTarget(action.action_id, action.revision_id, action.action_revision, action.payload_hash)
    predicate_calls = 0
    reused = []
    cached = None if _check_cache is None else _check_cache(evidence, snapshot, grants, requests, selector_links)

    def record_predicate_call():
        nonlocal predicate_calls
        predicate_calls += 1

    result = evaluate_plan(plan, fields, evidence, session_id=action.session_id, required_binding=required_binding,
                           approval_snapshot=snapshot, approval_target=target, on_predicate_call=record_predicate_call,
                           _verified_checks=cached, _on_reuse=reused.append)
    return PreparedPackEvaluation(action, plan, cut, snapshot, grants, tuple(sorted(evidence.items())), result,
                                  tuple(requests), tuple(selector_links), predicate_calls=predicate_calls,
                                  reused_rules=tuple(reused), required_binding=required_binding)
