"""Select scoped evidence inside one PG-05 worker read transaction."""
from dataclasses import replace

from proofgate_graph.source_binding import RevisionBinding, binding_required

from .authority import read_authority_data, review_events, select_scope
from .model import (
    ResolveAuthority, ResolveBoundSource, ResolveRequirements, ResolveSource,
    ResolvedRequirement, ResolutionBundle, SourceResolution,
)
from .pg35_admissions import OwnerEvidenceAdmissions
from .sources import select_source
from .storage import document, nonempty


def _identities(items):
    return tuple(sorted(set(items)))


def _scope_bundle(scope, outcomes):
    coverage = "COMPLETE" if all(row.resolution.status not in {"MISSING", "UNKNOWN"} for row in outcomes) else "UNKNOWN"
    return ResolutionBundle(
        None, None, coverage, scope.revision.scope_revision_id, tuple(outcomes), scope.reasons, scope.event_ids
    )


def _summary_status(outcomes, applicable):
    statuses = {item.status for item in outcomes}
    if "UNKNOWN" in statuses:
        return "UNKNOWN"
    if len(applicable) > 1 or "CONFLICT" in statuses:
        return "CONFLICT"
    if applicable:
        return "RESOLVED"
    return next((value for value in ("REVOKED", "EXPIRED", "UNAUTHORIZED") if value in statuses), "MISSING")


def _combine(source_ids, outcomes):
    if len(outcomes) == 1:
        return outcomes[0]
    applicable = tuple(result.selected_version_id for result in outcomes if result.status == "RESOLVED")
    status = _summary_status(outcomes, applicable)
    reasons = _identities(reason for item in outcomes for reason in item.reasons)
    if status == "CONFLICT":
        reasons = _identities((*reasons, "SOURCE_CONFLICT"))
    return SourceResolution(
        None, status, applicable[0] if status == "RESOLVED" else None,
        _identities(identity for item in outcomes for identity in item.candidate_ids),
        tuple(sorted((entry for item in outcomes for entry in item.exclusions), key=lambda row: row.version_id)),
        _identities(identity for item in outcomes for identity in item.event_ids),
        _identities(identity for item in outcomes for identity in item.authority_version_ids),
        reasons, source_ids,
    )


class Resolution:
    def __init__(self, reader, at, cutoff, anchors, *, historical,
                 owner_admissions: OwnerEvidenceAdmissions | None = None):
        self.reader = reader
        self.at = at
        self.cutoff = cutoff
        self.owner_admissions = owner_admissions
        events = reader.events(cutoff)
        authority_ids = {anchor.version_id for anchor in anchors}
        authority_ids.update(
            identity for event in events if isinstance(identity := event.details.get("authority_version_id"), str)
        )
        target_ids = {event.target.id for event in events if event.target.label == "SourceVersion"}
        authorities = self._authority_versions(authority_ids, target_ids)
        self.events = review_events(events, authorities, anchors)
        self.known_scopes = {event.target.id for event in events if event.target.label == "ScopeRegistry"}
        self.known_scopes.update(
            identity for event in events if isinstance(identity := event.details.get("scope_revision_id"), str)
        )
        self.known_versions = {
            event.target.id for event in events
            if event.target.label == "SourceVersion" and event.event_type == "PUBLISH_SOURCE"
        } if historical else None

    def _authority_versions(self, witnesses, event_targets):
        rows = {}
        for identity in witnesses | event_targets:
            version = self.reader.version(identity)
            if version is not None and version.kind == "AUTHORITY":
                rows[identity] = version
        return rows

    def _source(self, source_id, scope_id, kind, pinned=None, *, required_binding=None):
        versions = self.reader.versions({"source_id": nonempty(source_id)}, self.known_versions)
        return select_source(
            source_id, scope_id, kind, versions, self.events, self.at,
            pinned_version_id=pinned, required_binding=required_binding,
            owner_admissions=self.owner_admissions, cutoff=self.cutoff,
        )

    def _bound_source(self, command):
        nonempty(command.scope_id)
        if not binding_required(command.kind) or type(command.required_binding) is not RevisionBinding:
            raise ValueError("An exact typed binding and reserved evidence kind are required")
        return self._source(
            command.source_id, command.scope_id, command.kind, command.pinned_version_id,
            required_binding=command.required_binding,
        )

    def _quoted(self, proposed, scope_id):
        identity = proposed["quote_version_id"]
        version = self.reader.version(identity)
        if version is None:
            return SourceResolution(identity, "MISSING", reasons=("EVIDENCE_MISSING",))
        return self._source(version.source_id, scope_id, "QUOTE", identity)

    def _certificate(self, proposed, scope_id):
        supplier = self._source(proposed["supplier_id"], scope_id, "SUPPLIER")
        if supplier.status != "RESOLVED":
            return SourceResolution(None, "MISSING", reasons=("SUPPLIER_NOT_RESOLVED",))
        supplier_evidence = self.reader.version(supplier.selected_version_id)
        certificate = document(supplier_evidence.raw_content).get("certificate_source_id")
        if certificate is None:
            return SourceResolution(None, "MISSING", reasons=("EVIDENCE_MISSING",))
        return self._source(nonempty(certificate), scope_id, "CERTIFICATE")

    def _resolve_rule(self, rule, proposed, scope_id):
        match rule.binding:
            case "SOURCE":
                source_ids = (rule.source_id, *rule.alternative_source_ids)
                outcomes = [self._source(identity, scope_id, rule.kind) for identity in source_ids]
                return _combine(source_ids, outcomes)
            case "QUOTE":
                return self._quoted(proposed, scope_id)
            case "SUPPLIER":
                return self._source(proposed["supplier_id"], scope_id, "SUPPLIER")
            case "CERTIFICATE":
                return self._certificate(proposed, scope_id)
        raise ValueError("Invalid dynamic requirement")

    def requirements(self, command):
        proposal = self.reader.action(command)
        scope = select_scope(command.scope_id, self.reader.scopes(command.scope_id, self.known_scopes), self.events, self.at)
        if scope.revision is None:
            return ResolutionBundle(None, None, "UNKNOWN", reasons=scope.reasons, scope_event_ids=scope.event_ids)
        outcomes = [
            ResolvedRequirement(rule.rule_id, self._resolve_rule(rule, proposal, command.scope_id))
            for rule in scope.revision.requirements
        ]
        return _scope_bundle(scope, outcomes)

    def authority(self, command):
        result = self._source(command.source_id, command.scope_id, "AUTHORITY")
        if result.status != "RESOLVED":
            return result
        version = self.reader.version(result.selected_version_id)
        authority = read_authority_data(version.raw_content)
        if nonempty(command.actor_id) != authority.actor_id or nonempty(command.operation) not in authority.operations:
            return replace(result, status="UNAUTHORIZED", selected_version_id=None, reasons=("AUTHORITY_MISMATCH",))
        return result

    def run(self, command):
        match command:
            case ResolveRequirements():
                return self.requirements(command)
            case ResolveSource():
                result = self._source(command.source_id, command.scope_id, command.kind, command.pinned_version_id)
                rule = "source"
            case ResolveBoundSource():
                result = self._bound_source(command)
                rule = "source"
            case ResolveAuthority():
                result = self.authority(command)
                rule = "authority"
            case _:
                raise ValueError("Invalid resolution command")
        coverage = "UNKNOWN" if result.status in {"MISSING", "UNKNOWN"} else "COMPLETE"
        return ResolutionBundle(None, None, coverage, requirements=(ResolvedRequirement(rule, result),))
