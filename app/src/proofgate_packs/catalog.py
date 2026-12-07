"""Publish and discover pack versions on the native v2 owner."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from types import MappingProxyType
from typing import TYPE_CHECKING

from proofgate.api_protocol import TrustedContext
from proofgate_approvals.pack_ledger import ApprovePackAction, ReadPackApprovals, RevokePackApproval
from proofgate.commands import CommandRejected
from proofgate.coordinator import Coordinator, CoordinatorConfig, Lifecycle
from proofgate.value_formats import hex_digest
from proofgate_evaluation.coordinator import _grant
from proofgate_graph.source_binding import RevisionBinding, _revision, _text
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import CatalogRef, VersionedStore
from proofgate_proposals.pack_intake import (
    ActivePackExpectation, ProposePackAction, ReplacePackAction, prepare_pack_action, require_action_contract,
)
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.pg35_admissions import OwnerEvidenceAdmissions
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .manifest import PackValidationError, ValidatedPack, validate_pack, validate_publication
from .selection import select_rules

if TYPE_CHECKING:
    from proofgate_execution.demo_release import DemoPermit


_PUBLISH = "PUBLISH_PACK"
_DISCOVER = "DISCOVER_PACKS"
_RESOLVE = "RESOLVE_CATALOG"


@dataclass(frozen=True)
class ActivatePack:
    pack: ValidatedPack
    scope_id: str
    expected_active_version: int | None
    effective_at: datetime | None = None


@dataclass(frozen=True)
class DiscoverPacks:
    scope_id: str


@dataclass(frozen=True)
class ReadPackDecision:
    action_id: str
    scope_id: str


@dataclass(frozen=True)
class ReadPublicationImpact:
    change_id: str
    scope_id: str


@dataclass(frozen=True)
class ResolveCatalog:
    pack_id: str
    scope_id: str
    action_type: str
    environment: str | None = None
    knowledge_cutoff_sequence: int | None = None


@dataclass(frozen=True)
class CompileCatalogPlan(ResolveCatalog):
    pass


@dataclass(frozen=True)
class VerifyPackAction:
    action_id: str
    action_revision: int
    payload_hash: str
    scope_id: str


_OPERATIONS = {
    ActivatePack: _PUBLISH, DiscoverPacks: _DISCOVER, ReadPackDecision: "READ_DECISION",
    ReadPublicationImpact: "READ_IMPACT", ResolveCatalog: _RESOLVE,
    CompileCatalogPlan: "COMPILE_POLICY",
    ProposePackAction: "PROPOSE", ReplacePackAction: "REPLACE",
    ApprovePackAction: "APPROVE", RevokePackApproval: "REVOKE_APPROVAL",
    ReadPackApprovals: "READ_PACK_APPROVALS", VerifyPackAction: "VERIFY",
}


@dataclass(frozen=True)
class VerifyEvidenceTarget:
    """Owner-held revision expectation for one immutable action."""

    workspace_id: str
    session_id: str
    scope_id: str
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    binding: RevisionBinding


@dataclass(frozen=True)
class CatalogSettings:
    config: CoordinatorConfig
    clock: object
    authority_sources: dict
    anchors: tuple
    owner_admissions: OwnerEvidenceAdmissions | None = field(default=None, repr=False)
    verify_evidence_targets: tuple[VerifyEvidenceTarget, ...] = field(default=(), repr=False)
    demo_release: "DemoPermit | None" = field(default=None, repr=False)


@dataclass(frozen=True)
class _Admitted:
    command: (
        ActivatePack | DiscoverPacks | ResolveCatalog | ProposePackAction | ReplacePackAction
        | ApprovePackAction | RevokePackApproval | ReadPackApprovals | VerifyPackAction
    )
    context: TrustedContext


def _stamp(instant):
    if not isinstance(instant, datetime) or instant.utcoffset() is None:
        raise CommandRejected("INVALID_EFFECTIVE_AT")
    return instant.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _pack_reference(pack_id, version):
    return CatalogRef("DomainPackVersion", pack_id, version)


def _rule_reference(pack_id, rule_id, version):
    return CatalogRef("RuleVersion", f"{pack_id}:{rule_id}", version)


def _envelope(pack):
    return {"manifest": pack.manifest_bytes.decode("utf-8"),
            "files": {name: value.decode("utf-8") for name, value in pack.files}}


def _validate(manifest, files):
    try:
        return validate_pack(manifest, files)
    except PackValidationError as error:
        raise CommandRejected(error.code) from error


def _stored_pack(catalog, row):
    record = catalog.get(_pack_reference(row["pack_id"], row["version"]))
    if record is None:
        raise CommandRejected("CATALOG_INTEGRITY")
    document = record.document
    try:
        pack = _validate(document["manifest"].encode("utf-8"),
                         {name: raw.encode("utf-8") for name, raw in document["files"].items()})
    except (CommandRejected, KeyError, AttributeError, TypeError, UnicodeError):
        return None
    if (pack.pack_id, pack.version, pack.digest) != (row["pack_id"], row["version"], row["digest"]):
        raise CommandRejected("CATALOG_INTEGRITY")
    rules = tuple(_rule_records(pack))
    if record.references != tuple(sorted(ref for ref, _, _ in rules)):
        raise CommandRejected("CATALOG_INTEGRITY")
    for ref, content, dependencies in rules:
        saved = catalog.get(ref)
        if saved is None or saved.document != content or saved.references != tuple(sorted(dependencies)):
            raise CommandRejected("CATALOG_INTEGRITY")
    return pack


def _event_identity(workspace, session, scope, pack, version):
    fields = [workspace, session, scope, pack, version]
    return sha256(json.dumps(fields, separators=(",", ":")).encode("utf-8")).hexdigest()


def _recorded_authority(row, reader, anchors):
    try:
        references = json.loads(row["authority_version_ids"])
        sequence = row["recorded_sequence"]
        recorded_at = utc_time(row["recorded_at"])
        source = row["authority_source_id"]
        if (type(sequence) is not int or sequence < 1 or not isinstance(references, list)
                or recorded_at > utc_time(row["effective_at"])):
            raise ValueError("Invalid recorded catalog authority")
        expected = _grant(reader, source, row["actor_id"], _PUBLISH, row["scope_id"],
                          recorded_at, sequence - 1, anchors)
        if tuple(references) != expected:
            raise ValueError("Catalog authority does not match the historical cut")
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("CATALOG_AUTHORITY_UNVERIFIED") from error


def _events(catalog, scope_id, cutoff, reader, anchors):
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,event_type:'PUBLISH_PACK',scope_id:$scope}) "
        "WHERE e.recorded_sequence <= $cutoff "
        "OPTIONAL MATCH (e)-[:TARGETS]->(v) "
        "RETURN properties(e) AS event, labels(v) AS labels, properties(v) AS version "
        "ORDER BY e.recorded_sequence",
        scope=scope_id, cutoff=cutoff,
    )
    streams = {}
    for item in rows:
        row, target = item["event"], item["version"]
        ref = _pack_reference(row["pack_id"], row["version"])
        if (item["labels"] != [ref.label] or not target
                or (target.get("workspace_id"), target.get("session_id"), target.get("version_id")) != (
                    catalog._context["workspace"], catalog._context["session"], ref.identity)):
            raise CommandRejected("CATALOG_INTEGRITY")
        expected_id = _event_identity(catalog._context["workspace"], catalog._context["session"],
                                      scope_id, row["pack_id"], row["version"])
        if row.get("event_id") != expected_id:
            raise CommandRejected("CATALOG_INTEGRITY")
        _recorded_authority(row, reader, anchors)
        history = streams.setdefault(ref.logical_id, [])
        if history and (row["version"] <= history[-1]["version"]
                        or utc_time(row["effective_at"]) <= utc_time(history[-1]["effective_at"])):
            raise CommandRejected("CATALOG_INTEGRITY")
        if row.get("previous_version") != (history[-1]["version"] if history else None):
            raise CommandRejected("CATALOG_INTEGRITY")
        history.append(row)
    return streams


def _action_types(pack, scope_id):
    return tuple(sorted(name for name, fields in pack.manifest["action_types"].items()
                        if scope_id in fields["scopes"]))


def _public(row, pack, now):
    active = utc_time(row["effective_at"]) <= now
    status = "ACTIVE" if active else "SCHEDULED"
    return {**{key: row[key] for key in ("pack_id", "version", "digest", "scope_id", "effective_at",
                                        "recorded_sequence", "event_id")},
            "authority_version_ids": tuple(json.loads(row["authority_version_ids"])),
            "action_types": _action_types(pack, row["scope_id"]) if active and pack else (),
            "status": status if pack is not None else "REVIEW_REQUIRED"}


def _rule_records(pack):
    paths = pack.manifest["rules"]
    documents = pack.documents
    rules = {(documents[path]["rule_id"], documents[path]["version"]): documents[path] for path in paths}
    for rule_id, version in pack.rule_order:
        rule = rules[rule_id, version]
        ref = _rule_reference(pack.pack_id, rule_id, version)
        dependencies = tuple(_rule_reference(pack.pack_id, item["id"], item["version"])
                             for item in rule["requires"])
        yield ref, rule, dependencies


def _put_pack(catalog, pack):
    references = []
    for ref, rule, dependencies in _rule_records(pack):
        catalog.put(ref, rule, dependencies)
        references.append(ref)
    return catalog.put(_pack_reference(pack.pack_id, pack.version), _envelope(pack), tuple(references))


def _record_activation(catalog, row):
    ref = _pack_reference(row["pack_id"], row["version"])
    result = catalog._execute(
        "MATCH (p:DomainPackVersion {workspace_id:$workspace,session_id:$session,version_id:$target}) "
        "CREATE (e:ChangeEvent) SET e += $row CREATE (e)-[:TARGETS]->(p) RETURN e.event_id AS event_id",
        target=ref.identity, row=row,
    )
    if result != [{"event_id": row["event_id"]}]:
        raise CommandRejected("CATALOG_INTEGRITY")


def _activation(catalog, command, actor, source, authority, cut, reader, anchors):
    if type(command.pack) is not ValidatedPack:
        raise CommandRejected("INVALID_PACK")
    pack = _validate(command.pack.manifest_bytes, dict(command.pack.files))
    if command.scope_id not in pack.scopes:
        raise CommandRejected("REFERENCE_MISSING")
    expected = command.expected_active_version
    if expected is not None and (type(expected) is not int or not 1 <= expected < 2**63):
        raise CommandRejected("INVALID_CATALOG_VERSION")
    proposed = _stamp(command.effective_at) if command.effective_at is not None else None
    stream = _events(catalog, command.scope_id, cut.recorded_sequence, reader, anchors).get(pack.pack_id, ())
    if not _publication_links_agree(catalog, command.scope_id, cut.recorded_sequence, {pack.pack_id: stream},
                                    pack_id=pack.pack_id):
        raise CommandRejected("CATALOG_INTEGRITY")
    for event in stream:
        if event["version"] == pack.version:
            if ((event["digest"], event.get("previous_version"), event["actor_id"]) == (pack.digest, expected, actor)
                    and (proposed is None or utc_time(proposed) == utc_time(event["effective_at"]))):
                return _public(event, _stored_pack(catalog, event), cut.effective_at)
            raise CommandRejected("VERSION_CONFLICT")
    latest = stream[-1] if stream else None
    if expected != (latest["version"] if latest else None) or latest and pack.version <= latest["version"]:
        raise CommandRejected("VERSION_CONFLICT")
    effective = proposed or _stamp(cut.effective_at)
    if utc_time(effective) < cut.effective_at or latest and utc_time(effective) <= utc_time(latest["effective_at"]):
        raise CommandRejected("CATALOG_EFFECTIVE_CONFLICT")
    try:
        validate_publication(pack)
    except PackValidationError as error:
        raise CommandRejected(error.code) from error
    _put_pack(catalog, pack)
    workspace, session = catalog._context["workspace"], catalog._context["session"]
    row = {"event_id": _event_identity(workspace, session, command.scope_id, pack.pack_id, pack.version),
           "workspace_id": workspace, "session_id": session, "event_type": _PUBLISH,
           "scope_id": command.scope_id, "pack_id": pack.pack_id, "version": pack.version, "digest": pack.digest,
           "actor_id": actor, "recorded_at": _stamp(cut.effective_at), "effective_at": effective,
           "recorded_sequence": cut.recorded_sequence + 1, "authority_source_id": source,
           "authority_version_ids": json.dumps(authority)}
    if expected is not None:
        row["previous_version"] = expected
    _record_activation(catalog, row)
    return _public(row, pack, cut.effective_at)


def _active(events, effective_at):
    return next((row for row in reversed(events) if utc_time(row["effective_at"]) <= effective_at), None)


def _publication_links_agree(catalog, scope_id, cutoff, streams, *, pack_id=None):
    # Start from stored pack versions. An event with conflicting scope metadata
    # can be absent from the forward streams even when its TARGETS edge survives.
    pack_match, parameters = ("", {}) if pack_id is None else (",logical_id:$pack", {"pack": pack_id})
    links = catalog._execute(
        f"MATCH (p:DomainPackVersion {{workspace_id:$workspace,session_id:$session{pack_match}}})"
        "<-[:TARGETS]-(e:ChangeEvent) "
        "WHERE e.recorded_sequence IS NULL OR e.recorded_sequence <= $cutoff "
        "RETURN properties(e) AS event, p.logical_id AS target_pack, "
        "p.version AS target_version, p.version_id AS target_id",
        cutoff=cutoff, **parameters,
    )
    workspace, session = catalog._context["workspace"], catalog._context["session"]
    expected = {
        row["event_id"]: (row["recorded_sequence"], pack, row["version"],
                          _pack_reference(pack, row["version"]).identity)
        for pack, events in streams.items() for row in events
    }
    for link in links:
        row = link["event"]
        pack, version = link["target_pack"], link["target_version"]
        identity = _event_identity(workspace, session, scope_id, pack, version)
        declared_scope, event_id = row.get("scope_id"), row.get("event_id")
        if declared_scope != scope_id and event_id != identity:
            continue
        sequence = row.get("recorded_sequence")
        observed = (sequence, pack, version, link["target_id"])
        if (type(sequence) is not int or type(version) is not int or event_id != identity
                or (row.get("workspace_id"), row.get("session_id"), declared_scope, row.get("event_type"))
                != (workspace, session, scope_id, _PUBLISH)
                or expected.pop(event_id, None) != observed):
            return False
    return not expected


def _discover(catalog, scope_id, cut, reader, anchors):
    streams = _events(catalog, scope_id, cut.recorded_sequence, reader, anchors)
    if not _publication_links_agree(catalog, scope_id, cut.recorded_sequence, streams):
        raise CommandRejected("CATALOG_INTEGRITY")
    output = []
    for _, events in sorted(streams.items()):
        current = _active(events, cut.effective_at)
        if current is not None:
            output.append(_public(current, _stored_pack(catalog, current), cut.effective_at))
    return tuple(output)


def _selection(pack, command):
    return select_rules(pack, action_type=command.action_type, scope_id=command.scope_id,
                        environment=command.environment)


def _resolve_catalog(catalog, command, cut, reader, anchors):
    if not isinstance(command.action_type, str) or not command.action_type.strip():
        raise CommandRejected("INVALID_ACTION_TYPE")
    _pack_reference(command.pack_id, 1)
    cutoff = command.knowledge_cutoff_sequence
    if cutoff is None:
        cutoff = cut.recorded_sequence
    if type(cutoff) is not int or not 0 <= cutoff <= cut.recorded_sequence:
        raise CommandRejected("INVALID_KNOWLEDGE_CUTOFF")
    streams = _events(catalog, command.scope_id, cutoff, reader, anchors)
    history = streams.get(command.pack_id, ())
    current = pack = None
    applicable = rejected = ()
    if not _publication_links_agree(catalog, command.scope_id, cutoff, {command.pack_id: history},
                                    pack_id=command.pack_id):
        reasons = ("CATALOG_INTEGRITY",)
    else:
        current = _active(history, cut.effective_at)
        pack = _stored_pack(catalog, current) if current is not None else None
        if pack is None:
            reasons = ("CATALOG_NOT_ACTIVE",) if current is None else ("CATALOG_INCOMPATIBLE",)
        else:
            applicable, rejected, reasons = _selection(pack, command)
    selection = {
        "status": "UNKNOWN" if reasons else "RESOLVED",
        "scope_id": command.scope_id,
        "scope_revision": current["event_id"] if current is not None else None,
        "pack_id": command.pack_id,
        "pack_version": current["version"] if current is not None else None,
        "pack_digest": current["digest"] if current is not None else None,
        "effective_at": _stamp(cut.effective_at), "knowledge_cutoff_sequence": cutoff,
        "applicable_rule_versions": applicable, "rejected_selectors": rejected, "reasons": reasons,
    }
    if type(command) is not CompileCatalogPlan:
        return selection
    if reasons:
        raise CommandRejected(reasons[0])
    from proofgate_evaluation.declarative import PlanCompilationError, compile_plan

    selection["workspace_id"] = catalog._context["workspace"]
    selection["session_id"] = catalog._context["session"]
    try:
        return compile_plan(pack, selection, action_type=command.action_type, environment=command.environment)
    except PlanCompilationError as error:
        raise CommandRejected(error.code) from error


def _replacement_schema(catalog, action, pack, active, history, cut):
    original = next((row for row in history if row["version"] == action.pack_version), None)
    if original is None or utc_time(original["effective_at"]) > cut.effective_at:
        raise CommandRejected("REFERENCE_MISSING")
    if (original["pack_id"], original["scope_id"], original["digest"]) != (
        action.pack_id, action.scope_id, action.pack_digest,
    ):
        raise CommandRejected("CATALOG_INTEGRITY")
    previous = pack if original is active else _stored_pack(catalog, original)
    contract = require_action_contract(previous, action)
    if original is not active and contract != require_action_contract(pack, action):
        raise CommandRejected("ACTION_SCHEMA_MISMATCH")
    schema, _ = contract
    return schema


def _require_expected_pack(expectation, pack, publication_id):
    if (type(expectation) is not ActivePackExpectation or type(expectation.version) is not int
            or type(expectation.digest) is not str or type(expectation.publication_id) is not str):
        raise CommandRejected("INVALID_COMMAND")
    if (expectation.version, expectation.digest, expectation.publication_id) != (
        pack.version, pack.digest, publication_id,
    ):
        raise CommandRejected("VERSION_CONFLICT")


def _intake(catalog, command, actor, request_id, cut, reader, anchors):
    from proofgate_proposals.pack_actions import create_action, read_action, replace_action

    current = None
    if type(command) is ReplacePackAction:
        current = read_action(catalog, command.action_id, command.scope_id)
        pack_id, action_type = current.pack_id, current.action_type
    else:
        pack_id, action_type = command.pack_id, command.action_type
    _pack_reference(pack_id, 1)
    streams = _events(catalog, command.scope_id, cut.recorded_sequence, reader, anchors)
    history = streams.get(pack_id, ())
    if not _publication_links_agree(catalog, command.scope_id, cut.recorded_sequence, {pack_id: history},
                                    pack_id=pack_id):
        raise CommandRejected("CATALOG_INTEGRITY")
    version = _active(history, cut.effective_at)
    if version is None:
        raise CommandRejected("CATALOG_NOT_ACTIVE")
    pack = _stored_pack(catalog, version)
    if pack is None:
        raise CommandRejected("CATALOG_INCOMPATIBLE")
    if type(command) is ProposePackAction and command.catalog_expectation is not None:
        _require_expected_pack(command.catalog_expectation, pack, version["event_id"])
    schema = _replacement_schema(catalog, current, pack, version, history, cut) if current is not None else None
    resolution = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=False)
    proposal = prepare_pack_action(pack, action_type=action_type, scope_id=command.scope_id,
                                   payload=command.payload, reader=reader, resolution=resolution)
    if current is None:
        return create_action(catalog, proposal, request_id, actor, cut=cut)
    before = json.loads(current.canonical_payload)["payload"]
    after = json.loads(proposal.canonical_payload)["payload"]
    if any(name not in before or before[name] != after[name] for name in schema["resource_key"]):
        raise CommandRejected("VERSION_CONFLICT")
    material_fields = tuple(schema["material_fields"])
    return replace_action(catalog, proposal, command.action_id, command.expected_revision,
                          command.expected_hash, request_id, actor, material_fields, cut=cut)


def _verify_identity(action):
    return (action.workspace_id, action.session_id, action.scope_id, action.action_id,
            action.revision_id, action.action_revision, action.payload_hash)


def _verify_targets(settings):
    targets = settings.verify_evidence_targets
    if type(targets) is not tuple:
        raise ValueError("Expected immutable VERIFY evidence targets")
    by_action = {}
    for target in targets:
        if type(target) is not VerifyEvidenceTarget:
            raise ValueError("Expected an owner-held VERIFY evidence target")
        hex_digest(target.workspace_id, 32)
        hex_digest(target.payload_hash, 64)
        for value in (target.session_id, target.scope_id, target.action_id, target.revision_id):
            _text(value)
        if type(target.action_revision) is not int or not 1 <= target.action_revision < 2**63:
            raise ValueError("Invalid VERIFY action revision")
        _revision(target.binding)
        identity = _verify_identity(target)
        if identity in by_action:
            raise ValueError("Duplicate VERIFY evidence target")
        by_action[identity] = target.binding
    return MappingProxyType(by_action)


def _verify_binding(action, body, owner_admissions, targets):
    from proofgate_evaluation.declarative import _matches_revision

    if owner_admissions is None or (action.workspace_id, action.session_id, action.scope_id) != (
        owner_admissions.workspace_id, owner_admissions.session_id, owner_admissions.scope_id,
    ):
        return None
    binding = targets.get(_verify_identity(action))
    if binding is not None and not _matches_revision(body, binding):
        raise CommandRejected("VERIFY_EVIDENCE_TARGET_MISMATCH")
    return binding


def _verify(catalog, command, actor, authority, request_id, cut, reader, anchors, *,
            authority_source, owner_admissions, verify_evidence_targets):
    from proofgate_approvals.pack_authority import bound_action
    from proofgate_evaluation.pack_decisions import persist_prepared_verify
    from proofgate_evaluation.pack_preparation import prepare_pack_evaluation
    from proofgate_evaluation.pack_temporal_evidence import VerifyTemporalContext
    from proofgate_proposals.operations import _identity, _require_open_action
    from proofgate_proposals.pack_actions import _canonical_body

    action = bound_action(catalog, command)
    _require_open_action(reader.history, {"action_id": action.action_id, "state": action.state})
    body = _canonical_body(action)
    binding = _verify_binding(action, body, owner_admissions, verify_evidence_targets)
    request = CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, body.get("environment"))
    plan = _resolve_catalog(catalog, request, cut, reader, anchors)
    prepared = prepare_pack_evaluation(
        catalog, action, plan, cut, anchors, required_binding=binding,
        owner_admissions=owner_admissions if binding is not None else None,
    )
    decision_id = _identity("pack-decision", action.session_id, action.workspace_id, request_id)
    temporal = VerifyTemporalContext(ResolveAuthority(authority_source, actor, "VERIFY", command.scope_id), anchors)
    return persist_prepared_verify(catalog, prepared, decision_id, principal_id=actor, authority_ids=authority,
                                   temporal_context=temporal)


class CatalogCoordinator(Coordinator):
    """Admission uses the trusted local application context, not a pack assertion."""

    def __init__(self, settings, store_factory):
        super().__init__(settings.config, store_factory)
        self._clock = settings.clock
        self._authority_sources = MappingProxyType(dict(settings.authority_sources))
        self._anchors = tuple(settings.anchors)
        if settings.owner_admissions is not None and type(settings.owner_admissions) is not OwnerEvidenceAdmissions:
            raise ValueError("Expected owner-held evidence admissions")
        self._owner_admissions = settings.owner_admissions
        self._verify_evidence_targets = _verify_targets(settings)
        self._demo_release = settings.demo_release
        if self._demo_release is not None:
            from proofgate_execution.demo_release import DemoPermit

            if (type(self._demo_release) is not DemoPermit or store_factory is not VersionedStore
                    or settings.config.data_dir != self._demo_release.root.path
                    or settings.owner_admissions is not None or self._verify_evidence_targets):
                raise ValueError("Invalid demo-only owner configuration")
            self._demo_release._disk()

    @classmethod
    def start(cls, settings, *, store_factory=VersionedStore):
        return super().start(settings, store_factory=store_factory)

    def submit(self, command, context):
        return super().submit(replace(command, payload=_Admitted(command.payload, context)), context)

    def _operation(self, work):
        operation = _OPERATIONS.get(type(work))
        if operation is not None or self._demo_release is None:
            return operation
        from proofgate_execution.pack_writer import ExecutePackAction, RecoverPackExecution

        if type(work) in (ExecutePackAction, RecoverPackExecution):
            return "EXECUTE"
        return None

    def _admission_error(self, envelope, context):
        work = envelope.payload.command
        operation = self._operation(work)
        if type(context) is not TrustedContext or operation is None:
            return "UNAUTHORIZED"
        if self._state is not Lifecycle.READY:
            return "NOT_READY"
        session = self._session
        if (envelope.session_id != session.session_id
                or (context.workspace_id, context.session_id) != (session.workspace_id, session.session_id)):
            return "SESSION_MISMATCH"
        if (context.operation != operation or type(context.scopes) is not frozenset
                or not isinstance(work.scope_id, str) or not work.scope_id or work.scope_id not in context.scopes):
            return "UNAUTHORIZED"
        demo = self._demo_release
        if demo is not None:
            from proofgate_execution.demo_release import OPERATOR, SCOPE

            if context.principal_id != OPERATOR:
                return "UNAUTHORIZED"
            if operation == "EXECUTE":
                if work.scope_id != SCOPE or all(work.action_id != action[0] for action in demo.actions):
                    return "UNAUTHORIZED"
            elif (type(work) not in (VerifyPackAction, ReadPackDecision)
                  or (work.action_id, work.scope_id) not in demo.read_actions):
                return "UNAUTHORIZED"
        # Request bookkeeping belongs to the admitted workspace and scope.
        return super()._admission_error(envelope, context)

    def _dispatch_demo(self, runtime, catalog, envelope, command, context):
        from proofgate_execution.demo_release import _demo_access
        from proofgate_execution.pack_inspection import InspectCurrentTarget
        from proofgate_execution.pack_recovery import recover_pack_execution
        from proofgate_execution.pack_writer import ExecutePackAction, execute_action

        demo = self._demo_release
        demo.owner_session(self._config.data_dir, self._session)
        options = dict(operator_sources=self._authority_sources, anchors=self._anchors, clock=self._clock)
        if type(command) is ExecutePackAction:
            with runtime.store._transaction():
                outcome = execute_action(catalog, command, context, request_id=envelope.request_id,
                                         demo=_demo_access(demo, catalog), **options)
                demo._disk()
            if outcome.error != "EXECUTION_LEDGER_RECONCILIATION_REQUIRED":
                return outcome
        target = InspectCurrentTarget(command.action_id, command.action_revision, command.payload_hash, command.scope_id)
        with runtime.store._read_transaction():
            return recover_pack_execution(catalog, target, context, command.idempotency_key,
                                          demo=_demo_access(demo, catalog), **options)

    def _dispatch(self, runtime, envelope):
        admitted = envelope.payload
        command, context = admitted.command, admitted.context
        catalog = runtime.store.versioned_catalog(runtime.workspace_id)
        if self._operation(command) == "EXECUTE":
            return self._dispatch_demo(runtime, catalog, envelope, command, context)
        if self._demo_release is not None:
            self._demo_release.owner_session(self._config.data_dir, self._session)
        reader = EvidenceReader(runtime.store)
        if type(command) in (DiscoverPacks, ReadPackDecision, ReadPublicationImpact, ResolveCatalog,
                             CompileCatalogPlan, ReadPackApprovals):
            with runtime.store._read_transaction():
                cut = owner_cut(reader, self._clock)
                if type(command) is ReadPublicationImpact:
                    from proofgate_revalidation.publication_batch import read_publication_across_engineering_marker

                    return read_publication_across_engineering_marker(catalog, command.change_id, command.scope_id,
                                                                      cut, anchors=self._anchors)
                if type(command) is ReadPackDecision:
                    from proofgate_evaluation.pack_decisions import read_current_pack_verify

                    return read_current_pack_verify(catalog, command.action_id, command.scope_id, cut)
                if type(command) in (ResolveCatalog, CompileCatalogPlan):
                    return _resolve_catalog(catalog, command, cut, reader, self._anchors)
                if type(command) is ReadPackApprovals:
                    from proofgate_approvals.pack_ledger import read_pack_approvals

                    return read_pack_approvals(catalog, reader, command, cut=cut, anchors=self._anchors)
                return _discover(catalog, command.scope_id, cut, reader, self._anchors)
        source = self._authority_sources.get((context.principal_id, command.scope_id))
        if source is None:
            raise CommandRejected("UNAUTHORIZED")
        with runtime.store._transaction():
            cut = owner_cut(reader, self._clock)
            if type(command) in (ApprovePackAction, RevokePackApproval):
                from proofgate_approvals.pack_ledger import approve_pack_action, revoke_pack_approval

                approve_or_revoke = approve_pack_action if type(command) is ApprovePackAction else revoke_pack_approval
                return approve_or_revoke(catalog, reader, command, envelope.request_id, context.principal_id,
                                          source, cut=cut, anchors=self._anchors)
            operation = _OPERATIONS[type(command)]
            authority = _grant(reader, source, context.principal_id, operation, command.scope_id,
                               cut.effective_at, cut.recorded_sequence, self._anchors)
            if type(command) is ActivatePack:
                return _activation(catalog, command, context.principal_id, source, authority, cut,
                                   reader, self._anchors)
            if type(command) is VerifyPackAction:
                return _verify(catalog, command, context.principal_id, authority, envelope.request_id,
                               cut, reader, self._anchors, authority_source=source,
                               owner_admissions=self._owner_admissions,
                               verify_evidence_targets=self._verify_evidence_targets)
            return _intake(catalog, command, context.principal_id, envelope.request_id, cut, reader, self._anchors)
