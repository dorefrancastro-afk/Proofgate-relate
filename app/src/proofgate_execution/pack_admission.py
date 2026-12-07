"""Assess the proposed pack applicability contract without authorizing a write.

The owner supplies the rule digest only after checking the independent review.
No command or transport supplies this input. The existing EXECUTE blockers and
the coordinator registry remain independent of this assessment.
"""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_approvals.pack_authority import bound_action
from proofgate_evaluation.declarative import _DISTINCT_APPROVALS, _matches_revision
from proofgate_evaluation.pack_decisions import _prepared_coverage_plan
from proofgate_evaluation.persistence import _decode_edges
from proofgate_evaluation.pack_preparation import _evidence_names, _selector_contracts, prepare_pack_evaluation
from proofgate_graph.commands import BoundSourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import RevisionBinding
from proofgate_graph.versioned import VersionedCatalog
from proofgate_packs.catalog import _stored_pack
from proofgate_proposals.operations import _require_open_action
from proofgate_proposals.pack_actions import _canonical_body
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_resolution.pg35_admissions import OwnerEvidenceAdmissions
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut
from proofgate.value_formats import hex_digest

from .pack_inspection import CurrentTargetObservation, _catalog_context, _operator_authority, _operator_source


_PG35_KINDS = frozenset({"test_report", "security_review"})
_PURCHASE_EVIDENCE = frozenset({"policy", "quote", "supplier", "certificate"})


@dataclass(frozen=True)
class ExecutionApplicabilityRule:
    """The review pins a particular active pack, action type and scope revision."""

    pack_id: str
    pack_version: int
    pack_sha256: str
    action_type: str
    scope_id: str
    scope_revision: str
    environment: str | None
    pg35_required: tuple[str, ...]

    def digest(self):
        body = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), allow_nan=False)
        return sha256(body.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ReviewedExecutionRules:
    """Owner-held applicability pins. A matching entry never grants execution."""

    entries: tuple[tuple[ExecutionApplicabilityRule, str], ...] = ()

    def __post_init__(self):
        if type(self.entries) is not tuple:
            raise ValueError("Expected immutable execution rules")
        coordinates = set()
        for entry in self.entries:
            if (type(entry) is not tuple or len(entry) != 2
                    or type(entry[0]) is not ExecutionApplicabilityRule or type(entry[1]) is not str):
                raise ValueError("Expected an execution rule and its reviewed pin")
            rule, pin = entry
            strings = (rule.pack_id, rule.pack_sha256, rule.action_type, rule.scope_id, rule.scope_revision)
            if (any(type(value) is not str or not value for value in strings)
                    or type(rule.pack_version) is not int or rule.pack_version < 1
                    or (rule.environment is not None and (type(rule.environment) is not str or not rule.environment))
                    or type(rule.pg35_required) is not tuple
                    or any(type(name) is not str for name in rule.pg35_required)):
                raise ValueError("Malformed execution applicability coordinates")
            hex_digest(rule.pack_sha256, 64)
            if rule.digest() != pin:
                raise ValueError("Execution rule does not match its reviewed pin")
            key = _rule_coordinates(rule)
            if key in coordinates:
                raise ValueError("Ambiguous execution applicability coordinates")
            coordinates.add(key)

    def for_plan(self, plan):
        expected = (plan.pack_id, plan.pack_version, plan.pack_digest, plan.action_type,
                    plan.scope_id, plan.scope_revision, plan.environment)
        return next((entry for entry in self.entries if _rule_coordinates(entry[0]) == expected), (None, None))


def _rule_coordinates(rule):
    return (rule.pack_id, rule.pack_version, rule.pack_sha256, rule.action_type,
            rule.scope_id, rule.scope_revision, rule.environment)


def _resolve_reviewed_rule(plan, rule, reviewed_rule_sha256, reviewed_rules):
    if reviewed_rules is None:
        return rule, reviewed_rule_sha256
    if type(reviewed_rules) is not ReviewedExecutionRules or rule is not None or reviewed_rule_sha256 is not None:
        raise CommandRejected("EXECUTION_APPLICABILITY_CONFLICT")
    return reviewed_rules.for_plan(plan)


@dataclass(frozen=True)
class ExecutionEvidenceSubject:
    workspace_id: str
    session_id: str
    scope_id: str
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    pack_sha256: str
    scope_revision: str
    effective_at: str
    knowledge_cutoff_sequence: int
    principal_id: str
    applicability_sha256: str


@dataclass(frozen=True)
class ExecutionEvidenceAssessment:
    status: str
    reason: str | None = None
    evidence: tuple[tuple[str, str], ...] = ()
    # Coordinates describe the evaluation and do not grant a capability.
    subject: ExecutionEvidenceSubject | None = None


def _review_matches(rule, published_pin, plan, required):
    if type(rule) is not ExecutionApplicabilityRule or type(published_pin) is not str:
        return False
    identity = (plan.pack_id, plan.action_type)
    if identity == ("compras", "purchase_order"):
        if not _PURCHASE_EVIDENCE <= required or required & _PG35_KINDS:
            return False
        pg35_required = ()
    elif identity == ("devops", "deploy_application"):
        if "test_report" not in required:
            return False
        pg35_required = tuple(sorted(required & _PG35_KINDS))
    else:
        return False
    exact = ExecutionApplicabilityRule(plan.pack_id, plan.pack_version, plan.pack_digest, plan.action_type,
                                      plan.scope_id, plan.scope_revision, plan.environment, pg35_required)
    return rule == exact and rule.digest() == published_pin == exact.digest()


def _pg35_matches(reader, prepared, anchors, owner_admissions, names):
    resolution = Resolution(reader, prepared.cut.effective_at, prepared.cut.recorded_sequence,
                            anchors, historical=True, owner_admissions=owner_admissions)
    selected = dict(prepared.evidence)
    for name in names:
        entry = selected.get(name)
        version = None if entry is None else entry.version
        if (type(version) is not BoundSourceVersionRecord or version.kind != name.upper()
                or version.evidence_binding.origin.method == "fictional_fixture"
                or version.evidence_binding.revision != prepared.required_binding
                or entry.resolution.status != "RESOLVED"
                or entry.resolution.selected_version_id != version.source_version_id):
            return False
        publications = tuple(event for event in resolution.events
                             if event.event.event_id in entry.resolution.event_ids
                             and event.event.event_type == "PUBLISH_SOURCE"
                             and event.event.target == Ref("SourceVersion", version.source_version_id))
        if owner_admissions.verify(version, publications, at=prepared.cut.effective_at,
                                   cutoff=prepared.cut.recorded_sequence) is None:
            return False
    return True


def assess_execution_evidence(catalog, request, context, *, operator_sources, anchors, clock,
                              rule=None, reviewed_rule_sha256=None, required_binding=None, owner_admissions=None,
                              reviewed_rules=None):
    """Read the current operator, pack and evidence from one native snapshot."""
    if (type(catalog) is not VersionedCatalog or not catalog._store._in_transaction
            or catalog._store._catalog_writable):
        raise CommandRejected("READ_TRANSACTION_REQUIRED")
    source = _operator_source(catalog, request, context, operator_sources)
    reader = EvidenceReader(catalog._store)
    cut = owner_cut(reader, clock)
    authority = _operator_authority(reader, request.scope_id, context.principal_id, source, cut, anchors)
    action = bound_action(catalog, request)
    _require_open_action(reader.history, {"action_id": action.action_id, "state": action.state})
    plan, adapter = _catalog_context(catalog, reader, action, cut, anchors, require_operator=True)
    target = CurrentTargetObservation(action, cut, plan, authority, adapter)
    assessment, _ = _prepare_execution_assessment(
        catalog, reader, target, context.principal_id, anchors, rule=rule,
        reviewed_rule_sha256=reviewed_rule_sha256, required_binding=required_binding,
        owner_admissions=owner_admissions, reviewed_rules=reviewed_rules,
    )
    return assessment


def _evidence_subject(action, plan, cut, principal_id, rule_sha256):
    return ExecutionEvidenceSubject(
        action.workspace_id, action.session_id, action.scope_id, action.action_id,
        action.revision_id, action.action_revision, action.payload_hash, plan.pack_digest,
        plan.scope_revision, plan.effective_at, cut.recorded_sequence, principal_id, rule_sha256,
    )


def _prepare_execution_assessment(catalog, reader, target, principal_id, anchors, *, rule,
                                  reviewed_rule_sha256, required_binding, owner_admissions, reviewed_rules=None):
    """Apply pack custody and prepare the evaluation exactly once at the owner's cut."""
    action, plan, cut = target.action, target.catalog, target.cut
    rule, reviewed_rule_sha256 = _resolve_reviewed_rule(plan, rule, reviewed_rule_sha256, reviewed_rules)
    pack = _stored_pack(catalog, {"pack_id": plan.pack_id, "version": plan.pack_version, "digest": plan.pack_digest})
    required = _evidence_names(plan, _selector_contracts(pack, action.scope_id))
    if not _review_matches(rule, reviewed_rule_sha256, plan, required):
        return ExecutionEvidenceAssessment("REVIEW_REQUIRED", "EXECUTION_APPLICABILITY_UNREVIEWED"), None
    if rule.pg35_required:
        if (type(required_binding) is not RevisionBinding or type(owner_admissions) is not OwnerEvidenceAdmissions
                or not _matches_revision(_canonical_body(action), required_binding)
                or (owner_admissions.workspace_id, owner_admissions.session_id, owner_admissions.scope_id)
                != (action.workspace_id, action.session_id, action.scope_id)):
            return ExecutionEvidenceAssessment("REVIEW_REQUIRED", "PG35_TARGET_ADMISSION_REQUIRED"), None
    elif required_binding is not None or owner_admissions is not None:
        return ExecutionEvidenceAssessment("REVIEW_REQUIRED", "EXECUTION_APPLICABILITY_INPUT_MISMATCH"), None

    prepared = prepare_pack_evaluation(catalog, action, plan, cut, anchors, required_binding=required_binding,
                                       owner_admissions=owner_admissions, _reader=reader)
    subject = _evidence_subject(action, plan, cut, principal_id, reviewed_rule_sha256)
    versions = tuple((name, version.source_version_id) for name, version in _selected_versions(prepared))
    if rule.pg35_required and not _pg35_matches(reader, prepared, anchors, owner_admissions, rule.pg35_required):
        return ExecutionEvidenceAssessment("REVIEW_REQUIRED", "PG35_TARGET_ADMISSION_REQUIRED", versions, subject), prepared
    if prepared.evaluation.outcome == "FAIL":
        return ExecutionEvidenceAssessment("BLOCKED", "PACK_RULE_FAILED", versions, subject), prepared

    coverage = _prepared_coverage_plan(prepared, "execution-evidence-assessment")
    if (prepared.evaluation.outcome != "PASS" or not coverage.complete
            or (any(check.operator == _DISTINCT_APPROVALS for check in plan.rules)
                and (prepared.approval_snapshot is None or not prepared.approval_snapshot.complete))
            or not required <= {name for name, _ in versions}):
        return ExecutionEvidenceAssessment("REVIEW_REQUIRED", "PACK_EVIDENCE_INCOMPLETE", versions, subject), prepared
    return ExecutionEvidenceAssessment("EVIDENCE_SATISFIED", evidence=versions, subject=subject), prepared


def _selected_versions(prepared):
    return tuple((name, selected.version) for name, selected in prepared.evidence
                 if selected.resolution.status == "RESOLVED" and selected.version is not None)


def _execution_proof_evidence(prepared, principal_id, assessment):
    if (type(assessment) is not ExecutionEvidenceAssessment or type(assessment.subject) is not ExecutionEvidenceSubject
            or assessment.subject != _evidence_subject(prepared.action, prepared.plan, prepared.cut, principal_id,
                                                      assessment.subject.applicability_sha256)
            or assessment.status not in ("EVIDENCE_SATISFIED", "REVIEW_REQUIRED", "BLOCKED")
            or (assessment.reason is None) != (assessment.status == "EVIDENCE_SATISFIED")
            or (assessment.status == "EVIDENCE_SATISFIED" and prepared.evaluation.outcome != "PASS")
            or (assessment.status == "BLOCKED" and prepared.evaluation.outcome != "FAIL")):
        raise CommandRejected("EXECUTION_ASSESSMENT_MISMATCH")
    versions = _selected_versions(prepared)
    if assessment.evidence != tuple((name, version.source_version_id) for name, version in versions):
        raise CommandRejected("EXECUTION_ASSESSMENT_MISMATCH")
    try:
        hex_digest(assessment.subject.applicability_sha256, 64)
        content_sha256 = {name: version.content_hash for name, version in versions}
        for digest in content_sha256.values():
            hex_digest(digest, 64)
    except (AttributeError, TypeError, ValueError):
        raise CommandRejected("EXECUTION_ASSESSMENT_MISMATCH") from None
    return asdict(assessment) | {"content_sha256": content_sha256}


def _verify_historical_admission(catalog, decision, proof, reviewed_rule_sha256, *, demo_proof=None):
    """Match the sealed exact-cut assessment to independently retained owner custody."""
    if reviewed_rule_sha256 is None:
        raise CommandRejected("EXECUTION_APPLICABILITY_UNREVIEWED")
    try:
        hex_digest(reviewed_rule_sha256, 64)
        saved = proof["execution_evidence"]
        subject = saved["subject"]
        expected = {name: decision[name] for name in (
            "workspace_id", "session_id", "scope_id", "action_id", "revision_id", "action_revision",
            "payload_hash", "scope_revision", "effective_at", "knowledge_cutoff_sequence",
        )}
        expected.update(pack_sha256=decision["pack_digest"], principal_id=decision["evaluation_principal_id"],
                        applicability_sha256=reviewed_rule_sha256)
        if (saved.get("demo_release") != demo_proof or (decision["evaluation_operation"], decision["status"], decision["coverage_status"])
                != ("EXECUTE", "VALIDATED", "COMPLETE")
                or saved["status"] != "EVIDENCE_SATISFIED" or saved["reason"] is not None
                or type(subject) is not dict or subject.keys() != expected.keys()
                or any(type(subject[name]) is not type(value) or subject[name] != value
                       for name, value in expected.items())):
            raise ValueError
        evidence = saved["evidence"]
        if (type(evidence) is not list or not evidence or
                any(type(item) is not list or len(item) != 2
                    or any(type(value) is not str or not value for value in item) for item in evidence)
                or len(dict(evidence)) != len(evidence)):
            raise ValueError
        sources = {edge.target.id for edge in _decode_edges(proof["expected"])
                   if edge.target.label == "SourceVersion"}
        versions = dict(evidence)
        digests = saved["content_sha256"]
        if not set(versions.values()) <= sources or type(digests) is not dict or digests.keys() != versions.keys():
            raise ValueError
        for name, identity in versions.items():
            source = read_pack_route_ref(catalog, Ref("SourceVersion", identity), expected_scope=decision["scope_id"])
            pinned = digests[name]
            hex_digest(pinned, 64)
            if (source is None or source.get("kind") != name.upper() or source.get("content_hash") != pinned
                    or sha256(source["raw_content"].encode("utf-8")).hexdigest() != pinned):
                raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise CommandRejected("EXECUTION_ASSESSMENT_MISMATCH") from None
