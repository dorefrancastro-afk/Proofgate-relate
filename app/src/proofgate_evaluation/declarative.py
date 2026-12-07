"""Compile an exact catalog selection and evaluate its declarative checks.

The caller supplies facts and evidence already resolved by the owner at the
catalog cut. Results describe these checks only, without admitting an action.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from hashlib import sha256
import json
from operator import eq, ge, gt, le
from types import MappingProxyType
from typing import TYPE_CHECKING

from proofgate_graph.commands import BoundSourceVersionRecord, SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _int64
from proofgate_graph.source_binding import RevisionBinding, _hex, binding_required, encode_binding
from proofgate_graph.validation import utc_time
from proofgate_packs.manifest import PackValidationError, ValidatedPack, _decode, _encode, validate_pack
from proofgate_packs.registry import OPERATORS
from proofgate_resolution.model import (
    BoundSourceResolution, EvidenceEvent, ObservedBinding, ReviewedEvent, SourceAuthorityObservation, SourceResolution,
)

from .rules import RuleCheck, _matches_resolution


if TYPE_CHECKING:
    from proofgate_approvals.pack_ledger import ApprovalSnapshot, ApprovalWitness


class PlanCompilationError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


_RuleIdentity = tuple[str, int]


@dataclass(frozen=True)
class InputField:
    slot: str
    evidence_type: str | None
    name: str
    schema: bytes


_NATIVE_APPROVAL_INPUT = InputField("approvals", None, "native_approvals", b"")
_DISTINCT_APPROVALS = ("distinct_approvals", 1)


@dataclass(frozen=True)
class CompiledRule:
    rule_id: str
    version: int
    rule_sha256: str
    operator: tuple[str, int]
    inputs: tuple[InputField, ...]
    parameters: bytes
    selector: bytes
    requires: tuple[_RuleIdentity, ...]
    approval_condition: InputField | None = None
    approval_threshold: InputField | None = None


@dataclass(frozen=True)
class CompiledPlan:
    pack_id: str
    pack_version: int
    pack_digest: str
    action_type: str
    environment: str | None
    workspace_id: str
    session_id: str
    scope_id: str
    scope_revision: str
    effective_at: str
    knowledge_cutoff_sequence: int
    evidence_origins: tuple[tuple[str, tuple[str, ...]], ...]
    rules: tuple[CompiledRule, ...]
    rejected_selectors: tuple[tuple[str, int, str], ...]


@dataclass(frozen=True)
class SelectedEvidence:
    """Owner-resolved source with its exact selected or excluded version."""

    resolution: SourceResolution
    version: SourceVersionRecord | None = None
    revocation: ReviewedEvent | None = None
    authority_observations: tuple[SourceAuthorityObservation, ...] = field(default=(), compare=False, repr=False)


@dataclass(frozen=True)
class ApprovalTarget:
    """Exact action revision read independently by the native evaluation owner."""

    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str


@dataclass(frozen=True)
class DeclarativeCheck:
    rule_id: str
    version: int
    rule_sha256: str
    check: RuleCheck


@dataclass(frozen=True)
class ApprovalObligation:
    code: str
    rule_id: str
    rule_version: int
    action_id: str
    revision_id: str
    action_revision: int
    payload_hash: str
    required_roles: tuple[str, ...]
    missing_count: int
    reasons: tuple[str, ...]
    next_action: str


@dataclass(frozen=True)
class PlanEvaluation:
    outcome: str
    checks: tuple[DeclarativeCheck, ...]
    obligations: tuple[ApprovalObligation, ...] = ()


def _require(condition, code):
    if not condition:
        raise PlanCompilationError(code)


def _text(value):
    return type(value) is str and bool(value) and value.strip() == value


def _selected_owner(selection):
    workspace, session = selection.get("workspace_id"), selection.get("session_id")
    try:
        _hex(workspace, 32)
    except ValueError:
        raise PlanCompilationError("CATALOG_OWNER_INVALID") from None
    _require(_text(session), "CATALOG_OWNER_INVALID")
    return workspace, session


def _selected_cut(selection):
    scope, revision = selection.get("scope_id"), selection.get("scope_revision")
    effective_at, cutoff = selection.get("effective_at"), selection.get("knowledge_cutoff_sequence")
    _require(_text(scope) and _text(revision), "CATALOG_SCOPE_UNAVAILABLE")
    try:
        utc_time(effective_at)
        _int64(cutoff, minimum=0)
    except (TypeError, ValueError):
        raise PlanCompilationError("CATALOG_CUT_INVALID") from None
    return scope, revision, effective_at, cutoff


def _rule_refs(elements, *, rejected=False):
    keys = {"rule_id", "version", "reason"} if rejected else {"rule_id", "version"}
    _require(type(elements) in (list, tuple), "RULE_SELECTION_INVALID")
    result = []
    for element in elements:
        _require(type(element) is dict and element.keys() == keys, "RULE_SELECTION_INVALID")
        rule, version = element["rule_id"], element["version"]
        _require(_text(rule) and type(version) is int, "RULE_SELECTION_INVALID")
        result.append((rule, version, element["reason"]) if rejected else (rule, version))
    return tuple(result)


def _selected_rules(pack, selection, scope, action_type, environment):
    # Catalog owns selector semantics. Defer its import because native admission
    # imports the evaluation package.
    from proofgate_packs.catalog import ResolveCatalog, _selection

    applicable, rejected, reasons = _selection(pack, ResolveCatalog(pack.pack_id, scope, action_type, environment))
    if reasons:
        raise PlanCompilationError(reasons[0])
    identities = _rule_refs(applicable)
    exclusions = _rule_refs(rejected, rejected=True)
    _require(identities == _rule_refs(selection.get("applicable_rule_versions")), "RULE_SELECTION_INVALID")
    _require(exclusions == _rule_refs(selection.get("rejected_selectors"), rejected=True), "RULE_SELECTION_INVALID")
    return identities, exclusions


def _field(slot, selection, action_schema, evidence_schemas):
    if slot == "approvals" and selection == {"source": "native_approvals"}:
        return _NATIVE_APPROVAL_INPUT
    evidence_type = selection.get("type")
    schema = action_schema if evidence_type is None else evidence_schemas[evidence_type]
    name = selection["field"]
    return InputField(slot, evidence_type, name, _encode(schema["payload"]["properties"][name]))


def _compiled_rule(identity, raw, digest, action_schema, evidence_schemas):
    operator = raw["operator"]["id"], raw["operator"]["version"]
    signature = OPERATORS[operator]
    inputs = tuple(_field(slot, raw["inputs"][slot], action_schema, evidence_schemas)
                   for slot, _ in signature.inputs)
    requires = tuple((item["id"], item["version"]) for item in raw["requires"])
    params = raw["params"]
    condition = params.get("additional_above")
    condition_input, threshold_input = None, None
    if operator == _DISTINCT_APPROVALS and condition is not None:
        selection = {"source": "action", "field": condition["field"]}
        condition_input = _field("additional_above", selection, action_schema, evidence_schemas)
        if type(condition["threshold"]) is dict:
            threshold_input = _field("approval_threshold", condition["threshold"], action_schema, evidence_schemas)
    return CompiledRule(*identity, digest, operator, inputs, _encode(params),
                        _encode(raw["selector"]), requires, condition_input, threshold_input)


def _compile_rules(identities, manifest, documents, action_schema, evidence_schemas):
    sources = {}
    for path in manifest["rules"]:
        document = documents[path]
        sources[document["rule_id"], document["version"]] = document, manifest["files"][path]
    rules = []
    available = set()
    for identity in identities:
        raw, digest = sources[identity]
        rule = _compiled_rule(identity, raw, digest, action_schema, evidence_schemas)
        _require(available.issuperset(rule.requires), "RULE_PREREQUISITE_UNAVAILABLE")
        rules.append(rule)
        available.add(identity)
    return tuple(rules)


def compile_plan(pack: ValidatedPack, selection: Mapping, *, action_type: str,
                 environment: str | None = None) -> CompiledPlan:
    """Accept the complete typed PG07 match at one effective time and cutoff."""
    _require(type(pack) is ValidatedPack and type(pack.version) is int, "CATALOG_PACK_INVALID")
    try:
        verified = validate_pack(pack.manifest_bytes, dict(pack.files))
    except (PackValidationError, TypeError, ValueError):
        raise PlanCompilationError("CATALOG_PACK_INVALID") from None
    _require(pack == verified, "CATALOG_PACK_INVALID")
    _require(_text(action_type), "ACTION_TYPE_UNAVAILABLE")
    _require(isinstance(selection, Mapping) and selection.get("status") == "RESOLVED",
             "CATALOG_SELECTION_UNKNOWN")
    _require(not selection.get("reasons"), "CATALOG_SELECTION_UNKNOWN")
    _require(type(selection.get("pack_version")) is int and (
        selection.get("pack_id"), selection.get("pack_version"), selection.get("pack_digest")
    ) == (pack.pack_id, pack.version, pack.digest), "CATALOG_PACK_MISMATCH")
    workspace, session = _selected_owner(selection)
    scope, revision, effective_at, cutoff = _selected_cut(selection)
    identities, exclusions = _selected_rules(pack, selection, scope, action_type, environment)
    manifest, documents = pack.manifest, pack.documents
    action_schema = documents[manifest["action_types"][action_type]["schema"]]
    evidence_schemas = {name: documents[meta["schema"]] for name, meta in manifest["evidence_types"].items()}
    origins = tuple((name, tuple(schema["origins"])) for name, schema in sorted(evidence_schemas.items()))
    rules = _compile_rules(identities, manifest, documents, action_schema, evidence_schemas)
    return CompiledPlan(pack.pack_id, pack.version, pack.digest, action_type, environment,
                        workspace, session, scope, revision, effective_at, cutoff, origins, rules, exclusions)


def _rule_key(key):
    return type(key) is tuple and len(key) == 2 and type(key[0]) is str and type(key[1]) is int


def _exact_compiled_value(expected, supplied):
    # Walk only the compiler's bounded, known shape. Python equality alone
    # treats mutable buffers and subclasses as equivalent to canonical fields.
    kind = type(expected)
    if type(supplied) is not kind:
        return False
    if kind is tuple:
        return len(expected) == len(supplied) and all(
            _exact_compiled_value(left, right) for left, right in zip(expected, supplied)
        )
    if kind in (CompiledPlan, CompiledRule, InputField):
        return all(
            _exact_compiled_value(getattr(expected, member.name), getattr(supplied, member.name))
            for member in fields(kind)
        )
    return expected is None or (kind in (bytes, int, str) and expected == supplied)


def recompile_plan(pack: ValidatedPack, plan: CompiledPlan) -> CompiledPlan:
    """Corroborate a supplied plan with the pack's canonical rules and selectors."""
    _require(type(plan) is CompiledPlan, "COMPILED_PLAN_MISMATCH")
    _require(type(plan.rules) is tuple and all(
        type(rule) is CompiledRule and type(rule.requires) is tuple and all(map(_rule_key, rule.requires))
        for rule in plan.rules
    ), "RULE_PREREQUISITE_INVALID")
    _require(all(_rule_key(rule.operator) for rule in plan.rules), "COMPILED_PLAN_MISMATCH")
    _require(type(plan.rejected_selectors) is tuple and all(
        type(item) is tuple and len(item) == 3 for item in plan.rejected_selectors
    ), "RULE_SELECTION_INVALID")
    selection = {
        "status": "RESOLVED", "workspace_id": plan.workspace_id, "session_id": plan.session_id,
        "scope_id": plan.scope_id, "scope_revision": plan.scope_revision,
        "effective_at": plan.effective_at, "knowledge_cutoff_sequence": plan.knowledge_cutoff_sequence,
        "pack_id": plan.pack_id, "pack_version": plan.pack_version, "pack_digest": plan.pack_digest,
        "applicable_rule_versions": tuple({"rule_id": rule.rule_id, "version": rule.version} for rule in plan.rules),
        "rejected_selectors": tuple({"rule_id": name, "version": version, "reason": reason}
                                    for name, version, reason in plan.rejected_selectors),
    }
    verified = compile_plan(pack, selection, action_type=plan.action_type, environment=plan.environment)
    _require(_exact_compiled_value(verified, plan), "COMPILED_PLAN_MISMATCH")
    return verified


def _revision_facts(revision):
    return {
        "target": revision.target, "commit": revision.commit_sha, "artifact_digest": revision.artifact_sha256,
        "config_revision": revision.config_revision, "environment": revision.environment,
    }


def _matches_revision(fields, revision):
    return all(fields.get(name) == value for name, value in _revision_facts(revision).items())


def _action_matches(plan, action_fields, required_binding):
    if not isinstance(action_fields, Mapping):
        return False
    if action_fields.get("scope_id", plan.scope_id) != plan.scope_id:
        return False
    if action_fields.get("environment") != plan.environment:
        return False
    return required_binding is None or (
        type(required_binding) is RevisionBinding and _matches_revision(action_fields, required_binding)
    )


class _ReportPassUnproven(ValueError):
    pass


class _ReportFailed(ValueError):
    pass


def _observed_binding(version, workspace_id):
    binding = version.evidence_binding
    encode_binding(binding, vars(version), workspace_id=workspace_id)
    return ObservedBinding(version.source_version_id, binding.revision, binding.origin.method,
                           version.content_hash, version.valid_from, version.valid_to)


def _bound_payload(version, resolution, required_binding, document, workspace_id):
    if not isinstance(version, BoundSourceVersionRecord) or not isinstance(resolution, BoundSourceResolution):
        raise ValueError
    observed = _observed_binding(version, workspace_id)
    if not observed.revision == resolution.required_binding == required_binding:
        raise ValueError
    if resolution.observed_bindings != (observed,):
        raise ValueError
    payload = document.get("payload")
    if type(payload) is not dict or not _matches_revision(payload, required_binding):
        raise ValueError
    # C04 requires an affirmative result. Coverage alone cannot establish it.
    if version.kind == "TEST_REPORT" and payload.get("result") != "PASS":
        if (payload.get("result") == "FAIL" and observed.origin_method == "fictional_fixture"
                and resolution.event_ids and resolution.authority_version_ids):
            raise _ReportFailed
        raise _ReportPassUnproven
    return payload


def _evidence_document(plan, name, origins, version):
    if version.session_id != plan.session_id or version.kind != name.upper():
        raise ValueError
    if version.scope_id not in (None, plan.scope_id) or version.origin not in origins:
        raise ValueError
    at = utc_time(plan.effective_at)
    if at < utc_time(version.valid_from) or (version.valid_to is not None and at >= utc_time(version.valid_to)):
        raise ValueError
    raw = version.raw_content.encode("utf-8")
    if sha256(raw).hexdigest() != version.content_hash:
        raise ValueError
    document = _decode(raw, "$.evidence")
    if type(document) is not dict:
        raise ValueError
    return document


def _evidence_payload(plan, name, origins, required_binding, selected):
    version, resolution = selected.version, selected.resolution
    if not isinstance(version, SourceVersionRecord):
        raise ValueError
    ref = Ref("SourceVersion", resolution.selected_version_id)
    if not _text(ref.id) or resolution.candidate_ids != (ref.id,) or not _matches_resolution(version, resolution, ref):
        raise ValueError
    document = _evidence_document(plan, name, origins, version)
    if binding_required(version.kind):
        document = _bound_payload(version, resolution, required_binding, document, plan.workspace_id)
    return document, ref


_DRIFT = "DRIFT_BINDING_MISMATCH"


def _drift_exclusion(resolution, version_id):
    matches = tuple(item for item in resolution.exclusions if item.version_id == version_id)
    if len(matches) != 1:
        return False
    (exclusion,) = matches
    return (exclusion.reason == _DRIFT and bool(exclusion.event_ids)
            and set(exclusion.event_ids) <= set(resolution.event_ids))


def _drift_record(plan, name, origins, selected, required):
    resolution, version = selected.resolution, selected.version
    if not isinstance(resolution, BoundSourceResolution) or not isinstance(version, BoundSourceVersionRecord):
        raise ValueError
    if not _text(version.source_version_id) or not _text(version.source_id) or resolution.source_id != version.source_id:
        raise ValueError
    if type(required) is not RevisionBinding or resolution.required_binding != required:
        raise ValueError
    if resolution.selected_version_id is not None or resolution.candidate_ids:
        raise ValueError
    if not resolution.authority_version_ids or not _drift_exclusion(resolution, version.source_version_id):
        raise ValueError
    _evidence_document(plan, name, origins, version)
    observed = _observed_binding(version, plan.workspace_id)
    if observed.origin_method != "fictional_fixture" or observed.revision == required:
        raise ValueError
    if resolution.observed_bindings != (observed,):
        raise ValueError
    return observed


def _revocation_event(plan, resolution, version, review):
    if type(review) is not ReviewedEvent or review.verdict != "AUTHORIZED" or type(review.event) is not EvidenceEvent:
        raise ValueError
    event = review.event
    kind = "REVOKE_AUTHORITY" if version.kind == "AUTHORITY" else "REVOKE_SOURCE"
    if event.event_type != kind or type(event.target) is not Ref:
        raise ValueError
    if not all(map(_text, (event.event_id, event.actor_id, review.authority_version_id))):
        raise ValueError
    sequence = _int64(event.recorded_sequence)
    if sequence > plan.knowledge_cutoff_sequence:
        raise ValueError
    for instant in (event.effective_at, event.recorded_at):
        if type(instant) is not datetime or instant.utcoffset() != timedelta(0):
            raise ValueError
    if event.effective_at > utc_time(plan.effective_at):
        raise ValueError
    scopes = {Ref("SourceVersion", version.source_version_id): version.scope_id, Ref("Source", version.source_id): None}
    if event.target not in scopes or event.target_scope != scopes[event.target]:
        raise ValueError
    if event.event_id not in resolution.event_ids or review.authority_version_id not in resolution.authority_version_ids:
        raise ValueError
    return event


def _revoked_record(plan, name, origins, selected, *, required_binding=None):
    """Corroborate a negative source witness against the owner's exact cut."""
    if type(selected) is not SelectedEvidence:
        raise ValueError
    resolution, version = selected.resolution, selected.version
    if not isinstance(resolution, SourceResolution) or not isinstance(version, SourceVersionRecord):
        raise ValueError
    if resolution.status != "REVOKED" or resolution.reasons != ("SOURCE_REVOKED",):
        raise ValueError
    if resolution.selected_version_id is not None or resolution.candidate_ids:
        raise ValueError
    if not _text(version.source_version_id) or resolution.source_id != version.source_id or not _text(version.source_id):
        raise ValueError
    _evidence_document(plan, name, origins, version)
    event = _revocation_event(plan, resolution, version, selected.revocation)
    revoked = tuple(item for item in resolution.exclusions if item.reason == "SOURCE_REVOKED")
    if len(revoked) != 1 or revoked[0].version_id != version.source_version_id or event.event_id not in revoked[0].event_ids:
        raise ValueError
    if binding_required(version.kind):
        if not isinstance(version, BoundSourceVersionRecord) or not isinstance(resolution, BoundSourceResolution):
            raise ValueError
        observed = _observed_binding(version, plan.workspace_id)
        if not observed.revision == resolution.required_binding == required_binding:
            raise ValueError
    return Ref("SourceVersion", version.source_version_id)


@dataclass(frozen=True)
class _EvidenceFacts:
    fields: dict | None = None
    ref: Ref | None = None
    problems: tuple[str, ...] = ()
    failure: RuleCheck | None = None


def _drift_evidence(plan, name, origins, selected, required):
    try:
        observed = _drift_record(plan, name, origins, selected, required)
    except (AttributeError, TypeError, ValueError):
        return _EvidenceFacts(problems=("DRIFT_WITNESS_UNVERIFIED",))
    check = RuleCheck(
        "FAIL", tuple(vars(observed.revision).items()), tuple(vars(required).items()),
        (Ref("SourceVersion", observed.version_id),), (_DRIFT,),
    )
    return _EvidenceFacts(failure=check)


def _revoked_evidence(plan, name, origins, selected, required_binding):
    try:
        ref = _revoked_record(plan, name, origins, selected, required_binding=required_binding)
    except (AttributeError, KeyError, TypeError, ValueError):
        return _EvidenceFacts(problems=("REVOCATION_WITNESS_UNVERIFIED",))
    failed = RuleCheck("FAIL", "REVOKED", "ACTIVE", (ref,), (f"{name.upper()}_REVOKED",))
    return _EvidenceFacts(failure=failed)


def _resolved_evidence(plan, evidence, required_binding):
    resolved = {}
    for name, origins in plan.evidence_origins:
        selected = evidence.get(name)
        if selected is None:
            continue
        if not isinstance(selected, SelectedEvidence) or not isinstance(selected.resolution, SourceResolution):
            resolved[name] = _EvidenceFacts(problems=("EVIDENCE_INVALID",))
            continue
        resolution = selected.resolution
        if resolution.status == "MISSING" and resolution.reasons == (_DRIFT,):
            resolved[name] = _drift_evidence(plan, name, origins, selected, required_binding)
            continue
        if resolution.status == "REVOKED":
            resolved[name] = _revoked_evidence(plan, name, origins, selected, required_binding)
            continue
        if resolution.status != "RESOLVED":
            resolved[name] = _EvidenceFacts(problems=resolution.reasons or ("EVIDENCE_UNRESOLVED",))
            continue
        try:
            fields, ref = _evidence_payload(plan, name, origins, required_binding, selected)
        except _ReportFailed:
            source = Ref("SourceVersion", resolution.selected_version_id)
            failed = RuleCheck("FAIL", "FAIL", "PASS", (source,), ("TEST_REPORT_FAILED",))
            resolved[name] = _EvidenceFacts(failure=failed)
        except _ReportPassUnproven:
            resolved[name] = _EvidenceFacts(problems=("REPORT_PASS_UNPROVEN",))
        except (AttributeError, TypeError, ValueError):
            resolved[name] = _EvidenceFacts(problems=("EVIDENCE_INVALID",))
        else:
            resolved[name] = _EvidenceFacts(fields, ref)
    return resolved


def _strict_int(value, shape):
    _int64(value, minimum=-(2**63))
    if not shape.get("minimum", value) <= value <= shape.get("maximum", value):
        raise ValueError
    return value


def _strict_string(value, shape):
    if type(value) is not str or ("enum" in shape and value not in shape["enum"]):
        raise ValueError
    tag = shape.get("format")
    if tag == "utc_datetime":
        utc_time(value)
    elif tag in ("sha256", "git_sha"):
        _hex(value, 64 if tag == "sha256" else 40)
    return value


def _strict_array(value, shape):
    if type(value) is not list or not shape.get("minItems", 0) <= len(value) <= shape["maxItems"]:
        raise ValueError
    return tuple(_typed(item, shape["items"]) for item in value)


def _strict_object(value, shape):
    properties = shape["properties"]
    if type(value) is not dict or not value.keys() <= properties.keys():
        raise ValueError
    if not value.keys() >= set(shape["required"]):
        raise ValueError
    return tuple((name, _typed(value[name], properties[name])) for name in sorted(value))


def _strict_bool(value, _shape):
    if type(value) is not bool:
        raise ValueError
    return value


_TYPES = MappingProxyType({
    "integer": _strict_int, "string": _strict_string, "boolean": _strict_bool,
    "array": _strict_array, "object": _strict_object,
})


def _typed(value, shape):
    return _TYPES[shape["type"]](value, shape)


def _inputs(rule, action_fields, evidence):
    values, refs, problems = {}, [], []
    for field in rule.inputs:
        facts = evidence.get(field.evidence_type, _MISSING_EVIDENCE) if field.evidence_type else None
        if facts is not None and facts.problems:
            problems.extend(facts.problems)
            continue
        fields = action_fields if facts is None else facts.fields
        if facts is not None:
            refs.append(facts.ref)
        try:
            values[field.slot] = _typed(fields[field.name], json.loads(field.schema))
        except KeyError:
            problems.append("INPUT_MISSING")
        except (TypeError, ValueError):
            problems.append("INPUT_INVALID")
    return values, tuple(dict.fromkeys(refs)), tuple(sorted(set(problems)))


_MISSING_EVIDENCE = _EvidenceFacts(problems=("EVIDENCE_MISSING",))


def _compare(left, right, comparison, code, refs):
    if comparison(left, right):
        return RuleCheck("PASS", left, right, refs)
    return RuleCheck("FAIL", left, right, refs, (code,))


def _exists(values, _params, refs, _effective_at):
    return RuleCheck("PASS", values["value"], input_refs=refs)


def _equals(values, _params, refs, _effective_at):
    return _compare(values["left"], values["right"], eq, "VALUES_DIFFER", refs)


def _binding_matches(values, _params, refs, _effective_at):
    return _compare(values["observed"], values["required"], eq, _DRIFT, refs)


def _integer_comparison(values, params, refs, *, key, comparison):
    return _compare(values["observed"], params[key], comparison, "THRESHOLD_UNMET", refs)


def _strictly_above(values, params, refs, _effective_at):
    return _integer_comparison(values, params, refs, key="threshold", comparison=gt)


def _at_least(values, params, refs, _effective_at):
    return _integer_comparison(values, params, refs, key="minimum", comparison=ge)


def _at_most(values, params, refs, _effective_at):
    return _integer_comparison(values, params, refs, key="maximum", comparison=le)


def _sum_products(values, params, refs, _effective_at):
    quantity, price = params["quantity_field"], params["unit_price_field"]
    declared_total = values["total"]
    observed_total = 0
    try:
        for item in values["items"]:
            fields = dict(item)
            product = _int64(fields[quantity] * fields[price], minimum=-(2**63))
            observed_total = _int64(observed_total + product, minimum=-(2**63))
    except KeyError:
        return RuleCheck("UNKNOWN", required_value=declared_total, input_refs=refs,
                         reason_codes=("INPUT_MISSING",))
    except ValueError:
        return RuleCheck("UNKNOWN", required_value=declared_total, input_refs=refs,
                         reason_codes=("ARITHMETIC_RANGE",))
    return _compare(observed_total, declared_total, eq, "TOTAL_MISMATCH", refs)


def _valid_at(values, _params, refs, effective_at):
    window = values["valid_from"], values["valid_to"]
    start, end = map(utc_time, window)
    if start >= end:
        return RuleCheck("UNKNOWN", effective_at, window, refs, ("INVALID_VALIDITY_WINDOW",))
    at = utc_time(effective_at)
    if start <= at < end:
        return RuleCheck("PASS", effective_at, window, refs)
    return RuleCheck("FAIL", effective_at, window, refs, ("OUTSIDE_VALIDITY",))


def _exact_member(value, allowed):
    return any(type(value) is type(candidate) and value == candidate for candidate in allowed)


def _state_in(values, params, refs, _effective_at):
    observed, allowed = values["observed"], tuple(params["allowed"])
    if type(observed) is not bool and not _text(observed):
        return RuleCheck("UNKNOWN", required_value=allowed, input_refs=refs, reason_codes=("INPUT_INVALID",))
    return _compare(observed, allowed, _exact_member, "STATE_NOT_ALLOWED", refs)


def _required_dependency(values, _params, refs, _effective_at):
    if not refs:
        return RuleCheck("UNKNOWN", reason_codes=("DEPENDENCY_UNPROVEN",))
    return RuleCheck("PASS", values["value"], input_refs=refs)


_HANDLERS = MappingProxyType({
    ("exists", 1): _exists, ("equals", 1): _equals, ("binding_matches", 1): _binding_matches,
    ("gt_int", 1): _strictly_above, ("gte_int", 1): _at_least, ("lte_int", 1): _at_most,
    ("sum_products_int", 1): _sum_products, ("valid_at", 1): _valid_at,
    ("state_in", 1): _state_in, ("required_dependency", 1): _required_dependency,
})


@dataclass(frozen=True)
class _ApprovalFacts:
    witnesses: tuple["ApprovalWitness", ...] = ()
    problem: str | None = None


def _valid_approval_target(target):
    if type(target) is not ApprovalTarget or not _text(target.action_id) or not _text(target.revision_id):
        return False
    try:
        _int64(target.action_revision)
        _hex(target.payload_hash, 64)
    except ValueError:
        return False
    return True


def _matching_approval_snapshot(plan, target, snapshot):
    owner = (snapshot.workspace_id, snapshot.session_id, snapshot.scope_id)
    cut = (snapshot.effective_at, snapshot.knowledge_cutoff_sequence)
    action = (snapshot.action_id, snapshot.revision_id, snapshot.action_revision, snapshot.payload_hash)
    if type(snapshot.knowledge_cutoff_sequence) is not int or type(snapshot.action_revision) is not int:
        return False
    return (owner == (plan.workspace_id, plan.session_id, plan.scope_id)
            and cut == (plan.effective_at, plan.knowledge_cutoff_sequence)
            and action == (target.action_id, target.revision_id, target.action_revision, target.payload_hash))


def _approval_material_matches(snapshot, required_binding):
    if required_binding is None:
        return True
    try:
        body = snapshot.material_binding_json.encode("utf-8")
        material = _decode(body, "$.approval_material")
        return type(material) is dict and _encode(material) == body and _matches_revision(material, required_binding)
    except (AttributeError, TypeError, ValueError):
        return False


def _native_ref(ref, label):
    return type(ref) is Ref and ref.label == label and _text(ref.id)


def _native_refs(refs, label):
    return type(refs) is tuple and bool(refs) and all(_native_ref(ref, label) for ref in refs)


def _valid_approval_witness(witness, witness_type):
    if type(witness) is not witness_type or not _text(witness.actor_id):
        return False
    roles = witness.roles
    if type(roles) is not tuple or not roles or not all(_text(role) for role in roles):
        return False
    return (len(set(roles)) == len(roles) and _native_ref(witness.approval_ref, "Approval")
            and _native_refs(witness.authority_refs, "SourceVersion") and _native_refs(witness.event_refs, "ChangeEvent"))


def _checked_approvals(plan, target, snapshot, required_binding):
    if snapshot is None or target is None:
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_UNAVAILABLE")

    # The native ledger owns authority, time and record admission. JSON arrays
    # and lookalike dictionaries can never represent native approval witnesses.
    from proofgate_approvals.pack_ledger import ApprovalSnapshot, ApprovalWitness

    if type(snapshot) is not ApprovalSnapshot:
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_UNAVAILABLE")
    if not _valid_approval_target(target) or not _matching_approval_snapshot(plan, target, snapshot):
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_MISMATCH")
    if snapshot.complete is not True or snapshot.reasons != ():
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_INCOMPLETE")
    if not _approval_material_matches(snapshot, required_binding):
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_MISMATCH")
    witnesses = snapshot.witnesses
    if type(witnesses) is not tuple or not all(_valid_approval_witness(item, ApprovalWitness) for item in witnesses):
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_INVALID")
    if len({item.approval_ref for item in witnesses}) != len(witnesses):
        return _ApprovalFacts(problem="APPROVAL_SNAPSHOT_INVALID")
    return _ApprovalFacts(witnesses)


def _eligible_approvals(witnesses, roles):
    actors, refs = {}, set()
    for witness in witnesses:
        eligible_roles = set(roles).intersection(witness.roles)
        if eligible_roles:
            actors.setdefault(witness.actor_id, set()).update(eligible_roles)
            refs.update((witness.approval_ref, *witness.authority_refs, *witness.event_refs))
    return actors, tuple(sorted(refs))


def _augment_role(role, eligible, matched, visited):
    for actor in eligible[role]:
        if actor in visited:
            continue
        visited.add(actor)
        previous_role = matched.get(actor)
        if previous_role is None or _augment_role(previous_role, eligible, matched, visited):
            matched[actor] = role
            return True
    return False


def _maximum_role_assignment(actors, roles):
    ordered = sorted(actors.items())
    eligible = {role: tuple(actor for actor, available in ordered if role in available) for role in roles}
    matched = {}
    for role in roles:
        _augment_role(role, eligible, matched, set())
    return tuple(sorted((role, actor) for actor, role in matched.items()))


def _approval_shortfalls(roles, minimum, actor_count, assigned_count):
    reasons = []
    if actor_count < minimum:
        reasons.append("APPROVAL_COUNT_INSUFFICIENT")
    if assigned_count < len(roles):
        reasons.append("APPROVAL_ROLES_UNSATISFIED")
    return tuple(reasons)


def _approval_threshold(rule, condition, evidence):
    field = rule.approval_threshold
    if field is None:
        return _int64(condition["threshold"], minimum=-(2**63)), None
    facts = evidence[field.evidence_type]
    schema = json.loads(field.schema)
    if facts.problems or facts.failure is not None or facts.ref is None or schema.get("unit") != condition["unit"]:
        raise ValueError
    value = _typed(facts.fields[field.name], schema)
    return _int64(value, minimum=-(2**63)), facts.ref


def _approval_minimum(rule, params, action_fields, evidence):
    minimum = _int64(params["minimum"])
    condition = params.get("additional_above")
    if condition is None:
        return minimum, None
    field = rule.approval_condition
    schema = json.loads(field.schema)
    if field.name != condition["field"] or schema.get("unit") != condition["unit"]:
        raise ValueError
    observed = _int64(_typed(action_fields[field.name], schema), minimum=-(2**63))
    threshold, ref = _approval_threshold(rule, condition, evidence)
    increased = _int64(minimum + _int64(condition["additional"]))
    return (increased if observed > threshold else minimum), ref


def _distinct_approvals(rule, approvals, action_fields, evidence, on_predicate_call):
    if rule.inputs != (_NATIVE_APPROVAL_INPUT,):
        return RuleCheck("UNKNOWN", reason_codes=("OPERATOR_UNAVAILABLE",))
    if approvals.problem is not None:
        return RuleCheck("UNKNOWN", reason_codes=(approvals.problem,))
    params = json.loads(rule.parameters)
    try:
        minimum, threshold_ref = _approval_minimum(rule, params, action_fields, evidence)
    except (AttributeError, KeyError, TypeError, ValueError):
        return RuleCheck("UNKNOWN", reason_codes=("APPROVAL_CONDITION_UNPROVEN",))
    roles = tuple(sorted(params["roles"]))
    # The approval predicate starts only after the snapshot and threshold are usable.
    if on_predicate_call is not None:
        on_predicate_call()
    actors, refs = _eligible_approvals(approvals.witnesses, roles)
    if threshold_ref is not None:
        refs = tuple(sorted({*refs, threshold_ref}))
    assignments = _maximum_role_assignment(actors, roles)
    required = (("minimum", minimum), ("roles", roles))
    observed = (("distinct_eligible_actors", len(actors)), ("role_assignments", assignments))
    reasons = _approval_shortfalls(roles, minimum, len(actors), len(assignments))
    return RuleCheck("FAIL" if reasons else "PASS", observed, required, refs, reasons)


def _approval_obligation(rule, check, target):
    required = dict(check.required_value)
    observed = dict(check.observed_value)
    roles = required["roles"]
    missing = max(required["minimum"] - observed["distinct_eligible_actors"],
                  len(roles) - len(observed["role_assignments"]))
    return ApprovalObligation("APPROVAL_REQUIRED", rule.rule_id, rule.version,
                              target.action_id, target.revision_id, target.action_revision, target.payload_hash,
                              roles, missing, check.reason_codes, "RECORD_APPROVAL_FOR_REVISION")


def _evidence_failure(rule, evidence):
    for field in rule.inputs:
        facts = evidence.get(field.evidence_type)
        if facts is not None and facts.failure is not None:
            return facts.failure
    return None


def _rule_result(rule, prior, action_fields, evidence, effective_at, approvals, on_predicate_call):
    if any(prior.get(dependency) != "PASS" for dependency in rule.requires):
        return RuleCheck("UNKNOWN", reason_codes=("PREREQUISITE_UNPROVEN",))
    if rule.operator == _DISTINCT_APPROVALS:
        return _distinct_approvals(rule, approvals, action_fields, evidence, on_predicate_call)
    operation = _HANDLERS.get(rule.operator)
    if operation is None:
        return RuleCheck("UNKNOWN", reason_codes=("OPERATOR_UNAVAILABLE",))
    failure = _evidence_failure(rule, evidence)
    if failure is not None:
        return failure
    values, sources, problems = _inputs(rule, action_fields, evidence)
    if problems:
        return RuleCheck("UNKNOWN", input_refs=sources, reason_codes=problems)
    parameters = json.loads(rule.parameters)
    if on_predicate_call is not None:
        on_predicate_call()
    return operation(values, parameters, sources, effective_at)


def _outcome(outcomes):
    if "FAIL" in outcomes:
        return "FAIL"
    if outcomes and all(result == "PASS" for result in outcomes):
        return "PASS"
    return "UNKNOWN"


def evaluate_plan(plan: CompiledPlan, action_fields: Mapping, evidence: Mapping[str, SelectedEvidence], *,
                  session_id: str, required_binding: RevisionBinding | None = None,
                  approval_snapshot: "ApprovalSnapshot | None" = None,
                  approval_target: ApprovalTarget | None = None,
                  on_predicate_call: Callable[[], None] | None = None,
                  _verified_checks=None, _on_reuse=None) -> PlanEvaluation:
    """Evaluate typed facts and optionally observe actual predicate invocations in process."""
    context_ok = session_id == plan.session_id and _action_matches(plan, action_fields, required_binding)
    evidence_ok = isinstance(evidence, Mapping)
    resolved = _resolved_evidence(plan, evidence, required_binding) if context_ok and evidence_ok else {}
    context_error = "ACTION_CONTEXT_MISMATCH" if not context_ok else "EVIDENCE_INVALID"
    approvals = (_checked_approvals(plan, approval_target, approval_snapshot, required_binding)
                 if context_ok else _ApprovalFacts())
    prior = {}
    checks, obligations = [], []
    for rule in plan.rules:
        identity = rule.rule_id, rule.version
        cached = (_verified_checks.get(identity) if _verified_checks is not None and context_ok and evidence_ok
                  and all(prior.get(parent) == "PASS" for parent in rule.requires) else None)
        if cached is not None and rule.operator != _DISTINCT_APPROVALS:
            check = cached
            _on_reuse(identity)
        else:
            check = (_rule_result(rule, prior, action_fields, resolved, plan.effective_at, approvals, on_predicate_call)
                     if context_ok and evidence_ok else RuleCheck("UNKNOWN", reason_codes=(context_error,)))
        prior[identity] = check.outcome
        checks.append(DeclarativeCheck(rule.rule_id, rule.version, rule.rule_sha256, check))
        if rule.operator == _DISTINCT_APPROVALS and check.outcome == "FAIL":
            obligations.append(_approval_obligation(rule, check, approval_target))
    return PlanEvaluation(_outcome(prior.values()), tuple(checks), tuple(obligations))
