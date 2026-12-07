"""Pure compatibility checks for supplied v2 pack rule witnesses.

No planner, owner, or gateway calls this preparation module. Its proof inputs must
come from separately verified native snapshots before runtime integration.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from proofgate_evaluation.declarative import ApprovalTarget, CompiledPlan
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex, _text
from proofgate_graph.validation import utc_time
from proofgate_provenance.pack_contract import EvidenceCut


_FORMAT = "proofgate.pack-rule-fingerprint.v1-preview"
_DIGEST_PARTS = ("binding", "rule", "inputs", "prerequisites")
_PROOF_REQUIREMENTS = (("coverage", "COMPLETE"), ("authority", "VERIFIED"),
                       ("catalog", "RESOLVED"), ("index", "CURRENT"))


@dataclass(frozen=True)
class VersionWitness:
    reference: Ref
    sha256: str


@dataclass(frozen=True)
class EvidenceWitness:
    slot: str
    source: VersionWitness
    binding_sha256: str
    authority: tuple[VersionWitness, ...]
    valid_from: str
    valid_to: str | None = None


@dataclass(frozen=True)
class PrerequisiteWitness:
    rule_id: str
    version: int
    sha256: str
    outcome: str


@dataclass(frozen=True)
class RuleFingerprint:
    cut: EvidenceCut
    sha256: str
    binding: str
    rule: str
    inputs: str
    prerequisites: str
    valid_from: str
    valid_to: str | None
    prerequisites_pass: bool


@dataclass(frozen=True)
class ReuseProof:
    cut: EvidenceCut
    fingerprint_sha256: str
    coverage: str
    authority: str
    catalog: str
    index: str
    storage: str


@dataclass(frozen=True)
class ReuseReview:
    status: str
    reason: str | None = None


def _require(condition, code):
    if not condition:
        raise ValueError(code)


def _integer(value, minimum=1):
    _require(type(value) is int and minimum <= value < 2**63, "INVALID_SEQUENCE_OR_REVISION")
    return value


def _cut(value):
    _require(type(value) is EvidenceCut, "INVALID_EVIDENCE_CUT")
    _hex(value.workspace_id, 32)
    _text(value.session_id)
    _text(value.scope_id)
    return utc_time(value.effective_at), _integer(value.knowledge_cutoff_sequence, minimum=0)


def _digest(*fields):
    raw = json.dumps((_FORMAT, *fields), ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return sha256(raw.encode()).hexdigest()


def _stamp(instant):
    return None if instant is None else instant.isoformat().replace("+00:00", "Z")


def _window(start, end):
    start_at = utc_time(start)
    end_at = None if end is None else utc_time(end)
    _require(end_at is None or start_at < end_at, "EMPTY_VALIDITY_WINDOW")
    return start_at, end_at


def _version(value):
    _require(type(value) is VersionWitness and type(value.reference) is Ref, "INVALID_SOURCE_VERSION_WITNESS")
    _require(value.reference.label == "SourceVersion", "INVALID_SOURCE_VERSION_WITNESS")
    _text(value.reference.id)
    _hex(value.sha256, 64)
    return value.reference.id, value.sha256


def _input(value):
    _require(type(value) is EvidenceWitness and type(value.authority) is tuple, "INVALID_INPUT_WITNESS")
    _text(value.slot)
    _hex(value.binding_sha256, 64)
    authority = tuple(sorted(map(_version, value.authority)))
    _require(authority and len({row[0] for row in authority}) == len(authority), "INVALID_INPUT_AUTHORITY")
    start, end = _window(value.valid_from, value.valid_to)
    return value.slot, _version(value.source), value.binding_sha256, authority, _stamp(start), _stamp(end)


def _prerequisite(value):
    _require(type(value) is PrerequisiteWitness, "INVALID_PREREQUISITE_WITNESS")
    _text(value.rule_id)
    _hex(value.sha256, 64)
    _require(value.outcome in {"PASS", "FAIL", "UNKNOWN"}, "INVALID_PREREQUISITE_OUTCOME")
    return value.rule_id, _integer(value.version), value.sha256, value.outcome


def _declared(rule, inputs, prerequisites):
    _require(type(inputs) is tuple and type(prerequisites) is tuple, "INVALID_RULE_WITNESSES")
    evidence = tuple(sorted(map(_input, inputs)))
    antecedents = tuple(sorted(map(_prerequisite, prerequisites)))
    slots = sorted(field.slot for field in rule.inputs if field.evidence_type is not None)
    _require([row[0] for row in evidence] == slots, "RULE_INPUTS_UNPROVEN")
    _require(tuple(row[:2] for row in antecedents) == tuple(sorted(rule.requires)), "RULE_PREREQUISITES_UNPROVEN")
    return evidence, antecedents


def _binding(plan, target):
    _require(type(target) is ApprovalTarget, "INVALID_ACTION_BINDING")
    for name in (plan.pack_id, plan.action_type, target.action_id, target.revision_id):
        _text(name)
    if plan.environment is not None:
        _text(plan.environment)
    _hex(target.payload_hash, 64)
    _hex(plan.pack_digest, 64)
    return _digest(plan.workspace_id, plan.session_id, plan.scope_id, plan.action_type, plan.environment,
                   plan.pack_id, _integer(plan.pack_version), plan.pack_digest,
                   target.action_id, target.revision_id, _integer(target.action_revision), target.payload_hash)


def _compiled_contract(plan, rule, evaluator_version, coverage_contract_sha256):
    _text(evaluator_version)
    _hex(rule.rule_sha256, 64)
    _hex(coverage_contract_sha256, 64)
    fields = tuple((field.slot, field.evidence_type, field.name, field.schema.hex()) for field in rule.inputs)
    kinds = {field.evidence_type for field in rule.inputs if field.evidence_type is not None}
    origins = tuple(sorted((kind, tuple(sorted(methods))) for kind, methods in plan.evidence_origins if kind in kinds))
    return _digest(rule.rule_id, _integer(rule.version), rule.rule_sha256, rule.operator, evaluator_version,
                   fields, rule.parameters.hex(), rule.selector.hex(), origins, coverage_contract_sha256)


def _horizon(inputs, start, end):
    controls = (_window(start, end), *(_window(row[-2], row[-1]) for row in inputs))
    latest_start = max(item[0] for item in controls)
    earliest_end = min((item[1] for item in controls if item[1] is not None), default=None)
    _require(earliest_end is None or latest_start < earliest_end, "EMPTY_VALIDITY_WINDOW")
    return _stamp(latest_start), _stamp(earliest_end)


def fingerprint_rule(plan: CompiledPlan, target: ApprovalTarget, rule_id: str, *, inputs, prerequisites,
                     valid_from: str, valid_to: str | None, coverage_contract_sha256: str,
                     evaluator_version: str) -> RuleFingerprint:
    """Build a rule identity from an exact selected plan and its independently reviewed inputs."""
    _require(type(plan) is CompiledPlan, "COMPILED_PLAN_REQUIRED")
    cut = EvidenceCut(plan.workspace_id, plan.session_id, plan.scope_id, plan.effective_at,
                      plan.knowledge_cutoff_sequence)
    _cut(cut)
    rules = tuple(rule for rule in plan.rules if rule.rule_id == rule_id)
    _require(len(rules) == 1, "EXACT_RULE_REQUIRED")
    rule, = rules
    _require(rule.operator != ("distinct_approvals", 1), "APPROVAL_LEDGER_REQUIRES_FRESH_EVALUATION")
    evidence, antecedents = _declared(rule, inputs, prerequisites)
    parts = (_binding(plan, target), _compiled_contract(plan, rule, evaluator_version, coverage_contract_sha256),
             _digest(evidence), _digest(antecedents))
    horizon = _horizon(evidence, valid_from, valid_to)
    checked = all(row[-1] == "PASS" for row in antecedents)
    return RuleFingerprint(cut, _digest(*parts, *horizon, checked), *parts, *horizon, checked)


def _match_proof(fingerprint, proof):
    if type(proof) is not ReuseProof:
        return "PROOF_MISSING"
    try:
        if _cut(proof.cut) != _cut(fingerprint.cut) or proof.cut != fingerprint.cut:
            return "PROOF_BINDING_CHANGED"
    except ValueError:
        return "PROOF_BINDING_CHANGED"
    if proof.fingerprint_sha256 != fingerprint.sha256:
        return "PROOF_BINDING_CHANGED"
    return next((key.upper() + "_UNPROVEN" for key, expected in _PROOF_REQUIREMENTS
                 if getattr(proof, key) != expected), None)


def _read_fingerprint(value):
    instant, sequence = _cut(value.cut)
    start, end = _window(value.valid_from, value.valid_to)
    parts = tuple(getattr(value, field) for field in _DIGEST_PARTS)
    for part in parts:
        _hex(part, 64)
    _require(type(value.prerequisites_pass) is bool, "INVALID_FINGERPRINT")
    _require(value.sha256 == _digest(*parts, value.valid_from, value.valid_to, value.prerequisites_pass),
             "INVALID_FINGERPRINT")
    return instant, sequence, start <= instant and (end is None or instant < end)


def _compatibility(previous, current):
    try:
        old_at, old_sequence, old_valid = _read_fingerprint(previous)
        new_at, new_sequence, new_valid = _read_fingerprint(current)
    except (TypeError, ValueError):
        return "FINGERPRINT_INVALID"
    if old_at > new_at or old_sequence > new_sequence:
        return "CUT_REGRESSION"
    for field in _DIGEST_PARTS:
        if getattr(previous, field) != getattr(current, field):
            return field.upper() + "_CHANGED"
    if not (old_valid and new_valid):
        return "OUTSIDE_VALIDITY"
    if not (previous.prerequisites_pass and current.prerequisites_pass):
        return "PREREQUISITE_UNPROVEN"
    if previous.sha256 != current.sha256:
        return "HORIZON_CHANGED"
    return None


def inspect_rule_reuse(outcome, previous, current, *, prior_proof, current_proof) -> ReuseReview:
    """Assess compatibility only. COMPATIBLE does not dispatch or authorize anything."""
    proofs = prior_proof, current_proof
    if any(type(proof) is ReuseProof and proof.storage != "OK" for proof in proofs):
        return ReuseReview("ABSTAIN", "STORAGE_UNVERIFIED")
    if outcome != "PASS":
        return ReuseReview("RECOMPUTE", "PREVIOUS_NOT_PASS")
    if type(previous) is not RuleFingerprint or type(current) is not RuleFingerprint:
        return ReuseReview("RECOMPUTE", "FINGERPRINT_MISSING")
    issue = (_compatibility(previous, current) or _match_proof(previous, prior_proof)
             or _match_proof(current, current_proof))
    return ReuseReview("RECOMPUTE", issue) if issue else ReuseReview("COMPATIBLE")
