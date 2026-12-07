"""Compare independently produced evaluation evidence at the same logical target."""

from collections.abc import Mapping
from dataclasses import dataclass
import json

from proofgate_evaluation.model import EvaluationResult
from proofgate_graph.history import Ref, _validate_ref
from proofgate_graph.validation import utc_time


_TWIN_LABELS = frozenset({"Action", "PurchaseProposal", "Approval"})
_Context = tuple[str, int]


@dataclass(frozen=True)
class Difference:
    field: str
    selective: object
    full: object


@dataclass(frozen=True)
class ComparisonReport:
    differences: tuple[Difference, ...]
    selective_context: _Context
    full_context: _Context
    retained_at: _Context | None = None

    @property
    def equivalent(self) -> bool:
        return not self.differences


def compare_evaluations(
    selective: EvaluationResult, full: EvaluationResult, *,
    full_to_selective: Mapping[Ref, Ref] | None = None,
    session_pair: tuple[str, str] | None = None,
    retained_at: _Context | None = None,
) -> ComparisonReport:
    """Compare durable facts. Retention at a later target must be proved before calling."""
    aliases = _aliases(full_to_selective)
    if session_pair is not None and session_pair != (full.decision.session_id, selective.decision.session_id):
        raise ValueError("Twin session alignment does not match the recorded evaluations")

    left_context, right_context = _recorded_context(selective), _recorded_context(full)
    target = _retention_target(selective, left_context, right_context, retained_at)
    left = _fields(selective, {}, None, target, include_evaluated_at=target is None)
    right = _fields(full, aliases, session_pair, None, include_evaluated_at=target is None)
    differences = tuple(
        Difference(field, left.get(field), right.get(field))
        for field in sorted(left.keys() | right.keys())
        if field not in left or field not in right or left[field] != right[field]
    )
    return ComparisonReport(differences, left_context, right_context, retained_at)


def _aliases(values: Mapping[Ref, Ref] | None) -> dict[Ref, Ref]:
    aliases = {} if values is None else dict(values)
    for full_ref, selective_ref in aliases.items():
        _validate_ref(full_ref)
        _validate_ref(selective_ref)
        if full_ref.label != selective_ref.label or full_ref.label not in _TWIN_LABELS:
            raise ValueError("Only verified twin action, proposal, and approval identities may be aligned")
    if len(set(aliases.values())) != len(aliases):
        raise ValueError("Twin reference alignment must be one-to-one")
    return aliases


def _recorded_context(result: EvaluationResult) -> _Context:
    record = result.decision
    _checked_context((record.effective_at, record.knowledge_cutoff_sequence))
    return record.effective_at, record.knowledge_cutoff_sequence


def _checked_context(values: _Context):
    stamp, cutoff = values
    if type(cutoff) is not int or cutoff < 0:
        raise ValueError("An exact nonnegative knowledge cutoff is required")
    return utc_time(stamp), cutoff


def _retention_target(selective, left_context, right_context, retained_at):
    if retained_at is None:
        return None
    target_stamp, target_cutoff = _checked_context(retained_at)
    stamp, cutoff = _checked_context(left_context)
    if (target_stamp, target_cutoff) != _checked_context(right_context):
        raise ValueError("Retention target must equal the full evaluation's logical context")
    if stamp > target_stamp or cutoff > target_cutoff:
        raise ValueError("Retention cannot precede the historical decision's context")
    coverage = selective.coverage
    coverage_context = coverage.effective_at, coverage.knowledge_cutoff_sequence
    if not coverage.complete or not coverage.durable or coverage_context != left_context:
        raise ValueError("Retention requires complete durable coverage at the recorded context")
    return _stamp(retained_at[0]), target_cutoff


def _stamp(value: str | None) -> str | None:
    return None if value is None else utc_time(value).isoformat().replace("+00:00", "Z")


class _References:
    def __init__(self, result, aliases, session_pair):
        self.decision_id = result.decision.decision_id
        self.checks = {row.check_id: (row.rule_id, row.rule_revision, row.evaluator_version) for row in result.checks}
        self.aliases = aliases
        self.session_pair = session_pair
        self._seen = {}
        if len(self.checks) != len(result.checks) or len({row.rule_id for row in result.checks}) != len(result.checks):
            raise ValueError("Evaluation checks must have unique identities and rules")

    def session(self, identifier):
        if self.session_pair is not None and identifier == self.session_pair[0]:
            return self.session_pair[1]
        return identifier

    def reference(self, ref: Ref) -> tuple[str, ...]:
        normalized = self._key(ref)
        if self._seen.setdefault(normalized, ref) != ref:
            raise ValueError("Twin alignment would merge distinct graph references")
        return normalized

    def _key(self, ref: Ref) -> tuple[str, ...]:
        if ref.label == "Decision" and ref.id == self.decision_id:
            return "Decision", "CURRENT"
        if ref.label == "CheckResult" and ref.id in self.checks:
            return "CheckResult", "RULE", *self.checks[ref.id]
        alias = self.aliases.get(ref, ref)
        return alias.label, "ID", alias.id

    def references(self, records: tuple[Ref, ...]):
        return tuple(sorted(map(self.reference, records)))

    def edge(self, edge):
        return self.reference(edge.source), edge.relation, self.reference(edge.target)


def _decision_fields(result, refs, target, include_evaluated_at):
    record = result.decision
    stamp, cutoff = target or (_stamp(record.effective_at), record.knowledge_cutoff_sequence)
    fields = {
        "status": result.status,
        "decision.status": record.status,
        "decision.action_id": refs.reference(Ref("Action", record.action_id)),
        "decision.session_id": refs.session(record.session_id),
        "decision.action_revision": record.action_revision,
        "decision.payload_hash": record.payload_hash,
        "decision.evaluator_version": record.evaluator_version,
        "decision.effective_at": stamp,
        "decision.knowledge_cutoff_sequence": cutoff,
        "decision.evaluation_principal_id": record.evaluation_principal_id,
        "decision.evaluation_operation": record.evaluation_operation,
        "decision.evaluation_authority_refs": tuple(sorted(record.evaluation_authority_refs)),
        "decision.dependencies": refs.references(record.dependencies),
        "decision.scope_revision_ids": tuple(sorted(record.scope_revision_ids)),
        "decision.reason_codes": tuple(sorted(record.reason_codes)),
        "decision.coverage_status": record.coverage_status,
        "policy_versions": tuple(sorted(result.policy_versions)),
        "evidence_version_ids": tuple(sorted(result.evidence_version_ids)),
    }
    if include_evaluated_at:
        fields["decision.evaluated_at"] = _stamp(record.evaluated_at)
    return fields


def _check_fields(result, refs):
    fields = {"checks.rules": tuple(sorted(row.rule_id for row in result.checks))}
    for check in result.checks:
        prefix = f"checks[{check.rule_id}]"
        fields.update({
            f"{prefix}.session_id": refs.session(check.session_id),
            f"{prefix}.rule_revision": check.rule_revision,
            f"{prefix}.evaluator_version": check.evaluator_version,
            f"{prefix}.outcome": check.outcome,
            f"{prefix}.observed_value": _json_value(check.observed_value),
            f"{prefix}.required_value": _json_value(check.required_value),
            f"{prefix}.reason_codes": tuple(sorted(check.reason_codes)),
            f"{prefix}.dependencies": refs.references(check.dependencies),
        })
    return fields


def _json_value(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _coverage_fields(report, refs, target):
    stamp, cutoff = target or (_stamp(report.effective_at), report.knowledge_cutoff_sequence)
    fields = {
        "coverage.action_id": refs.reference(Ref("Action", report.action_id)),
        "coverage.session_id": refs.session(report.session_id),
        "coverage.action_revision": report.action_revision,
        "coverage.payload_hash": report.payload_hash,
        "coverage.effective_at": stamp,
        "coverage.knowledge_cutoff_sequence": cutoff,
        "coverage.scope_revisions": tuple(sorted(report.scope_revisions)),
        "coverage.checker_version": report.checker_version,
        "coverage.rule_versions": tuple(sorted(report.rule_versions)),
        "coverage.limitations": tuple(sorted(report.limitations)),
        "coverage.complete": report.complete,
        "coverage.durable": report.durable,
        "coverage.validated_paths": tuple(sorted(tuple(map(refs.edge, path)) for path in report.validated_paths)),
    }
    for kind in ("expected_edges", "observed_edges", "missing_edges", "mismatched_refs"):
        fields[f"coverage.{kind}"] = tuple(sorted(map(refs.edge, getattr(report, kind))))
    return fields


def _fields(result, aliases, sessions, target, include_evaluated_at):
    refs = _References(result, aliases, sessions)
    return {
        **_decision_fields(result, refs, target, include_evaluated_at),
        **_check_fields(result, refs),
        **_coverage_fields(result.coverage, refs, target),
    }
