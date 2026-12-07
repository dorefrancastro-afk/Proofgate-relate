"""Select reuse from verified native inputs before invoking business checks."""

from dataclasses import asdict, dataclass, replace
from graphlib import TopologicalSorter
from hashlib import sha256
import json

from proofgate_evaluation import planning as pg11
from proofgate_evaluation.model import EVALUATOR_VERSION
from proofgate_evaluation.rules import RuleCheck, check_amount
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import RecordCheckResult
from proofgate_graph.validation import utc_time
from proofgate_provenance.contracts import _source_ref, action_target
from proofgate_provenance.model import CoveragePlan
from proofgate_provenance.routes import RouteEdge


@dataclass(frozen=True)
class EvidenceFingerprint:
    label: str
    id: str
    digest: str
    valid_from: str | None = None
    valid_to: str | None = None


@dataclass(frozen=True)
class ReuseFingerprint:
    rule_id: str
    rule_revision: str
    evaluator_version: str
    action_revision: int
    payload_hash: str
    scope_revision_id: str
    scope_digest: str
    inputs: tuple[EvidenceFingerprint, ...]
    prerequisite_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class RevalidationPlan(pg11.EvaluationPlan):
    reused_check_ids: tuple[str, ...]
    recomputed_check_ids: tuple[str, ...]
    reuse_rejections: tuple[tuple[str, str], ...]
    fingerprints: dict


@dataclass(frozen=True)
class _Source:
    resolution: object
    version: object
    expected: tuple[Ref, ...]
    conflict_observed: tuple[Ref, ...] = ()


@dataclass(frozen=True)
class _Context:
    reader: object
    action: dict
    proposal: dict
    payload: dict
    target: Ref
    resolved: object
    now: object
    cutoff: int
    anchors: tuple
    authority_ids: tuple
    decision_id: str

    @property
    def history(self):
        return self.reader.history

    @property
    def scope(self):
        return self.resolved.bundle.scope_revision_id

    @property
    def revision(self):
        return self.scope or "unresolved-scope"


def _digest(value):
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return sha256(raw.encode("utf-8")).hexdigest()


def _interval(evidence, now):
    if evidence.valid_from is None:
        return evidence.valid_to is None and evidence.label not in {"SourceVersion", "Approval"}
    try:
        start = utc_time(evidence.valid_from)
        end = utc_time(evidence.valid_to) if evidence.valid_to is not None else None
        return start <= now and (end is None or now < end)
    except (TypeError, ValueError):
        return False


def _input_change(prior, current, now):
    identities = lambda entries: tuple((entry.label, entry.id) for entry in entries)
    if identities(prior.inputs) != identities(current.inputs):
        return "INPUT_REFS_CHANGED"
    if tuple(item.digest for item in prior.inputs) != tuple(item.digest for item in current.inputs):
        return "INPUT_HASH_CHANGED"
    for before, after in zip(prior.inputs, current.inputs, strict=True):
        if (before.valid_from, before.valid_to) != (after.valid_from, after.valid_to):
            return "TEMPORAL_CONDITION_CHANGED"
        if not _interval(after, now):
            return "TEMPORAL_CONDITION_CHANGED"
    if prior.prerequisite_ids != current.prerequisite_ids:
        return "DEPENDENCY_CHANGED"
    return None


def _contract_change(prior, current):
    groups = (
        ("PAYLOAD_CHANGED", ("action_revision", "payload_hash")),
        ("SCOPE_CHANGED", ("scope_revision_id", "scope_digest")),
        ("RULE_CHANGED", ("rule_id", "rule_revision")),
        ("EVALUATOR_CHANGED", ("evaluator_version",)),
    )
    for reason, fields in groups:
        if any(getattr(prior, field) != getattr(current, field) for field in fields):
            return reason
    return None


def reuse_rejection(previous_outcome, prior, current, now):
    """Return a stable reason when an immutable PASS is ineligible."""
    if previous_outcome != "PASS":
        return "CHECK_NOT_PASS"
    if prior is None:
        return "FINGERPRINT_MISSING"
    if current is None:
        return "EVIDENCE_UNAVAILABLE"
    return _contract_change(prior, current) or _input_change(prior, current, now)


def _stored_fingerprint(value):
    if isinstance(value, ReuseFingerprint):
        return value
    if not isinstance(value, dict):
        return None
    try:
        inputs = tuple(EvidenceFingerprint(**item) for item in value["inputs"])
        return ReuseFingerprint(
            **{name: item for name, item in value.items() if name not in {"inputs", "prerequisite_ids"}},
            inputs=inputs, prerequisite_ids=tuple(value["prerequisite_ids"]),
        )
    except (KeyError, TypeError, ValueError):
        return None


def _source_input(context, rule):
    resolution = context.resolved.by_rule.get(rule, pg11._MISSING_SOURCE)
    reference = _source_ref(resolution)
    version = pg11._source_version(context.reader, reference)
    if resolution.status == "CONFLICT":
        observed, expected = pg11._conflict_candidates(
            context.reader, resolution, rule.upper(), context.proposal["scope_id"],
        )
        return _Source(resolution, version, expected, observed)
    expected = () if reference is None else (reference,)
    return _Source(resolution, version, expected)


def _scope_digest(history, scope):
    if scope is None:
        return None
    ref = Ref("ScopeRegistry", scope)
    row = history.get(ref)
    if row is None:
        return None
    links = sorted((item.target.label, item.target.id) for item in history.links(ref, "REQUIRES"))
    return _digest((row, links))


def _version_evidence(version):
    return EvidenceFingerprint(
        "SourceVersion", version.source_version_id, _digest(asdict(version)),
        version.valid_from, version.valid_to,
    )


def resolved_source_fingerprint(reader, resolution, version):
    """Capture the resolved input and the immutable authority behind its publication."""
    if resolution.status != "RESOLVED" or version is None:
        return None
    if version.source_version_id != resolution.selected_version_id:
        return None
    evidence = [_version_evidence(version)]
    for identity in sorted(set(resolution.authority_version_ids)):
        witness = pg11._source_version(reader, Ref("SourceVersion", identity))
        if witness is None or witness.kind != "AUTHORITY":
            return None
        evidence.append(_version_evidence(witness))
    return tuple(sorted(set(evidence), key=lambda item: (item.label, item.id)))


def _fingerprint(context, rule, source, prerequisites, scope_digest):
    if scope_digest is None:
        return None
    evidence = () if rule == "payload" else resolved_source_fingerprint(
        context.reader, source.resolution, source.version,
    )
    if evidence is None:
        return None
    proposal = EvidenceFingerprint(context.target.label, context.target.id, context.action["payload_hash"])
    return ReuseFingerprint(
        rule, context.revision, EVALUATOR_VERSION, context.action["action_revision"],
        context.action["payload_hash"], context.scope, scope_digest, (proposal, *evidence),
        tuple(ref.id for ref in prerequisites),
    )


def _prior_decision_rejection(previous, context):
    decision = previous.decision
    if decision.session_id != context.history.session_id:
        return "SESSION_MISMATCH"
    current = (context.action["action_id"], context.action["action_revision"], context.action["payload_hash"])
    if (decision.action_id, decision.action_revision, decision.payload_hash) != current:
        return "PAYLOAD_CHANGED"
    if not previous.coverage.complete:
        return "PRIOR_COVERAGE_INCOMPLETE"
    if decision.scope_revision_ids != (context.scope,):
        return "SCOPE_CHANGED"
    return None


def _prior_check(previous, rule, context):
    if previous is None:
        return None, "NO_PRIOR_CHECK"
    rejection = _prior_decision_rejection(previous, context)
    if rejection is not None:
        return None, rejection
    checks = [check for check in previous.checks if check.rule_id == rule]
    if len(checks) != 1:
        return None, "NO_PRIOR_CHECK"
    check = checks[0]
    if check.session_id != context.history.session_id:
        return None, "SESSION_MISMATCH"
    return check, None


def _legacy_payload(check, rule, context, fingerprint):
    if rule != "payload" or check.dependencies != (context.target,):
        return None
    amount = context.proposal["amount_cents"]
    if check.observed_value != amount or check.required_value != amount:
        return None
    return fingerprint


def _rejection_for_check(check, context, source):
    if check.rule_revision != context.revision:
        return "RULE_CHANGED"
    if check.evaluator_version != EVALUATOR_VERSION:
        return "EVALUATOR_CHANGED"
    if check.outcome != "PASS":
        return "CHECK_NOT_PASS"
    if source is None or source.resolution.status == "RESOLVED":
        return None
    if source.resolution.status == "EXPIRED":
        return "TEMPORAL_CONDITION_CHANGED"
    return next(iter(source.resolution.reasons), "EVIDENCE_UNAVAILABLE")


def _historical_match(previous, saved, context, rule, fingerprint, required_inputs, source):
    check, reason = _prior_check(previous, rule, context)
    if reason is not None:
        return None, reason
    reason = _rejection_for_check(check, context, source)
    if reason is not None:
        return None, reason
    old = _stored_fingerprint(saved.get(check.check_id)) if check.check_id in saved else (
        _legacy_payload(check, rule, context, fingerprint)
    )
    reason = reuse_rejection(check.outcome, old, fingerprint, context.now)
    if reason is None and set(check.dependencies) != set(required_inputs):
        reason = "INPUT_REFS_CHANGED"
    return (check if reason is None else None), reason


def _evaluate(context, rule, source, evaluated):
    if source is not None:
        result = pg11._SOURCE_CHECKS[rule](context.payload, source.resolution, source.version)
        if source.conflict_observed:
            observed = tuple(sorted(set((*result.input_refs, *source.conflict_observed))))
            result = replace(result, input_refs=observed)
        return result, source.expected
    if rule == "payload":
        return check_amount(context.payload, context.proposal["amount_cents"]), ()
    if rule == "operation":
        return pg11._operation_check(context.history, context.authority_ids)
    if rule == "distinct_approvals":
        return pg11._approval_check(
            context.reader, context.action, evaluated["policy"], context.now, context.cutoff, context.anchors,
        )
    return RuleCheck("UNKNOWN", reason_codes=("RULE_UNKNOWN",)), ()


def _rules(context):
    known = set(pg11._SOURCE_CHECKS) | {"payload", "distinct_approvals", "operation"}
    for rule in sorted(pg11._unknown_rules(context.resolved.by_rule)):
        identity = rule
        while identity in known:
            identity = "scope:" + identity
        known.add(identity)
    links = {rule: pg11._CHECK_LINKS.get(rule, ()) for rule in sorted(known)}
    return TopologicalSorter(links).static_order()


def _record(context, rule, outcome, references):
    identity = pg11._identity("evaluation-check", context.history.session_id, context.decision_id, rule)
    stamp = pg11._iso(context.now)
    return RecordCheckResult(
        identity, rule, context.revision, EVALUATOR_VERSION, outcome.outcome,
        stamp, stamp, context.cutoff, tuple(sorted(set((*references, *outcome.input_refs)))),
        tuple(sorted(set(outcome.reason_codes))), outcome.observed_value, outcome.required_value,
    )


def _rule_reuse(context, rule, previous, saved, source, prerequisites, scope_digest):
    if rule == "operation":
        return None, "OPERATION_AUTHORIZATION_RECHECKED", None
    if rule == "distinct_approvals":
        return None, "APPROVAL_LEDGER_RECHECKED", None
    if source is None and rule != "payload":
        return None, "RULE_UNKNOWN", None
    witness = _fingerprint(context, rule, source, prerequisites, scope_digest)
    source_refs = () if source is None else source.expected
    check, reason = _historical_match(
        previous, saved, context, rule, witness, (context.target, *prerequisites, *source_refs), source,
    )
    return check, reason, witness


def _select(context, previous, saved):
    scope_digest = _scope_digest(context.history, context.scope)
    evaluated, fingerprints, edges = {}, {}, set()
    reused, recomputed, rejected = [], [], []
    for rule in _rules(context):
        parent = pg11._CHECK_LINKS.get(rule, ())
        prerequisites = tuple(Ref("CheckResult", evaluated[name].check_id) for name in parent)
        common = (context.target, *prerequisites)
        source = _source_input(context, rule) if rule in pg11._SOURCE_CHECKS else None
        check, reason, witness = _rule_reuse(context, rule, previous, saved, source, prerequisites, scope_digest)
        if check is None:
            result, independent = _evaluate(context, rule, source, evaluated)
            check = _record(context, rule, result, common)
            recomputed.append(check.check_id)
            rejected.append((rule, reason))
        else:
            independent = () if source is None else source.expected
            reused.append(check.check_id)
        if witness is not None and check.outcome == "PASS":
            fingerprints[check.check_id] = asdict(witness)
        evaluated[rule] = check
        edges.update(RouteEdge(Ref("CheckResult", check.check_id), "DEPENDS_ON", ref)
                     for ref in set((*common, *independent)))
    return tuple(evaluated.values()), edges, tuple(reused), tuple(recomputed), tuple(rejected), fingerprints


def plan_revalidation(
    reader, action_id, action_revision, payload_hash, now, cutoff, anchors,
    evaluation_authority_ids, decision_id, previous, prior_fingerprints=None,
):
    """Plan each check inside the coordinator's native Relate transaction."""
    history = reader.history
    action, target, proposal = action_target(history, action_id, action_revision, payload_hash)
    payload = json.loads(proposal["canonical_payload"])
    resolved = pg11._requirements(reader, action, proposal["scope_id"], now, cutoff, anchors, False)
    context = _Context(
        reader, action, proposal, payload, target, resolved, now, cutoff,
        tuple(anchors), tuple(evaluation_authority_ids), decision_id,
    )
    checks, edges, reused, recomputed, rejected, fingerprints = _select(
        context, previous, prior_fingerprints or {},
    )
    scopes = (context.scope,) if context.scope is not None else ()
    limitations = pg11._planning_limits(resolved, checks, pg11._history_limits(history, action))
    coverage = CoveragePlan(
        action_id, action_revision, payload_hash, history.session_id, pg11._iso(now), cutoff, scopes,
        tuple(sorted(Ref("CheckResult", check.check_id) for check in checks)), tuple(sorted(edges)),
        limitations=limitations,
        rule_versions=tuple((check.rule_id, check.rule_revision, check.evaluator_version) for check in checks),
    )
    evidence = sorted({ref.id for check in checks for ref in check.dependencies if ref.label == "SourceVersion"})
    return RevalidationPlan(
        checks, coverage, scopes, pg11._policy_versions(resolved.by_rule), tuple(evidence),
        reused, recomputed, rejected, fingerprints,
    )
