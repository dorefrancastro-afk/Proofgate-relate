"""Compare v2 VERIFY observations against independently supplied route contracts."""
from dataclasses import dataclass
from typing import Literal

from proofgate_evaluation.model import decision_status
from proofgate_evaluation.pack_decisions import CheckReplyBinding, PackDecision, _digest, _json
from proofgate_evaluation.rules import RuleCheck
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex, _text
from proofgate_packs.catalog import _rule_reference
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan, PlannedCheck, SelectorDependency
from proofgate_provenance.pack_coverage import PackRouteComparison, validate_complete_verify_routes
from proofgate_provenance.routes import RouteEdge

from .comparison import Difference, _checked_context, _json_value
from .pack_semantics import _cut, _integer


_RuleIdentity = tuple[str, int, str]
_PackIdentity = tuple[str, int, str, str]


@dataclass(frozen=True)
class PackComparisonTarget:
    """Case coordinates projected from an independently fixed comparison plan."""

    candidate_sha: str
    candidate_tree: str
    oracle_sha256: str
    cut: EvidenceCut
    action: Ref
    revision: Ref
    action_revision: int
    payload_hash: str
    pack: _PackIdentity
    expected_rules: tuple[_RuleIdentity, ...]


@dataclass(frozen=True)
class PackObservationReference:
    """Caller-supplied reference to one observation and its VERIFY authority."""

    candidate_sha: str
    candidate_tree: str
    oracle_sha256: str
    decision: Ref
    artifact_sha256: str
    authority_refs: tuple[Ref, ...]


@dataclass(frozen=True)
class PackComparisonReport:
    differences: tuple[Difference, ...]
    observations_match: bool | None
    oracle_sha256: str | None
    target: PackComparisonTarget | None
    selective_cut: EvidenceCut | None
    full_cut: EvidenceCut | None
    selective_ref: PackObservationReference | None
    full_ref: PackObservationReference | None
    limitations: tuple[str, ...]

    @property
    def status(self) -> Literal["DOCUMENTARY_MATCH", "DIFFERENT", "INDETERMINATE"]:
        if self.limitations or self.observations_match is None:
            return "INDETERMINATE"
        return "DOCUMENTARY_MATCH" if self.observations_match else "DIFFERENT"

    @property
    def equivalent(self) -> bool:
        """Whether the supplied complete documents agree at their declared target."""
        return self.status == "DOCUMENTARY_MATCH"

    @property
    def selective_context(self) -> tuple[str, int] | None:
        return _logical_context(self.selective_cut)

    @property
    def full_context(self) -> tuple[str, int] | None:
        return _logical_context(self.full_cut)


def _logical_context(cut):
    return (cut.effective_at, cut.knowledge_cutoff_sequence) if cut is not None else None


def _pack_identity(contract):
    return contract.pack_id, contract.pack_version, contract.pack_digest, contract.scope_revision


def _subject(result, contract):
    if type(result) is not PackDecision or type(contract) is not PackCoveragePlan:
        raise ValueError("Pack decision and independent route contract required")
    _cut(contract.cut)
    _hex(result.payload_hash, 64)
    _hex(contract.pack_digest, 64)
    _text(contract.pack_id)
    _text(contract.scope_revision)
    _integer(contract.pack_version)
    _integer(result.action_revision)
    _integer(contract.action_revision)
    observed = (Ref("Action", result.action_id), Ref("ActionRevision", result.revision_id),
                Ref("Decision", result.decision_id), result.action_revision, result.payload_hash,
                result.effective_at, result.knowledge_cutoff_sequence)
    expected = (contract.root, contract.revision, contract.decision, contract.action_revision, contract.payload_hash,
                contract.cut.effective_at, contract.cut.knowledge_cutoff_sequence)
    if observed != expected:
        raise ValueError("Decision does not bind the declared action revision and cut")
    _checked_context((result.effective_at, result.knowledge_cutoff_sequence))
    return observed


def _rule(row):
    if type(row) is not PlannedCheck or row.check.label != "CheckResult" or row.rule.label != "RuleVersion":
        raise ValueError("Invalid planned check identity")
    _text(row.rule_id)
    _hex(row.rule_sha256, 64)
    _integer(row.rule_version)
    return row.rule_id, row.rule_version, row.rule_sha256


class _References:
    def __init__(self, contract):
        self.decision = contract.decision
        self.checks = {item.check: _rule(item) for item in contract.checks}
        if len(self.checks) != len(contract.checks) or len(set(self.checks.values())) != len(self.checks):
            raise ValueError("Check identities and catalog rules must be one-to-one")
        for item in contract.checks:
            identity = _rule_reference(contract.pack_id, item.rule_id, item.rule_version).identity
            if item.rule != Ref("RuleVersion", identity):
                raise ValueError("Rule reference does not match the planned catalog identity")

    def ref(self, value):
        if type(value) is not Ref:
            raise ValueError("Invalid reference")
        _text(value.label)
        _text(value.id)
        # Keep generated aliases in a separate namespace from stored graph IDs.
        if value == self.decision:
            return value.label, "compared-decision", ()
        if value in self.checks:
            return value.label, "compared-check", self.checks[value]
        return value.label, "native", (value.id,)

    def edge(self, edge):
        return self.ref(edge.source), edge.relation, self.ref(edge.target)

    def edges(self, edges):
        return tuple(sorted(map(self.edge, edges)))


def _check(body, refs):
    if type(body) is not dict or body.keys() != RuleCheck.__dataclass_fields__.keys():
        raise ValueError("Invalid native check body")
    if body["outcome"] not in {"PASS", "FAIL", "UNKNOWN"}:
        raise ValueError("Invalid native check outcome")
    dependencies = tuple(sorted(map(refs.ref, _input_refs(body))))
    return (body["outcome"], _json_value(body["observed_value"]), _json_value(body["required_value"]),
            tuple(sorted(body["reason_codes"])), dependencies)


def _input_refs(body):
    return tuple(Ref(**item) for item in body["input_refs"])


def _checks(result, contract, refs):
    return tuple(sorted(
        (_rule(item), _check(body, refs), refs.ref(item.rule),
         tuple(sorted(map(refs.ref, item.authority_refs))), tuple(sorted(map(refs.ref, item.event_refs))))
        for item, body in zip(contract.checks, result.checks, strict=True)
    ))


def _coverage(report, refs):
    if type(report) is not PackRouteComparison:
        raise ValueError("Native route comparison required")
    fields = ("expected_edges", "observed_edges", "missing_edges", "unexpected_edges", "reversed_edges")
    routes = {"coverage." + key: refs.edges(getattr(report, key)) for key in fields}
    return routes | {
        "coverage.mismatched_refs": tuple(sorted(map(refs.ref, report.mismatched_refs))),
        "coverage.paths": tuple(sorted(tuple(map(refs.edge, path)) for path in report.validated_paths)),
        "coverage.limitations": tuple(sorted(report.limitations)),
        "coverage.complete": report.complete,
    }


def _selector_contract(contract, refs):
    version, dependencies = contract.coverage_version, contract.selector_dependencies
    if (type(version) is not int or version not in (1, 2) or type(dependencies) is not tuple
            or (version == 1 and dependencies)):
        return None

    edges = set(contract.expected_edges)
    by_slot = {}
    try:
        for item in dependencies:
            if (type(item) is not SelectorDependency or item.check not in refs.checks
                    or any(type(ref) is not Ref or ref.label != "SourceVersion"
                           or RouteEdge(item.check, "DEPENDS_ON", ref) not in edges
                           for ref in (item.child, item.parent))):
                return None
            _integer(item.depth, minimum=0)
            for value in (item.input_slot, item.child_type, item.parent_type, item.selector_field):
                _text(value)
            _hex(item.child_sha256, 64)
            _hex(item.parent_sha256, 64)
            child = item.child_type, refs.ref(item.child), item.child_sha256
            parent = item.parent_type, refs.ref(item.parent), item.parent_sha256
            slot = refs.ref(item.check), item.input_slot
            by_slot.setdefault(slot, []).append((item.depth, child, parent, item.selector_field))
    except (TypeError, ValueError):
        return None

    chains = []
    for slot, items in sorted(by_slot.items()):
        chain = sorted(items)
        if any(item[0] != depth or (depth and chain[depth - 1][2] != item[1])
               for depth, item in enumerate(chain)):
            return None
        chains.append((slot, tuple(chain)))
    return version, tuple(chains)


def _fields(result, contract):
    refs = _References(contract)
    action, revision, _, version, payload, stamp, sequence = _subject(result, contract)
    cut = contract.cut
    limitations = tuple(sorted(contract.limitations))
    return {
        "cut": (cut.workspace_id, cut.session_id, cut.scope_id, stamp, sequence),
        "binding": (refs.ref(action), refs.ref(revision), version, payload),
        "pack": _pack_identity(contract),
        "status": result.status,
        "checks": _checks(result, contract, refs),
        "obligations": (tuple(sorted(map(_json_value, result.obligations)))
                        if type(result.obligations) is tuple else _json_value(result.obligations)),
        "contract.edges": refs.edges(contract.expected_edges),
        "contract.selectors": _selector_contract(contract, refs),
        "contract.limitations": limitations,
        **_coverage(result.coverage, refs),
    }


def _rule_set(rules):
    if type(rules) is not tuple or not rules:
        raise ValueError("Exact expected rules required")
    for identity in rules:
        if type(identity) is not tuple:
            raise ValueError("Invalid expected rule identity")
        rule_id, version, digest = identity
        _text(rule_id)
        _integer(version)
        _hex(digest, 64)
    if len({(rule_id, version) for rule_id, version, _ in rules}) != len(rules):
        raise ValueError("Duplicate expected rule identity")
    return set(rules)


def _validate_target(target):
    if type(target) is not PackComparisonTarget:
        raise ValueError("Exact comparison target required")
    _hex(target.candidate_sha, 40)
    _hex(target.candidate_tree, 40)
    _hex(target.oracle_sha256, 64)
    _cut(target.cut)
    for ref, label in ((target.action, "Action"), (target.revision, "ActionRevision")):
        if type(ref) is not Ref or ref.label != label:
            raise ValueError("Invalid expected action reference")
        _text(ref.id)
    _integer(target.action_revision)
    _hex(target.payload_hash, 64)
    pack, version, digest, scope_revision = target.pack
    _text(pack)
    _integer(version)
    _hex(digest, 64)
    _text(scope_revision)
    return _rule_set(target.expected_rules)


def _observed_reference(ref):
    if type(ref) is not PackObservationReference or type(ref.authority_refs) is not tuple:
        return False
    try:
        _hex(ref.artifact_sha256, 64)
        for item in ref.authority_refs:
            if type(item) is not Ref or item.label != "SourceVersion":
                return False
            _text(item.id)
    except ValueError:
        return False
    return bool(ref.authority_refs) and len(set(ref.authority_refs)) == len(ref.authority_refs)


def _covers_observation(result, contract, ref):
    if not contract.complete:
        return False
    coverage = result.coverage
    try:
        validate_complete_verify_routes(
            coverage, action_id=result.action_id, revision_id=result.revision_id, decision_id=result.decision_id,
        )
    except (AttributeError, TypeError, ValueError):
        return False

    # PG-11 adds the VERIFY authority edges to the compiled plan when
    # persisting the decision. The caller supplies those witnesses separately.
    authority = tuple(RouteEdge(contract.decision, "DEPENDS_ON", item) for item in ref.authority_refs)
    declared = (*contract.expected_edges, *authority)
    expected = set(declared)
    return (len(expected) == len(declared) and set(coverage.expected_edges) == expected
            and _planned_routes(contract, result.checks) <= set(contract.expected_edges))


def _planned_routes(contract, checks):
    edges = {RouteEdge(contract.root, "EXECUTES", contract.revision),
             RouteEdge(contract.root, "VERIFIED_BY", contract.decision)}
    for item, body in zip(contract.checks, checks, strict=True):
        edges.update((RouteEdge(contract.decision, "DEPENDS_ON", item.check),
                      RouteEdge(item.check, "DEPENDS_ON", contract.revision),
                      RouteEdge(item.check, "DEPENDS_ON", item.rule)))
        inputs = set(_input_refs(body))
        if any(ref.label == "Approval" for ref in inputs):
            # The writer records the Approval edge and keeps its authority
            # and event witnesses as check metadata, not as direct edges.
            inputs.difference_update(ref for ref in item.authority_refs if ref.label == "SourceVersion")
            inputs.difference_update(ref for ref in item.event_refs if ref.label == "ChangeEvent")
        edges.update(RouteEdge(item.check, "DEPENDS_ON", ref) for ref in inputs)
    return edges


def _bound_checks(result, contract):
    bindings = result.check_bindings
    if type(bindings) is not tuple or len(bindings) != len(contract.checks):
        return False
    try:
        for planned, body, binding in zip(contract.checks, result.checks, bindings, strict=True):
            if (type(binding) is not CheckReplyBinding or binding.check_id != planned.check.id
                    or binding.decision_id != result.decision_id or binding.body_sha256 != _digest(_json(body))):
                return False
            _hex(binding.check_id, 64)
    except (TypeError, ValueError):
        return False
    return True


def _obligation_problem(obligations, contract, rules):
    if type(obligations) is not tuple:
        return "OBLIGATION_BINDING_UNPROVEN"
    subject = {
        "action_id": contract.root.id,
        "revision_id": contract.revision.id,
        "action_revision": contract.action_revision,
        "payload_hash": contract.payload_hash,
    }
    rule_keys = {(rule_id, version) for rule_id, version, _ in rules}
    seen = set()
    for row in obligations:
        if (type(row) is not dict
                or any(type(row.get(key)) is not type(value) for key, value in subject.items())
                or type(row.get("rule_id")) is not str or not row["rule_id"]
                or type(row.get("rule_version")) is not int
                or type(row.get("code")) is not str or not row["code"]):
            return "OBLIGATION_BINDING_UNPROVEN"
        if any(row[key] != value for key, value in subject.items()):
            return "OBLIGATION_SUBJECT_MISMATCH"
        rule = row["rule_id"], row["rule_version"]
        if rule not in rule_keys:
            return "OBLIGATION_RULE_MISMATCH"
        identity = row["code"], *rule
        if identity in seen:
            return "OBLIGATION_DUPLICATE"
        seen.add(identity)
    return None


def _observation_limits(side, result, contract, ref, target, rules, oracle_sha256, *, selectors):
    if result is None or contract is None:
        return [side + "_OBSERVATION_MISSING"]
    if rules is None:
        return []
    limits = []
    actual = (contract.cut, contract.root, contract.revision, contract.action_revision,
              contract.payload_hash, _pack_identity(contract))
    expected = (target.cut, target.action, target.revision, target.action_revision, target.payload_hash, target.pack)
    if actual != expected:
        limits.append(side + "_TARGET_MISMATCH")
    if {_rule(check) for check in contract.checks} != rules:
        limits.append(side + "_RULE_SET_MISMATCH")
    if not _observed_reference(ref) or (ref.candidate_sha, ref.candidate_tree, ref.oracle_sha256, ref.decision) != (
        target.candidate_sha, target.candidate_tree, oracle_sha256, contract.decision,
    ):
        limits.append(side + "_REFERENCE_MISMATCH")
    elif not _covers_observation(result, contract, ref):
        limits.append(side + "_COVERAGE_UNPROVEN")
    if limits:
        return limits
    if not _bound_checks(result, contract):
        return [side + "_CHECK_BINDING_UNPROVEN"]
    if selectors is None:
        return [side + "_SELECTOR_BINDING_UNPROVEN"]
    checks = (RuleCheck(body["outcome"]) for body in result.checks)
    if result.status != decision_status(checks, coverage_complete=True):
        return [side + "_STATUS_CHECK_CONFLICT"]
    problem = _obligation_problem(result.obligations, contract, rules)
    return [side + "_" + problem] if problem is not None else []


def compare_pack_decisions(
    left: PackDecision | None, left_contract: PackCoveragePlan | None,
    right: PackDecision | None, right_contract: PackCoveragePlan | None, *,
    oracle_sha256: str | None, target: PackComparisonTarget | None = None,
    selective_ref: PackObservationReference | None = None, full_ref: PackObservationReference | None = None,
) -> PackComparisonReport:
    """Compare documents already received; custody and oracle contents are checked upstream.

    A documentary match requires the declared target and complete observations
    tied to it. Structural errors in a supplied decision or plan still raise.
    """
    first = _fields(left, left_contract) if left is not None and left_contract is not None else None
    second = _fields(right, right_contract) if right is not None and right_contract is not None else None
    both = first is not None and second is not None
    differences = ()
    if both:
        differences = tuple(Difference(key, first[key], second[key]) for key in first if first[key] != second[key])
    limits, rules = [], None
    if oracle_sha256 is None:
        limits.append("ORACLE_REFERENCE_MISSING")
    else:
        _hex(oracle_sha256, 64)
    if target is None:
        limits.append("TARGET_MISSING")
    else:
        try:
            rules = _validate_target(target)
        except (TypeError, ValueError):
            limits.append("TARGET_INVALID")
        if rules is not None and target.oracle_sha256 != oracle_sha256:
            limits.append("ORACLE_REFERENCE_MISMATCH")
    for side, decision, contract, ref, fields in (
        ("SELECTIVE", left, left_contract, selective_ref, first), ("FULL", right, right_contract, full_ref, second),
    ):
        limits.extend(_observation_limits(
            side, decision, contract, ref, target, rules, oracle_sha256,
            selectors=fields["contract.selectors"] if fields is not None else None,
        ))
    return PackComparisonReport(
        differences=differences, observations_match=not differences if both else None,
        oracle_sha256=oracle_sha256, target=target,
        selective_cut=left_contract.cut if first is not None else None,
        full_cut=right_contract.cut if second is not None else None,
        selective_ref=selective_ref, full_ref=full_ref, limitations=tuple(limits),
    )
