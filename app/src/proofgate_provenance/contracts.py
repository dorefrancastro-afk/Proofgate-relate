"""Build expected routes from scope semantics and independent backend contracts."""
from dataclasses import dataclass
import json

from proofgate.commands import CommandRejected
from proofgate_graph.history import Ref
from proofgate_graph.outcomes import _check_index, _history_rows
from proofgate_graph.procurement import _action_target
from proofgate_graph.validation import utc_time
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.model import ResolveRequirements

from .model import CoveragePlan, InputSpec, RequiredInputContract
from .routes import RouteEdge


_SELECTORS = {"RESOLVED_RULE", "CHECK", "EXACT"}
_KNOWN_EXCLUSION = {"EXPIRED": "SOURCE_EXPIRED", "REVOKED": "SOURCE_REVOKED"}
_EDGE = "DEPENDS_ON"


def action_target(history, action_id, action_revision, payload_hash):
    if type(action_revision) is not int or action_revision < 1:
        raise ValueError("An exact positive action revision is required")
    action, target = _action_target(history, Ref("Action", action_id))
    if (action["action_revision"], action["payload_hash"]) != (action_revision, payload_hash):
        raise CommandRejected("VERSION_CONFLICT")
    return action, target, history.require(target)


def contract_table(contracts):
    table = {}
    for contract in contracts:
        _check_contract(contract)
        if contract.rule_id in table:
            raise ValueError("Duplicate independent rule contract")
        table[contract.rule_id] = contract
    return table


def _check_contract(contract):
    if not isinstance(contract, RequiredInputContract):
        raise ValueError("Typed rule contracts required")
    names = (contract.rule_id, contract.rule_revision, contract.evaluator_version)
    if not all(isinstance(name, str) and name for name in names):
        raise ValueError("Rule identity, revision and evaluator required")
    if not isinstance(contract.inputs, tuple):
        raise ValueError("Expected a tuple of typed input slots")
    if len(set(contract.inputs)) != len(contract.inputs):
        raise ValueError("Duplicate input slot")
    for slot in contract.inputs:
        _check_slot(slot)


def _check_slot(slot):
    if not isinstance(slot, InputSpec) or slot.selector not in _SELECTORS:
        raise ValueError("Invalid input selector")
    if slot.selector == "EXACT":
        if not isinstance(slot.value, Ref):
            raise ValueError("An exact input needs an immutable reference")
    elif not isinstance(slot.value, str) or not slot.value:
        raise ValueError("Dynamic input needs an existing rule identifier")


def _source_ref(result):
    if result is None:
        return None
    if result.selected_version_id is not None and result.status == "RESOLVED":
        return Ref("SourceVersion", result.selected_version_id)
    if result.status in _KNOWN_EXCLUSION:
        reasoning = _KNOWN_EXCLUSION[result.status]
        identities = {item.version_id for item in result.exclusions if item.reason == reasoning}
        if len(identities) == 1:
            return Ref("SourceVersion", next(iter(identities)))
    return None


def _check_matches(row, contract, now, cutoff):
    names = (row.get("rule_revision"), row.get("evaluator_version"))
    if names != (contract.rule_revision, contract.evaluator_version):
        return False
    return (utc_time(row["effective_at"]) == now
            and row.get("knowledge_cutoff_sequence") == cutoff
            and row.get("outcome") in {"PASS", "FAIL"})


def _add_checks(history, identities, limitations):
    if not isinstance(identities, tuple) or len(set(identities)) != len(identities):
        raise ValueError("Check identities must be an exact unique tuple")
    checks = {}
    for check_id in identities:
        row = history.get(Ref("CheckResult", check_id))
        if row is None:
            limitations.add("CHECK_MISSING")
        elif row["rule_id"] in checks:
            limitations.add("CHECK_MULTIPLE_FOR_RULE")
        else:
            checks[row["rule_id"]] = row
    return checks


def _edge_key(edge):
    return (edge.source.label, edge.source.id, edge.relation, edge.target.label, edge.target.id)


@dataclass
class _Inputs:
    history: object
    command: object
    checks: dict
    resolved: dict
    limitations: set[str]

    def resolve(self, slot):
        if slot.selector == "RESOLVED_RULE":
            return _source_ref(self.resolved.get(slot.value))
        if slot.selector == "CHECK":
            row = self.checks.get(slot.value)
            return Ref("CheckResult", row["check_id"]) if row is not None else None
        return self._exact(slot.value)

    def _exact(self, ref):
        if ref.label != "Approval":
            return ref
        row = self.history.get(ref)
        expected = (self.command.action_id, self.command.action_revision, self.command.payload_hash)
        actual = None if row is None else (row.get("action_id"), row.get("action_revision"), row.get("payload_hash"))
        return ref if expected == actual else None


def _rule_edges(rule, table, inputs, target, now, cutoff):
    contract = table.get(rule)
    if contract is None:
        inputs.limitations.add("RULE_CONTRACT_MISSING")
        return (), None
    row = inputs.checks.get(rule)
    if row is None:
        inputs.limitations.add("CHECK_REQUIRED")
        return (), contract
    if not _check_matches(row, contract, now, cutoff):
        inputs.limitations.add("CHECK_CONTEXT_MISMATCH")
    source = _source_ref(inputs.resolved[rule])
    origin = Ref("CheckResult", row["check_id"])
    edges = [RouteEdge(origin, _EDGE, target)]
    if source is None:
        inputs.limitations.add("REQUIRED_SOURCE_UNRESOLVED")
    else:
        edges.append(RouteEdge(origin, _EDGE, source))
    for slot in contract.inputs:
        reference = inputs.resolve(slot)
        if reference is None:
            inputs.limitations.add("CONTRACT_INPUT_UNRESOLVED")
        else:
            edges.append(RouteEdge(origin, _EDGE, reference))
    return tuple(edges), contract


def _decision(history, action, limits):
    try:
        rows = _history_rows(history, action)
        _check_index(action, rows)
    except CommandRejected:
        limits.add("DECISION_INDEX_OR_HISTORY_INCONSISTENT")
        return None
    if not rows and action["state"] != "PROPOSED":
        limits.add("FIRST_EVALUATION_STATE_INVALID")
    return rows[-1] if rows else None


def _decision_edges(ref, row, scope, roots, now, cutoff, limits):
    if utc_time(row["effective_at"]) != now or row["knowledge_cutoff_sequence"] != cutoff:
        limits.add("DECISION_CONTEXT_MISMATCH")
    decision = Ref("Decision", row["decision_id"])
    edges = [RouteEdge(ref, "VERIFIED_BY", decision)]
    if scope is not None:
        edges.append(RouteEdge(decision, "USES_SCOPE", Ref("ScopeRegistry", scope)))
    edges.extend(RouteEdge(decision, _EDGE, check) for check in roots)
    witnesses = json.loads(row["authority_refs_json"])
    if not isinstance(witnesses, list) or not all(isinstance(identity, str) and identity for identity in witnesses):
        limits.add("DECISION_AUTHORITY_EVIDENCE_INVALID")
    else:
        edges.extend(RouteEdge(decision, _EDGE, Ref("SourceVersion", identity)) for identity in witnesses)
    return decision.id, edges


def build_plan(history, command, resolution, table, now, cutoff):
    action, target, proposal = action_target(history, command.action_id, command.action_revision, command.payload_hash)
    ref = Ref("Action", command.action_id)
    bundle = resolution.requirements(ResolveRequirements(command.action_id, command.action_revision, proposal["scope_id"]))
    resolved = {item.rule_id: item.resolution for item in bundle.requirements}
    limits = set(bundle.reasons)
    if bundle.coverage_status != "COMPLETE":
        limits.add("REQUIREMENTS_UNKNOWN")
    if not resolved or bundle.scope_revision_id is None:
        limits.add("SCOPE_OR_RULES_UNRESOLVED")
    checks = _add_checks(history, command.check_ids, limits)
    if checks.keys() - resolved.keys():
        limits.add("CHECK_NOT_IN_SCOPE")
    inputs = _Inputs(history, command, checks, resolved, limits)
    edges, contracts = _requirements_graph(resolved, table, inputs, target, now, cutoff)
    roots = _entry_checks(edges)
    saved = _decision(history, action, limits)
    decision_id = None
    if saved is not None:
        decision_id, direct = _decision_edges(ref, saved, bundle.scope_revision_id, roots, now, cutoff, limits)
        edges.update(direct)
        roots = (ref,)
    return CoveragePlan(
        command.action_id, command.action_revision, command.payload_hash, history.session_id, _iso(now),
        cutoff, (bundle.scope_revision_id,) if bundle.scope_revision_id else (), roots,
        tuple(sorted(edges, key=_edge_key)), decision_id, tuple(sorted(limits)), tuple(sorted(contracts)),
    )


def _requirements_graph(resolved, table, inputs, target, now, cutoff):
    edges = set()
    contracts = []
    for rule in resolved:
        found, spec = _rule_edges(rule, table, inputs, target, now, cutoff)
        edges.update(found)
        if spec is not None:
            contracts.append((spec.rule_id, spec.rule_revision, spec.evaluator_version))
    return edges, contracts


def _entry_checks(edges):
    origins = {edge.source for edge in edges}
    referenced = {edge.target for edge in edges if edge.target.label == "CheckResult"}
    return tuple(sorted(origins - referenced))
