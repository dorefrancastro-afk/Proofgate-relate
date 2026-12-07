"""Preintegration of native v2 catalog and source impact.

An already admitted server caller owns the read transaction. This module is
unregistered and does not write reports, decisions, authorization, or effects.
"""

from collections import Counter
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from dataclasses import dataclass, replace
from hashlib import sha256
import json
from math import isfinite
from time import monotonic

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_evaluation.pack_decisions import _digest, _json, _read_current_decision as _decision, _read_proof
from proofgate_evaluation.persistence import _decode_edges, _encode_edges
from proofgate_graph.history import Ref
from proofgate_graph.repository import GraphStore
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import CatalogRef, VersionedCatalog
from proofgate_packs.catalog import (
    ResolveCatalog, _active, _events, _pack_reference, _resolve_catalog, _rule_records, _stored_pack,
)
from proofgate_proposals.operations import _NONTERMINAL, _TERMINAL
from proofgate_proposals.pack_actions import read_action
from proofgate_provenance.pack_coverage import compare_pack_routes
from proofgate_provenance.pack_routes import _require_transaction, _same_check_cut, read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut

from .publication_record import PublicationCensusRow


_CATALOG_PATH = (
    "MATCH (r:RuleVersion {workspace_id:$workspace,session_id:$session,version_id:$rule}) "
    "<-[:USES_RULE]-(p:DomainPackVersion {workspace_id:$workspace,session_id:$session,version_id:$pack}) "
    "<-[:TARGETS]-(e:ChangeEvent {workspace_id:$workspace,session_id:$session,event_id:$event}) "
    "RETURN e.event_id AS event, p.version_id AS pack, r.version_id AS rule LIMIT 2"
)
_HISTORICAL_EDGE = (
    "MATCH (c:CheckResult {workspace_id:$workspace,session_id:$session})-[:DEPENDS_ON]->"
    "(r:RuleVersion {workspace_id:$workspace,session_id:$session,version_id:$rule}) "
    "RETURN c.check_id AS prior LIMIT 1"
)
_NATIVE_SELECTOR = (
    "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope}) "
    "-[:EXECUTES]->(r:ActionRevision {workspace_id:$workspace,session_id:$session,scope_id:$scope, "
    "pack_id:$pack,action_type:$kind}) "
    "WHERE NOT (a.state IN $terminal) "
    "RETURN a.action_id AS identity ORDER BY a.action_id LIMIT $probe"
)
_METADATA = {"manifest_sha256", "version", "files", "rules"}
_ACTION_QUERY = (
    "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope}) "
    "RETURN properties(a) AS action ORDER BY a.action_id LIMIT $probe"
)
_READ_ERRORS = (StoreUnavailable, relate.RelateError, TypeError, ValueError, KeyError, RecursionError)


@dataclass(frozen=True)
class PackImpactLimits:
    max_actions: int = 100
    max_nodes: int = 2_000
    max_edges: int = 6_000
    max_queries: int = 1_000
    seconds: float = 10.0
    max_paths: int = 6_000
    max_events: int = 6_000


@dataclass(frozen=True)
class PackImpactRequest:
    change_id: str
    scope_id: str
    pack_id: str
    expected_cut: WorkCut
    expected_watermark: str | None = None
    change_kind: str = "CATALOG_PUBLICATION"


@dataclass(frozen=True)
class PackImpactReport:
    change_id: str
    workspace_id: str
    session_id: str
    scopes: tuple[str, ...]
    action_type: str | None = None
    publication_digest: str | None = None
    effective_at: str = ""
    cutoff: int | None = None
    complete: bool = False
    coverage_status: str = "INCOMPLETE"
    action_count: int = 0
    universe_digest: str = ""
    catalog_candidates: tuple[str, ...] = ()
    full_candidates: tuple[str, ...] = ()
    independent_ids: tuple[str, ...] = ()
    uncertain_ids: tuple[str, ...] = ()
    terminal_ids: tuple[str, ...] = ()
    historical_edge_count: int | None = None
    authority_ids: tuple[str, ...] = ()
    native_catalog_path: tuple[RouteEdge, ...] = ()
    limitations: tuple[str, ...] = ()
    native_queries: int = 0
    denied_queries: int = 0
    pack_id: str | None = None
    source_version_id: str | None = None
    native_source_candidates: tuple[str, ...] = ()
    native_source_paths: tuple[tuple[str, tuple[RouteEdge, ...]], ...] = ()
    publication_target_path: tuple[RouteEdge, ...] = ()
    publication_candidate_hints: tuple[str, ...] = ()
    logical_source_id: str | None = None
    logical_source_version_ids: tuple[str, ...] = ()
    publication_provenance_sha256: str | None = None
    publication_census: tuple[PublicationCensusRow, ...] | None = None
    publication_inverse_checked: bool = False
    publication_dynamic_coverage: bool = False
    publication_source_kind: str | None = None


def _require(condition, code):
    if not condition:
        raise CommandRejected(code)


def _publication(catalog, reader, cut, scope, pack_id, anchors, change_id):
    events = _events(catalog, scope, cut.recorded_sequence, reader, anchors).get(pack_id, ())
    current = _active(events, cut.effective_at)
    _require(current and current["event_id"] == change_id and current["recorded_sequence"] == cut.recorded_sequence,
             "CATALOG_CHANGE_NOT_CURRENT")
    position = next(index for index, event in enumerate(events) if event["event_id"] == change_id)
    _require(position > 0, "CATALOG_PREDECESSOR_MISSING")
    before = _stored_pack(catalog, events[position - 1])
    after = _stored_pack(catalog, current)
    _require(before is not None and after is not None, "CATALOG_INTEGRITY")
    return current, before, after


def _untouched_metadata(pack):
    return {key: value for key, value in pack.manifest.items() if key not in _METADATA}


@dataclass(frozen=True)
class _RuleAddition:
    reference: CatalogRef
    identity: tuple[str, int]
    action_type: str
    published_scope: str
    supported_scopes: frozenset[str]


def _rule_delta(before, after, scope):
    old, new = dict(before.files), dict(after.files)
    added = new.keys() - old.keys()
    unchanged = all(new.get(path) == data for path, data in old.items())
    _require(unchanged and len(added) == 1 and _untouched_metadata(before) == _untouched_metadata(after),
             "CATALOG_DELTA_UNSUPPORTED")
    (path,) = added
    _require(set(after.manifest["rules"]) == {*before.manifest["rules"], path}, "CATALOG_DELTA_UNSUPPORTED")
    old_rules = set(before.rule_order)
    rules = [(ref, item) for ref, item, _ in _rule_records(after)
             if (item["rule_id"], item["version"]) not in old_rules]
    _require(len(rules) == 1, "CATALOG_DELTA_UNSUPPORTED")
    ref, rule = rules[0]
    selector = rule["selector"]
    action_type = selector["action_type"]
    _require(all(name != rule["rule_id"] for name, _ in old_rules)
             and selector == {"action_type": action_type, "scopes": [scope]}, "CATALOG_DELTA_UNSUPPORTED")
    declared = after.manifest["action_types"].get(action_type)
    _require(declared is not None and scope in declared["scopes"], "CATALOG_SELECTOR_UNPROVEN")
    return _RuleAddition(ref, (rule["rule_id"], rule["version"]), action_type, scope, frozenset(declared["scopes"]))


def _native_path(catalog, change_id, pack, rule):
    pack_id = f"{pack.pack_id}@{pack.version}"
    native = catalog._execute(_CATALOG_PATH, event=change_id, pack=pack_id, rule=rule.id)
    _require(native == [{"event": change_id, "pack": pack_id, "rule": rule.id}], "CATALOG_PATH_UNPROVEN")
    event, version = Ref("ChangeEvent", change_id), Ref("DomainPackVersion", pack_id)
    return RouteEdge(event, "TARGETS", version), RouteEdge(version, "USES_RULE", rule)


class _ReadBudget:
    """Borrow one fixed owner connection and bound every native read dispatch."""

    _find_version = GraphStore._find_version
    _version_params = GraphStore._version_params

    def __init__(self, store, limits, *, phases=None, prewrite=False):
        self._store = store
        self._session_id = store._session_id
        self._limit = limits.max_queries
        self._deadline = monotonic() + limits.seconds
        self.dispatched = 0
        self.denied = 0
        self.phases = phases
        self._observations = None
        self._observation_token = None
        self._observation_serial = None
        self._prewrite = prewrite

    def reuse_snapshot_reads(self):
        owner = self._store
        _require(self._observations is None and self._in_transaction
                 and owner._catalog_writable is self._prewrite
                 and owner._transaction_token is not None, "READ_SNAPSHOT_REQUIRED")
        self._observation_token = owner._transaction_token
        self._observation_serial = owner._statement_serial if self._prewrite else None
        self._observations = {}

    def _require_snapshot(self):
        if self._observations is None:
            return
        owner = self._store
        owner._require_available()
        _require(self._in_transaction and owner._catalog_writable is self._prewrite
                 and owner._transaction_token is self._observation_token, "READ_SNAPSHOT_REQUIRED")
        if self._prewrite:
            # This budget belongs to the owner's synchronous read phase before
            # it writes a journal row. Anything dispatched outside the budget
            # ends that phase, even before the transaction itself ends.
            _require(owner._statement_serial == self._observation_serial, "PREWRITE_SNAPSHOT_STALE")

    @property
    def _in_transaction(self):
        return self._store._in_transaction

    def _check_time(self):
        if monotonic() >= self._deadline:
            raise TimeoutError

    def _execute(self, statement, parameters=None):
        self._check_time()
        key = None
        if self._observations is not None:
            self._require_snapshot()
            # The exact query and bindings already include every scope, cut and
            # row identity. Cache the observation, never a resolution or verdict.
            try:
                key = (statement, _json(parameters))
            except (TypeError, ValueError):
                pass
            if key in self._observations:
                return _ReadRows(deepcopy(self._observations[key]))
        if self.dispatched >= self._limit:
            self.denied += 1
            raise CommandRejected("QUERY_BUDGET_EXHAUSTED")
        self.dispatched += 1
        if self.phases is not None:
            self.phases.native[self.phases.current] += 1
        result = self._store._execute(statement, parameters).data()
        if self._observations is not None and self._prewrite:
            self._observation_serial = self._store._statement_serial
        self._check_time()
        if key is not None:
            self._observations[key] = deepcopy(result)
        return _ReadRows(result)


class _SnapshotEvidenceReader(EvidenceReader):
    """Memoize validated event topology within one owner transaction and budget."""

    def __init__(self, store, cut, *, writable=False):
        super().__init__(store)
        self._cut = cut
        self._transaction_token = store._store._transaction_token
        self._writable = writable
        self._event_prefixes = {}
        self.reused_event_projections = 0

    def events(self, cutoff):
        self.store._check_time()
        self.store._require_snapshot()
        owner = self.store._store
        owner._require_available()
        _require(self._transaction_token is not None and owner._transaction_token is self._transaction_token
                 and owner._in_transaction and owner._catalog_writable is self._writable
                 and type(cutoff) is int and 0 <= cutoff <= self._cut.recorded_sequence,
                 "REVALIDATION_SNAPSHOT_MISMATCH")
        if cutoff in self._event_prefixes:
            self.reused_event_projections += 1
        else:
            self._event_prefixes[cutoff] = super().events(cutoff)
        # Only topology is reused. Resolution still reviews authority and
        # evaluates validity at its own effective time and knowledge prefix.
        return deepcopy(self._event_prefixes[cutoff])


class _QueryPhases:
    def __init__(self):
        self.native = Counter(dict.fromkeys((
            "snapshot", "census", "resolution", "inverse_routes", "historical",
            "authority", "coverage_comparison", "evaluation",
        ), 0))
        self.current = "snapshot"

    @contextmanager
    def at(self, phase):
        previous, self.current = self.current, phase
        try:
            yield
        finally:
            self.current = previous


def _query_phase(catalog, phase):
    store = catalog._store
    return store.phases.at(phase) if isinstance(store, _ReadBudget) and store.phases is not None else nullcontext()


@dataclass(frozen=True)
class _ReadRows:
    rows: list

    def data(self):
        return self.rows


def _admit_impact_context(catalog, scope, context):
    _require(type(context) is TrustedContext, "UNAUTHORIZED")
    _require((context.workspace_id, context.session_id)
             == (catalog._context["workspace"], catalog._context["session"]), "SESSION_MISMATCH")
    _require(context.operation == "ASSESS_IMPACT" and type(context.scopes) is frozenset
             and all(type(scope) is str and scope.strip() for scope in context.scopes)
             and type(scope) is str and scope in context.scopes
             and type(context.principal_id) is str and context.principal_id.strip(), "UNAUTHORIZED")


def _admit(catalog, request, context, limits):
    _require(type(catalog) is VersionedCatalog and type(request) is PackImpactRequest, "INVALID_IMPACT_REQUEST")
    _require_transaction(catalog)
    _require(not catalog._store._catalog_writable, "READ_SNAPSHOT_REQUIRED")
    _admit_impact_context(catalog, request.scope_id, context)
    _require(type(request.pack_id) is str and type(request.change_id) is str and request.change_id.strip()
             and type(request.expected_cut) is WorkCut
             and request.change_kind in ("CATALOG_PUBLICATION", "SOURCE_REVOCATION", "SOURCE_PUBLICATION"), "INVALID_IMPACT_REQUEST")
    try:
        _pack_reference(request.pack_id, 1)
    except ValueError as error:
        raise CommandRejected("INVALID_IMPACT_REQUEST") from error
    _require(type(limits) is PackImpactLimits
             and all(type(item) is int and 0 < item < 2**63 - 1
                     for item in (limits.max_actions, limits.max_nodes, limits.max_edges, limits.max_queries,
                                  limits.max_paths, limits.max_events))
             and type(limits.seconds) in (float, int) and isfinite(limits.seconds) and limits.seconds > 0,
             "INVALID_IMPACT_LIMITS")


def _catalog_selection(catalog, reader, cut, anchors, pack, scope, action_type, sequence):
    command = ResolveCatalog(pack, scope, action_type, knowledge_cutoff_sequence=sequence)
    selected = _resolve_catalog(catalog, command, cut, reader, anchors)
    if selected["status"] != "RESOLVED":
        raise CommandRejected(selected["reasons"][0] if selected["reasons"] else "CATALOG_UNRESOLVED")
    return ({(key["rule_id"], key["version"]) for key in selected["applicable_rule_versions"]},
            (selected["scope_revision"], selected["pack_digest"]))


def _scope_difference(catalog, reader, cut, anchors, scope, pack, addition):
    prior, basis = _catalog_selection(catalog, reader, cut, anchors, pack, scope, addition.action_type,
                                      cut.recorded_sequence - 1)
    current, _ = _catalog_selection(catalog, reader, cut, anchors, pack, scope, addition.action_type,
                                    cut.recorded_sequence)
    affected = scope == addition.published_scope
    expected = {addition.identity} if affected else set()
    _require(prior <= current and current - prior == expected, "CATALOG_SELECTOR_UNPROVEN")
    return basis, affected


def _decision_proof(catalog, saved, scope, limits):
    proof = _read_proof(saved)
    checks, expected = proof["checks"], proof["expected"]
    _require(len(checks) <= limits.max_nodes and len(expected) <= limits.max_edges, "ROUTE_TRUNCATED")
    for identity, fingerprint in checks:
        actual = read_pack_route_ref(catalog, Ref("CheckResult", identity), expected_scope=scope)
        _require(actual is not None and _digest(_json(actual)) == fingerprint, "CHECK_EVIDENCE_INTEGRITY")
    root = Ref("Action", saved["action_id"])
    observed = compare_pack_routes(catalog, root, _decode_edges(expected), expected_scope=scope,
                                   decision_id=saved["decision_id"], max_nodes=limits.max_nodes,
                                   max_edges=limits.max_edges)
    problems = set(observed.limitations).union(proof["limitations"])
    if (not observed.complete or saved.get("coverage_status") != "COMPLETE"
            or not _same_check_cut(saved, proof["record"])
            or proof.get("observed") != _encode_edges(observed.observed_edges)
            or proof.get("paths") != [_encode_edges(path) for path in observed.validated_paths]):
        problems.add("STORED_COVERAGE_INCOMPLETE")
    return problems


def _prove_action(catalog, cut, row, scope, pack, action_type, basis, limits):
    action = read_action(catalog, row["action_id"], scope)
    _require(action is not None and (action.pack_id, action.action_type) == (pack, action_type),
             "ACTION_TYPE_UNSUPPORTED")
    saved = _decision(catalog, row, scope, cut)
    _require((saved["scope_revision"], saved["pack_digest"]) == basis, "DECISION_CATALOG_BASIS_UNPROVEN")
    return _decision_proof(catalog, saved, scope, limits), (
        saved["decision_id"], saved["decision_sequence"], saved["evaluation_contract_sha256"],
    )


@dataclass
class _Shadow:
    universe: list
    candidates: set
    terminal: set
    problems: set


def _shadow_scope(catalog, reader, cut, anchors, scope, pack, addition, limits, shadow, published_basis):
    remaining = limits.max_actions - len(shadow.universe)
    rows = catalog._execute(_ACTION_QUERY, scope=scope, probe=remaining + 1)
    if len(rows) > remaining:
        shadow.problems.add("ACTION_SCAN_TRUNCATED")
    if not rows[:remaining]:
        return
    basis, affected = published_basis
    if scope != addition.published_scope:
        if scope in addition.supported_scopes:
            basis, affected = _scope_difference(catalog, reader, cut, anchors, scope, pack, addition)
        else:
            basis, affected = None, False
            shadow.problems.add("CATALOG_SELECTOR_SCOPE_UNPROVEN")
    for entry in rows[:remaining]:
        row = entry["action"]
        identity, state = row["action_id"], row["state"]
        seal = None
        if state in _TERMINAL:
            # The action binding is still checked before terminal classification.
            action = read_action(catalog, identity, scope)
            _require(action is not None and action.state == state, "ACTION_INTEGRITY")
            shadow.terminal.add(identity)
        elif state in _NONTERMINAL and basis is not None:
            try:
                problems, seal = _prove_action(catalog, cut, row, scope, pack, addition.action_type, basis, limits)
                shadow.problems.update(problems)
                if affected:
                    shadow.candidates.add(identity)
            except CommandRejected as error:
                if error.code == "QUERY_BUDGET_EXHAUSTED":
                    raise
                shadow.problems.add(error.code)
        elif state not in _NONTERMINAL:
            shadow.problems.add("ACTION_STATE_UNPROVEN")
        shadow.universe.append((scope, identity, row.get("revision_id"), row.get("payload_hash"),
                                state, row.get("current_decision_id"), seal))


def _compare(catalog_ids, shadow, result, request, cut):
    universe = {row[1] for row in shadow.universe}
    if len(universe) != len(shadow.universe):
        shadow.problems.add("ACTION_DUPLICATE")
    if catalog_ids != shadow.candidates:
        shadow.problems.add("CATALOG_SHADOW_DIVERGENCE")
    watermark_context = [result.workspace_id, result.session_id, request.pack_id, result.change_id,
                         result.publication_digest, result.action_type, result.scopes, cut.recorded_sequence,
                         result.effective_at]
    watermark = sha256(_json([watermark_context, shadow.universe]).encode()).hexdigest()
    if request.expected_watermark is not None and request.expected_watermark != watermark:
        shadow.problems.add("STALE_UNIVERSE_WATERMARK")
    pending = universe - shadow.terminal
    complete = not shadow.problems
    return replace(result, complete=complete, coverage_status="COMPLETE" if complete else "INCOMPLETE",
                   action_count=len(universe), universe_digest=watermark, catalog_candidates=tuple(sorted(catalog_ids)),
                   full_candidates=tuple(sorted(shadow.candidates)), terminal_ids=tuple(sorted(shadow.terminal)),
                   independent_ids=tuple(sorted(pending - catalog_ids)) if complete else (),
                   uncertain_ids=tuple(sorted(pending)) if not complete else (),
                   limitations=tuple(sorted(shadow.problems)))


def _evaluate(catalog, reader, cut, anchors, request, result, limits):
    publication, before, after = _publication(catalog, reader, cut, request.scope_id, request.pack_id,
                                             anchors, request.change_id)
    authority = tuple(json.loads(publication["authority_version_ids"]))
    addition = _rule_delta(before, after, request.scope_id)
    target = Ref("RuleVersion", addition.reference.identity)
    path = _native_path(catalog, request.change_id, after, target)
    _require(not catalog._execute(_HISTORICAL_EDGE, rule=target.id), "RULE_ALREADY_IN_DECISION_HISTORY")
    scopes = tuple(sorted(set(result.scopes).intersection(after.scopes)))
    _require(request.scope_id in scopes, "CATALOG_SCOPE_UNAVAILABLE")
    published_basis = _scope_difference(catalog, reader, cut, anchors, request.scope_id, request.pack_id, addition)
    observed = catalog._execute(_NATIVE_SELECTOR, scope=request.scope_id, pack=request.pack_id,
                                kind=addition.action_type, terminal=sorted(_TERMINAL), probe=limits.max_actions + 1)
    native = {row["identity"] for row in observed[:limits.max_actions]}
    shadow = _Shadow([], set(), set(), set())
    if len(observed) > limits.max_actions:
        shadow.problems.add("ACTION_SCAN_TRUNCATED")
    elif len(observed) != len(native):
        shadow.problems.add("CATALOG_ACTION_DUPLICATE")
    for scope in scopes:
        _shadow_scope(catalog, reader, cut, anchors, scope, request.pack_id, addition, limits, shadow, published_basis)
    result = replace(result, scopes=scopes, action_type=addition.action_type, publication_digest=publication["digest"],
                     historical_edge_count=0, authority_ids=authority, native_catalog_path=path)
    return _compare(native, shadow, result, request, cut)


def assess_pack_impact(catalog, request, context, *, anchors, clock, limits=PackImpactLimits(), _phases=None):
    """Read native proof at the owner cut for the scopes already admitted by the caller."""
    _admit(catalog, request, context, limits)
    budget = _ReadBudget(catalog._store, limits, phases=_phases)
    view = VersionedCatalog(budget, context.workspace_id)
    reader = EvidenceReader(budget)
    scopes = tuple(sorted(context.scopes))
    evaluate, stage, stale = _evaluate, "CATALOG", "STALE_CATALOG_CUT"
    if request.change_kind == "SOURCE_REVOCATION":
        from .source_impact import evaluate_source_revocation

        evaluate, stage, stale = evaluate_source_revocation, "SOURCE", "STALE_SOURCE_CUT"
        scopes = (request.scope_id,)
    elif request.change_kind == "SOURCE_PUBLICATION":
        from .source_publication_impact import evaluate_source_publication

        evaluate, stage, stale = evaluate_source_publication, "PUBLICATION", "STALE_SOURCE_CUT"
        scopes = (request.scope_id,)
    result = PackImpactReport(request.change_id, context.workspace_id, context.session_id, scopes,
                              pack_id=request.pack_id)
    try:
        cut = owner_cut(reader, clock)
        result = replace(result, effective_at=cut.effective_at.isoformat().replace("+00:00", "Z"),
                         cutoff=cut.recorded_sequence)
        _require(cut == request.expected_cut, stale)
        with _query_phase(view, "resolution"):
            result = evaluate(view, reader, cut, anchors, request, result, limits)
        budget._check_time()
    except CommandRejected as error:
        result = replace(result, limitations=(error.code,))
    except TimeoutError:
        result = replace(result, complete=False, coverage_status="INCOMPLETE", independent_ids=(),
                         uncertain_ids=tuple(sorted(set(result.independent_ids) | set(result.uncertain_ids)
                                                    | set(result.full_candidates))),
                         limitations=(f"{stage}_SHADOW_TIMEOUT",))
    except _READ_ERRORS:
        result = replace(result, limitations=(f"{stage}_SHADOW_READ_ERROR",))
    if budget.denied:
        problems = tuple(sorted({*result.limitations, "QUERY_BUDGET_EXHAUSTED"}))
        result = replace(result, complete=False, coverage_status="INCOMPLETE", independent_ids=(), limitations=problems)
    return replace(result, native_queries=budget.dispatched, denied_queries=budget.denied)
