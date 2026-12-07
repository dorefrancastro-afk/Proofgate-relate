"""Unregistered v2 shadow analysis for native source revocations."""

from collections import deque
from dataclasses import dataclass, field, replace
from hashlib import sha256

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import _json, _read_proof
from proofgate_evaluation.pack_preparation import _evidence_names, _selector_contracts
from proofgate_evaluation.persistence import _decode_edges
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import binding_required
from proofgate_graph.validation import utc_time
from proofgate_packs.catalog import CompileCatalogPlan, _active, _events, _resolve_catalog, _stored_pack
from proofgate_proposals.operations import _NONTERMINAL, _TERMINAL
from proofgate_proposals.pack_actions import _canonical_body, read_action
from proofgate_provenance.pack_routes import (
    _KEYS, _check_payload, _check_row, _edge_allowed, _node, read_pack_route_ref, validate_pack_dependency_dag,
)
from proofgate_provenance.routes import RouteEdge, _RouteLimited, _adjacency, _longest_depth
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.work_unit import WorkCut

from .changes import load_change
from .pack_impact import _ACTION_QUERY, _decision, _decision_proof, _require
from .queries import _target_paths


_EVENT_PROBE = (
    "MATCH (e:ChangeEvent {session_id:$session}) "
    "RETURN e.event_id AS id ORDER BY e.recorded_sequence LIMIT $probe"
)
_ACTION_PARENT = (
    "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope})-[:VERIFIED_BY]->"
    "(d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,decision_id:$identity}) "
    "WHERE a.current_decision_id=d.decision_id AND a.action_id=d.action_id "
    "AND a.revision_id=d.revision_id AND a.action_revision=d.action_revision AND a.payload_hash=d.payload_hash "
    "RETURN properties(a) AS record LIMIT $probe"
)


_SOURCE_VERSION_INVENTORY = (
    "MATCH (v:SourceVersion {session_id:$session,source_id:$source}) "
    "RETURN properties(v) AS version LIMIT $probe"
)
_SOURCE_VERSION_LINKS = (
    "MATCH (s:Source {session_id:$session,source_id:$source})-[:HAS_VERSION]->(v) "
    "RETURN labels(v) AS labels, v.session_id AS session_id, v.source_id AS source_id, "
    "v.source_version_id AS version_id, s.workspace_id AS owner_workspace LIMIT $probe"
)
_SOURCE_VERSION_OWNERS = (
    "MATCH (s)-[:HAS_VERSION]->(v:SourceVersion {session_id:$session,source_id:$source}) "
    "RETURN labels(s) AS labels, s.session_id AS session_id, s.source_id AS source_id, "
    "v.source_version_id AS version_id, s.workspace_id AS owner_workspace LIMIT $probe"
)

_SOURCE_PREFIX = (
    "MATCH (e:ChangeEvent {session_id:$session}) WHERE e.recorded_sequence <= $cutoff "
    "RETURN e.workspace_id AS workspace_id, e.recorded_at AS recorded_at LIMIT $probe"
)


def _reviewed_prefix(catalog, reader, cut, anchors, limits):
    rows = catalog._execute(_SOURCE_PREFIX, cutoff=cut.recorded_sequence, probe=limits.max_events + 1)
    _require(len(rows) <= limits.max_events, "EVENT_SCAN_TRUNCATED")
    _require(all(row["workspace_id"] in (None, catalog._context["workspace"])
                 and utc_time(row["recorded_at"]) <= cut.effective_at for row in rows),
             "LOGICAL_SOURCE_PREFIX_UNPROVEN")
    return Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=True).events


def _logical_source_inventory(catalog, reader, publication_cut, anchors, scope, source, limits):
    # Membership by immutable properties must agree with edges in both
    # directions. In particular, a missing edge cannot hide a native version.
    ceiling = min(limits.max_nodes - 1, limits.max_edges)
    rows, links, owners = (
        catalog._execute(statement, source=source, probe=ceiling + 1)
        for statement in (_SOURCE_VERSION_INVENTORY, _SOURCE_VERSION_LINKS, _SOURCE_VERSION_OWNERS)
    )
    _require(all(len(group) <= ceiling for group in (rows, links, owners)),
             "LOGICAL_SOURCE_INVENTORY_TRUNCATED")
    versions = {item["version"]["source_version_id"]: item["version"] for item in rows}
    _require(versions and len(versions) == len(rows), "LOGICAL_SOURCE_INVENTORY_UNPROVEN")
    for group, label in ((links, "SourceVersion"), (owners, "Source")):
        _require(len(group) == len(versions) and {row["version_id"] for row in group} == versions.keys()
                 and all(row["labels"] == [label] and row["session_id"] == catalog._context["session"]
                         and row["source_id"] == source
                         and row["owner_workspace"] in (None, catalog._context["workspace"]) for row in group),
                 "LOGICAL_SOURCE_INVENTORY_UNPROVEN")

    targets = tuple(Ref("SourceVersion", identity) for identity in sorted(versions))
    for ref in targets:
        row = versions[ref.id]
        _require(not binding_required(row.get("kind")), "BOUND_SOURCE_ADMISSION_REQUIRED")
        _require((row.get("kind"), row.get("origin")) == ("DOCUMENT_REVIEW", "fictional_fixture"),
                 "LOGICAL_SOURCE_KIND_UNSUPPORTED")
        # The logical revocation can span scopes. This private reader only
        # supports a documented inventory in one exact, admitted scope.
        _require(row.get("scope_id") == scope, "LOGICAL_SOURCE_SCOPE_UNPROVEN")
        _check_row(catalog, ref, row, scope)
        _check_payload(ref, row, catalog._context["workspace"])

    publications = {ref: [] for ref in targets}
    for item in _reviewed_prefix(catalog, reader, publication_cut, anchors, limits):
        event = item.event
        if event.event_type == "PUBLISH_SOURCE" and event.target in publications:
            publications[event.target].append(item)
    for ref in targets:
        witnesses = publications[ref]
        _require(len(witnesses) == 1, "LOGICAL_SOURCE_PUBLICATION_UNPROVEN")
        (witness,) = witnesses
        event = witness.event
        _require(witness.verdict == "AUTHORIZED" and event.target_scope == scope
                 and 0 < event.recorded_sequence <= publication_cut.recorded_sequence
                 and event.effective_at <= publication_cut.effective_at
                 and event.recorded_at <= publication_cut.effective_at,
                 "LOGICAL_SOURCE_PUBLICATION_UNPROVEN")
    return tuple((ref, versions[ref.id]["content_hash"], publications[ref][0].event.event_id) for ref in targets)


def _revocation(catalog, reader, request, cut, anchors, limits):
    # Resolution materializes the event stream. Probe it before opening the reviewed view.
    events = catalog._execute(_EVENT_PROBE, probe=limits.max_events + 1)
    _require(len(events) <= limits.max_events, "EVENT_SCAN_TRUNCATED")
    receipt = catalog._execute(
        "MATCH (e:ChangeEvent {session_id:$session,event_id:$event}) "
        "RETURN properties(e) AS event LIMIT 2", event=request.change_id,
    )
    _require(len(receipt) == 1, "SOURCE_CHANGE_MISSING")
    event_workspace = receipt[0]["event"].get("workspace_id")
    _require(event_workspace in (None, catalog._context["workspace"]), "SESSION_MISMATCH")
    change = load_change(reader, request.change_id, cut.effective_at, anchors)
    if not change.applicable:
        raise CommandRejected(change.limitations[0] if change.limitations else "CHANGE_UNVERIFIED")
    _require(change.type == "REVOKE_SOURCE" and change.target.label in ("Source", "SourceVersion"),
             "SOURCE_CHANGE_UNSUPPORTED")
    _require(change.recorded_sequence == cut.recorded_sequence, "SOURCE_CHANGE_NOT_CURRENT")
    _require(change.scope_id in (None, request.scope_id), "UNAUTHORIZED")
    if change.target.label == "SourceVersion":
        target = read_pack_route_ref(catalog, change.target, expected_scope=request.scope_id)
        _require(target is not None, "ROUTE_REFERENCE_MISSING")
        _require(not binding_required(target.get("kind")), "BOUND_SOURCE_ADMISSION_REQUIRED")
    events = _events(catalog, request.scope_id, cut.recorded_sequence, reader, anchors).get(request.pack_id, ())
    current = _active(events, cut.effective_at)
    _require(current is not None, "CATALOG_NOT_ACTIVE")
    _require(_stored_pack(catalog, current) is not None, "CATALOG_INTEGRITY")
    return change


@dataclass
class _InverseBasis:
    depth: int | None = None
    checks: set[str] = field(default_factory=set)
    decisions: set[str] = field(default_factory=set)

    def include(self, action, expected):
        depth = validate_pack_dependency_dag(Ref("Action", action), expected)
        self.depth = depth if self.depth is None else max(self.depth, depth)
        refs = {node for edge in expected for node in (edge.source, edge.target)}
        self.checks.update(node.id for node in refs if node.label == "CheckResult")
        self.decisions.update(node.id for node in refs if node.label == "Decision")


def _parents(catalog, scope, child, remaining, basis):
    if child.label == "Decision":
        rows = catalog._execute(_ACTION_PARENT, scope=scope, identity=child.id, probe=remaining + 1)
        labels = ("Action",)
        relation = "VERIFIED_BY"
        # A Decision ID can have only one current owner.
        _require(len(rows) <= 1, "DECISION_INDEX_INCONSISTENT")
    elif child.label in ("SourceVersion", "CheckResult"):
        target = _node("n", child.label, "identity")
        rows = []
        for label, ids in (("CheckResult", basis.checks), ("Decision", basis.decisions)):
            if not ids:
                continue
            rows.extend(catalog._execute(
                f"MATCH {target}<-[:DEPENDS_ON]-(p:{label}) "
                "WHERE p.workspace_id=$workspace AND p.session_id=$session AND p.scope_id=$scope "
                f"AND p.{_KEYS[label]} IN $parents "
                "RETURN labels(p) AS labels, properties(p) AS record LIMIT $probe",
                scope=scope, identity=child.id, parents=sorted(ids), probe=remaining - len(rows) + 1,
            ))
            _require(len(rows) <= remaining, "ROUTE_TRUNCATED")
        labels = ("CheckResult", "Decision")
        relation = "DEPENDS_ON"
    else:
        return ()
    _require(len(rows) <= remaining, "ROUTE_TRUNCATED")
    edges = []
    for row in rows:
        (label,) = row.get("labels", labels)
        _require(label in labels, "INTEGRITY_ERROR")
        record = row["record"]
        parent = Ref(label, record[_KEYS[label]])
        _check_row(catalog, parent, record, scope)
        edge = RouteEdge(parent, relation, child)
        _edge_allowed(edge)
        edges.append(edge)
    _require(len(set(edges)) == len(edges), "INTEGRITY_ERROR")
    return tuple(edges)


def _reverse(catalog, scope, targets, limits, basis, *, logical=False):
    if not targets or basis.depth is None:
        return ()
    pending, seen, edges = deque((target, 0) for target in targets), set(targets), set()
    inventory_edges = len(targets) if logical else 0
    _require(len(seen) + logical <= limits.max_nodes, "ROUTE_TRUNCATED")
    while pending:
        remaining = limits.max_edges - inventory_edges - len(edges)
        child, depth = pending.popleft()
        parents = _parents(catalog, scope, child, remaining, basis)
        _require(not parents or depth < basis.depth, "ROUTE_DEPTH_EXCEEDED")
        for edge in parents:
            edges.add(edge)
            parent = edge.source
            if parent not in seen:
                seen.add(parent)
                _require(len(seen) + logical <= limits.max_nodes, "ROUTE_TRUNCATED")
                pending.append((parent, depth + 1))
    try:
        depth = _longest_depth(_adjacency(targets[0], edges))
    except _RouteLimited as error:
        raise CommandRejected(str(error)) from error
    _require(depth <= basis.depth, "ROUTE_DEPTH_EXCEEDED")
    return tuple(sorted(edges))


def _fixed_sources(catalog, reader, cut, anchors, action, saved, edges, target):
    fields = _canonical_body(action)
    command = CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, fields.get("environment"))
    plan = _resolve_catalog(catalog, command, cut, reader, anchors)
    if (plan.pack_version, plan.pack_digest, plan.scope_revision) != (
        saved["pack_version"], saved["pack_digest"], saved["scope_revision"],
    ):
        return False
    pack = _stored_pack(catalog, {"pack_id": plan.pack_id, "version": plan.pack_version, "digest": plan.pack_digest})
    if pack is None:
        return False
    selectors = _selector_contracts(pack, action.scope_id)
    edge_targets = {edge.target for edge in edges}
    for name in _evidence_names(plan, selectors):
        selector = selectors.get(name)
        if selector is None or selector["mode"] != "ACTION_VERSION":
            return False
        identity = fields.get(selector["field"])
        if not isinstance(identity, str) or not identity:
            return False
        ref = Ref("SourceVersion", identity)
        if ref == target or ref not in edge_targets:
            return False
    return True


def _proof(catalog, reader, cut, anchors, request, row, action, targets, limits, *, logical=False):
    scope = request.scope_id
    saved = _decision(catalog, row, scope, cut)
    problems = _decision_proof(catalog, saved, scope, limits)
    if problems:
        return saved, (), problems, ()
    edges = _decode_edges(_read_proof(saved)["expected"])
    paths, limits_hit = _target_paths(Ref("Action", action.action_id), tuple(sorted(edges)), targets, limits.max_paths)
    if limits_hit:
        return saved, (), set(limits_hit), edges
    # The initial variant proves independence only across the immediate event
    # at the same logical instant, with exact manifest-declared version pins.
    if not paths and not logical and (
        saved["knowledge_cutoff_sequence"] != cut.recorded_sequence - 1
        or utc_time(saved["effective_at"]) != cut.effective_at
        or not _fixed_sources(catalog, reader, cut, anchors, action, saved, edges, next(iter(targets)))
    ):
        problems.add("SOURCE_NONINTERFERENCE_UNPROVEN")
    return saved, paths, problems, edges


def _compare_source_paths(edges, targets, forward_paths, limits, logical, problems):
    roots = {edge.source for edge in edges if edge.relation == "VERIFIED_BY"}
    native_edges = set(edges)
    inverse, corroborated, witnesses = set(), set(), []
    for identity, paths in forward_paths.items():
        ref = Ref("Action", identity)
        if ref not in roots:
            continue
        inverse.add(identity)
        if logical and any(all(edge in native_edges for edge in path) for path in paths):
            corroborated.add(identity)
        available = limits.max_paths - len(witnesses)
        native_paths, path_gaps = _target_paths(ref, edges, targets, max(1, available))
        problems.update(path_gaps)
        if len(native_paths) > available:
            problems.add("PATH_EXPLANATION_TRUNCATED")
        observed, expected = set(native_paths), set(paths)
        if observed - expected or (not path_gaps and observed != expected):
            problems.add("SOURCE_PATH_SHADOW_DIVERGENCE")
        matched = (path for path in native_paths[:available] if not logical or path in expected)
        witnesses.extend((identity, path) for path in matched)
    return inverse, corroborated, witnesses


def _report(catalog, reader, cut, anchors, request, summary, change, limits, inventory):
    scope = request.scope_id
    logical = change.target.label == "Source"
    targets = {ref for ref, _, _ in inventory} if logical else {change.target}
    rows = catalog._execute(_ACTION_QUERY, scope=scope, probe=limits.max_actions + 1)
    problems = {"ACTION_SCAN_TRUNCATED"} if len(rows) > limits.max_actions else set()
    if logical:
        problems.add("LOGICAL_SOURCE_COVERAGE_UNPROVEN")
    universe, pending, terminal = [], set(), set()
    basis, forward_paths = _InverseBasis(), {}
    for entry in rows[:limits.max_actions]:
        row = entry["action"]
        identity = row["action_id"]
        action = read_action(catalog, identity, scope)
        _require(action is not None and action.state == row["state"], "ACTION_INTEGRITY")
        if action.pack_id != request.pack_id:
            continue
        current = row.get("current_decision_id")
        universe.append((identity, action.revision_id, action.payload_hash, action.state, current))
        if action.state in _TERMINAL:
            terminal.add(identity)
            continue
        pending.add(identity)
        if action.state not in _NONTERMINAL:
            problems.add("ACTION_STATE_UNPROVEN")
            continue
        try:
            saved, paths, proof_gaps, expected = _proof(catalog, reader, cut, anchors, request, row, action,
                                                        targets, limits, logical=logical)
            universe[-1] += (saved["evaluation_contract_sha256"],)
            problems.update(proof_gaps)
            if expected:
                basis.include(identity, expected)
                forward_paths[identity] = paths
        except CommandRejected as error:
            if error.code == "QUERY_BUDGET_EXHAUSTED":
                raise
            problems.add(error.code)
    try:
        edges = _reverse(catalog, scope, sorted(targets), limits, basis, logical=logical)
    except CommandRejected as error:
        problems.add(error.code)
        edges = ()
    inverse, corroborated, witnesses = _compare_source_paths(edges, targets, forward_paths, limits, logical, problems)
    forward = {identity for identity, paths in forward_paths.items() if paths}
    if len({row[0] for row in universe}) != len(universe):
        problems.add("ACTION_DUPLICATE")
    if inverse != forward:
        problems.add("SOURCE_SHADOW_DIVERGENCE")
    subject = change.target.id
    if logical:
        subject = [subject, [(ref.id, digest, published) for ref, digest, published in inventory]]
    watermark = sha256(_json([
        summary.workspace_id, summary.session_id, scope, request.pack_id, request.change_id,
        subject, summary.effective_at, cut.recorded_sequence, universe,
    ]).encode()).hexdigest()
    if request.expected_watermark is not None and request.expected_watermark != watermark:
        problems.add("STALE_UNIVERSE_WATERMARK")
        if logical:
            witnesses.clear()
            forward.clear()
            corroborated.clear()
    complete = not problems
    candidates = corroborated if logical else inverse
    return replace(
        summary, complete=complete, coverage_status="COMPLETE" if complete else "INCOMPLETE",
        action_count=len(universe), universe_digest=watermark, native_source_candidates=tuple(sorted(candidates)),
        full_candidates=tuple(sorted(forward)), native_source_paths=tuple(witnesses), terminal_ids=tuple(sorted(terminal)),
        independent_ids=tuple(sorted(pending - inverse)) if complete else (),
        uncertain_ids=() if complete else tuple(sorted(pending)), limitations=tuple(sorted(problems)),
    )


def evaluate_source_revocation(catalog, reader, cut, anchors, request, summary, limits):
    """Read one authorized revocation in the existing owner snapshot."""
    change = _revocation(catalog, reader, request, cut, anchors, limits)
    inventory = ()
    if change.target.label == "Source":
        published_before = WorkCut(change.effective_at, cut.recorded_sequence - 1)
        inventory = _logical_source_inventory(catalog, reader, published_before, anchors, request.scope_id,
                                              change.target.id, limits)
        summary = replace(summary, logical_source_id=change.target.id,
                          logical_source_version_ids=tuple(ref.id for ref, _, _ in inventory))
    else:
        summary = replace(summary, source_version_id=change.target.id)
    return _report(catalog, reader, cut, anchors, request, summary, change, limits, inventory)
