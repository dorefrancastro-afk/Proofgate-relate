"""Observe bounded native evidence routes in the v2 owner's transaction."""

from collections import Counter, deque
from hashlib import sha256

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import Ref, _verified_record
from proofgate_graph.schema_v2 import CATALOG_RELATIONS
from proofgate_graph.source_binding import _hex, binding_required
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import CatalogRef, VersionedCatalog

from .routes import (
    RouteEdge, RouteObservation, _RouteLimited, _adjacency, _limitation, _longest_depth,
    _terminal_paths, _validate_limits, _witnesses,
)


_KEYS = {
    "Action": "action_id",
    "ActionRevision": "revision_id",
    "Approval": "approval_id",
    "SourceVersion": "source_version_id",
    "Decision": "decision_id",
    "CheckResult": "check_id",
    **dict.fromkeys(CATALOG_RELATIONS, "version_id"),
}
_SCOPED = {"Action", "ActionRevision", "Approval", "Decision", "CheckResult"}
_TARGETS = {
    ("Action", "EXECUTES"): {"ActionRevision"},
    ("Action", "VERIFIED_BY"): {"Decision"},
    ("Approval", "APPROVES"): {"ActionRevision"},
    ("Approval", "AUTHORIZED_BY"): {"SourceVersion"},
    ("Decision", "DEPENDS_ON"): {"CheckResult", "ActionRevision", "DomainPackVersion", "SourceVersion"},
    ("CheckResult", "DEPENDS_ON"): {"CheckResult", "ActionRevision", "RuleVersion", "SourceVersion", "Approval"},
    **{(origin, relation): {target} for origin, targets in CATALOG_RELATIONS.items()
       for target, relation in targets.items()},
}
_REQUIRED = {
    "Action": {"EXECUTES": 1},
    "Approval": {"APPROVES": 1, "AUTHORIZED_BY": 1},
}


def _ref(ref):
    if type(ref) is not Ref or ref.label not in _KEYS or not isinstance(ref.id, str) or not ref.id.strip():
        raise ValueError("An exact v2 route reference is required")


def _require_transaction(catalog):
    if not isinstance(catalog, VersionedCatalog) or not catalog._store._in_transaction:
        raise CommandRejected("CATALOG_TRANSACTION_REQUIRED")


def _node(name, label, parameter):
    workspace = "" if label == "SourceVersion" else "workspace_id:$workspace, "
    return f"({name}:{label} {{{workspace}session_id:$session, {_KEYS[label]}:${parameter}}})"


def _check_row(catalog, ref, row, scope):
    owner = catalog._context
    workspace = row.get("workspace_id")
    workspace_required = ref.label != "SourceVersion" or binding_required(row.get("kind"))
    if (row.get("session_id") != owner["session"] or row.get(_KEYS[ref.label]) != ref.id
            or workspace not in (None, owner["workspace"]) or (workspace_required and workspace is None)):
        raise CommandRejected("INTEGRITY_ERROR")
    if scope is not None:
        actual = row.get("scope_id")
        if (ref.label in _SCOPED and actual != scope
                or ref.label == "SourceVersion" and actual not in (None, scope)):
            raise CommandRejected("INTEGRITY_ERROR")


def _check_payload(ref, row, workspace):
    if ref.label == "SourceVersion":
        _verified_record(ref, row, lambda: workspace)
        if binding_required(row.get("kind")) and not row.get("binding_sha256"):
            raise CommandRejected("INTEGRITY_ERROR")
    if ref.label == "ActionRevision":
        _digest(row, "canonical_payload", "payload_hash")
    if ref.label in CATALOG_RELATIONS:
        identity = CatalogRef(ref.label, row.get("logical_id"), row.get("version")).identity
        if identity != ref.id:
            raise CommandRejected("INTEGRITY_ERROR")
        _digest(row, "canonical", "sha256")


def _digest(row, content, digest):
    value = row.get(content)
    if not isinstance(value, str) or sha256(value.encode()).hexdigest() != row.get(digest):
        raise CommandRejected("INTEGRITY_ERROR")


def read_pack_route_ref(catalog, ref: Ref, *, expected_scope: str | None = None) -> dict | None:
    """Retrieve one exact typed reference and reject a mismatched native record."""
    _require_transaction(catalog)
    _ref(ref)
    origin = _node("n", ref.label, "identity")
    rows = catalog._execute(f"MATCH {origin} RETURN labels(n) AS labels, properties(n) AS record LIMIT 2",
                            identity=ref.id)
    if not rows:
        return None
    if len(rows) != 1 or rows[0]["labels"] != [ref.label]:
        raise CommandRejected("INTEGRITY_ERROR")
    record = rows[0]["record"]
    _check_row(catalog, ref, record, expected_scope)
    _check_payload(ref, record, catalog._context["workspace"])
    return record


def _edge_allowed(edge):
    _ref(edge.source)
    _ref(edge.target)
    if edge.target.label not in _TARGETS.get((edge.source.label, edge.relation), ()):
        raise ValueError("The v2 dependency contract contains an invalid relationship")


def validate_pack_dependency_dag(root: Ref, expected_edges: tuple[RouteEdge, ...]) -> int:
    """Check expected v2 edge types, reachability and acyclicity."""
    _ref(root)
    if len(set(expected_edges)) != len(expected_edges):
        raise ValueError("The v2 dependency contract repeats a relationship")
    for edge in expected_edges:
        _edge_allowed(edge)
    graph = _adjacency(root, expected_edges)
    if len(_witnesses(root, graph)) != len(graph):
        raise ValueError("The v2 dependency contract contains disconnected edges")
    try:
        return _longest_depth(graph)
    except _RouteLimited as error:
        raise ValueError("The v2 dependency contract contains a cycle") from error


def _known_relation(row, source, scope, catalog):
    labels, target, relation = row["labels"], row["record"], row["relation"]
    if len(labels) != 1 or labels[0] not in _TARGETS.get((source.label, relation), ()):
        raise CommandRejected("INTEGRITY_ERROR")
    label = labels[0]
    identity = target.get(_KEYS[label])
    if not isinstance(identity, str) or not identity.strip():
        raise CommandRejected("INTEGRITY_ERROR")
    ref = Ref(label, identity)
    _check_row(catalog, ref, target, scope)
    _check_payload(ref, target, catalog._context["workspace"])
    return RouteEdge(source, relation, ref)


_CHECK_CUT_TEXT = (
    "workspace_id", "session_id", "scope_id", "decision_id", "action_id", "revision_id", "payload_hash",
    "evaluator_version", "evaluated_at", "effective_at",
)
_CHECK_CUT_INTEGERS = (("action_revision", 1), ("knowledge_cutoff_sequence", 0))


def _same_check_cut(record, target):
    for field in _CHECK_CUT_TEXT:
        value = record.get(field)
        if type(value) is not str or not value.strip() or type(target.get(field)) is not str or target[field] != value:
            return False
    for field, minimum in _CHECK_CUT_INTEGERS:
        value = record.get(field)
        if type(value) is not int or not minimum <= value < 2**63:
            return False
        if type(target.get(field)) is not int or target[field] != value:
            return False
    try:
        _hex(record["payload_hash"], 64)
        utc_time(record["effective_at"])
        utc_time(record["evaluated_at"])
    except ValueError:
        return False
    return True


def _same_revision(record, target, target_ordinal):
    ordinal = record.get("action_revision")
    observed = target.get(target_ordinal)
    if type(ordinal) is not int or not 1 <= ordinal < 2**63 or type(observed) is not int or observed != ordinal:
        return False
    for key in ("revision_id", "payload_hash", "scope_id"):
        value = record.get(key)
        if type(value) is not str or not value.strip() or target.get(key) != value:
            return False
    return True


def _matched_coordinates(edge, record, target):
    if edge.target.label == "ActionRevision":
        return _same_revision(record, target, "revision")
    if edge.relation == "AUTHORIZED_BY":
        return (target.get("kind"), target.get("source_version_id")) == (
            "AUTHORITY", record.get("authority_version_id"),
        )
    if edge.relation == "VERIFIED_BY":
        return (target.get("action_id") == edge.source.id
                and _same_revision(record, target, "action_revision"))
    return True


def _native_outgoing(catalog, source, relations, decision, remaining):
    origin = _node("n", source.label, "identity")
    selector = ""
    filters = {"identity": source.id, "relations": relations, "probe": remaining + 1}
    if source.label == "Action" and decision is not None:
        selector = " AND (type(r) <> 'VERIFIED_BY' OR p.decision_id = $decision)"
        filters["decision"] = decision
    rows = catalog._execute(
        f"MATCH {origin}-[r]->(p) WHERE type(r) IN $relations{selector} "
        "RETURN type(r) AS relation, labels(p) AS labels, properties(p) AS record LIMIT $probe",
        **filters,
    )
    if len(rows) > remaining:
        raise _RouteLimited("ROUTE_TRUNCATED")
    return rows


def _cardinality(source, chosen, edges):
    required = _REQUIRED.get(source.label, {})
    if source.label == "Action" and chosen is not None:
        required = required | {"VERIFIED_BY": 1}
    counts = Counter(edge.relation for edge in edges)
    if any(counts[relation] > count for relation, count in required.items()):
        raise CommandRejected("INTEGRITY_ERROR")
    return any(counts[relation] < count for relation, count in required.items())


def _outgoing(catalog, source, row, chosen, scope, remaining, *, check_cut_required):
    relations = [relation for label, relation in _TARGETS if label == source.label
                 and (relation != "VERIFIED_BY" or chosen is not None)]
    if not relations:
        return ()
    edges = []
    for native in _native_outgoing(catalog, source, relations, chosen, remaining):
        edge = _known_relation(native, source, scope, catalog)
        if not _matched_coordinates(edge, row, native["record"]):
            raise CommandRejected("INTEGRITY_ERROR")
        if (check_cut_required and edge.relation == "DEPENDS_ON" and edge.target.label == "CheckResult"
                and not _same_check_cut(row, native["record"])):
            raise CommandRejected("INTEGRITY_ERROR")
        edges.append(edge)
    if len(set(edges)) != len(edges):
        raise CommandRejected("INTEGRITY_ERROR")
    return tuple(sorted(edges))


def _walk(catalog, root, scope, decision, limits, observed):
    depth_bound, max_nodes, max_edges = limits
    frontier = deque([(root, 0, False)])
    discovered = {root}
    missing = False
    while frontier:
        source, depth, check_cut_required = frontier.popleft()
        row = read_pack_route_ref(catalog, source, expected_scope=scope)
        if row is None:
            raise _RouteLimited("ROUTE_REFERENCE_MISSING")
        if source.label == "Decision":
            # An absent operation must not exempt a VERIFY route. Explicit execution
            # decisions retain their separate proof contract.
            check_cut_required = row.get("evaluation_operation") != "EXECUTE"
        edges = _outgoing(catalog, source, row, decision, scope, max_edges - len(observed),
                          check_cut_required=check_cut_required)
        if _cardinality(source, decision, edges):
            missing = True
        observed.extend(edges)
        new_targets = {edge.target for edge in edges} - discovered
        discovered.update(new_targets)
        if len(discovered) > max_nodes:
            raise _RouteLimited("ROUTE_TRUNCATED")
        if depth < depth_bound:
            frontier.extend((target, depth + 1, check_cut_required) for target in sorted(new_targets))
    if missing:
        raise _RouteLimited("ROUTE_REFERENCE_MISSING")


def observe_pack_routes(catalog, root: Ref, *, depth_bound: int, decision_id: str | None = None,
                        max_nodes: int = 2000, max_edges: int = 6000,
                        expected_scope: str | None = None) -> RouteObservation:
    """Observe v2 routes at the caller's native snapshot.

    Apply the existing edge ceiling to collected edges and separately to the
    sum of edge occurrences in the witnesses. A limited walk returns no paths.
    """
    _require_transaction(catalog)
    _ref(root)
    if decision_id is not None and (root.label != "Action" or not isinstance(decision_id, str)
                                    or not decision_id.strip()):
        raise ValueError("An explicit Decision ID belongs to an Action route")
    _validate_limits(depth_bound, max_nodes, max_edges)
    observed = []
    try:
        _walk(catalog, root, expected_scope, decision_id, (depth_bound, max_nodes, max_edges), observed)
        graph = _adjacency(root, observed)
        if _longest_depth(graph) > depth_bound:
            raise _RouteLimited("ROUTE_DEPTH_EXCEEDED")
        paths = _terminal_paths(root, graph, terminal=lambda node: not graph[node], max_steps=max_edges)
    except (CommandRejected, StoreUnavailable, relate.RelateError, TimeoutError, _RouteLimited) as error:
        return RouteObservation(tuple(sorted(observed)), limitations=(_limitation(error),))
    return RouteObservation(tuple(sorted(observed)), paths)


def reversed_pack_expected(catalog, expected_edges: tuple[RouteEdge, ...], *,
                           expected_scope: str | None = None) -> tuple[RouteEdge, ...]:
    """Find reversed expected links between exact same-context references."""
    _require_transaction(catalog)
    found = []
    for edge in expected_edges:
        _edge_allowed(edge)
        if any(read_pack_route_ref(catalog, ref, expected_scope=expected_scope) is None
               for ref in (edge.source, edge.target)):
            continue
        source = _node("a", edge.source.label, "source")
        target = _node("b", edge.target.label, "target")
        if catalog._execute(
            f"MATCH {target}-[r]->{source} "
            "WHERE type(r)=$relation AND (a.workspace_id IS NULL OR a.workspace_id=$workspace) "
            "AND (b.workspace_id IS NULL OR b.workspace_id=$workspace) RETURN 1 AS observed LIMIT 1",
            source=edge.source.id, target=edge.target.id, relation=edge.relation,
        ):
            found.append(edge)
    return tuple(sorted(found))
