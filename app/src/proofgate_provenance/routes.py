"""Read bounded authorization routes and check them against a declared dependency DAG."""

from collections import defaultdict, deque
from dataclasses import dataclass

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import History, Link, Ref, _allows, _node, _restore_link, _validate_ref


_AUTHORIZATION_RELATIONS = {
    "Action": ("VERIFIED_BY",),
    "Decision": ("DEPENDS_ON", "USES_SCOPE"),
    "CheckResult": ("DEPENDS_ON",),
}
_TIMED_OUT = "Neo.ClientError.Transaction.TransactionTimedOut"


@dataclass(frozen=True, order=True)
class RouteEdge:
    source: Ref
    relation: str
    target: Ref


@dataclass(frozen=True)
class RouteObservation:
    edges: tuple[RouteEdge, ...] = ()
    paths: tuple[tuple[RouteEdge, ...], ...] = ()
    limitations: tuple[str, ...] = ()


class _RouteLimited(Exception):
    """A route observation cannot be used as complete evidence."""


def validate_dependency_dag(root: Ref, expected_edges: tuple[RouteEdge, ...]) -> int:
    """Return the maximum edge depth of an independently declared, rooted DAG."""
    _validate_ref(root)
    if len(set(expected_edges)) != len(expected_edges):
        raise ValueError("The dependency contract repeats a relationship")
    for edge in expected_edges:
        _validate_route_edge(edge)
    graph = _adjacency(root, expected_edges)
    if len(_witnesses(root, graph)) != len(graph):
        raise ValueError("The dependency contract contains edges disconnected from its root")
    try:
        return _longest_depth(graph)
    except _RouteLimited as error:
        raise ValueError("The dependency contract contains a cycle") from error


def read_routes(
    history: History, root: Ref, *, depth_bound: int, decision_id: str | None = None,
    max_nodes: int = 2000, max_edges: int = 6000,
) -> RouteObservation:
    """Observe typed, session-local edges in the caller's existing read or write transaction."""
    _validate_ref(root)
    if root.label == "Action" and (not isinstance(decision_id, str) or not decision_id):
        raise ValueError("An Action route requires its explicit Decision ID")
    _validate_limits(depth_bound, max_nodes, max_edges)
    selected = Ref("Decision", decision_id) if root.label == "Action" else None
    observed = []
    try:
        _collect(history, root, selected, depth_bound, max_nodes, max_edges, observed)
        graph = _adjacency(root, observed)
        if _longest_depth(graph) > depth_bound:
            raise _RouteLimited("ROUTE_DEPTH_EXCEEDED")
        paths = _terminal_paths(root, graph)
    except (CommandRejected, StoreUnavailable, relate.RelateError, TimeoutError, _RouteLimited) as error:
        return RouteObservation(tuple(sorted(observed)), limitations=(_limitation(error),))
    return RouteObservation(tuple(sorted(observed)), paths)


def reversed_expected(history: History, expected_edges: tuple[RouteEdge, ...]) -> tuple[RouteEdge, ...]:
    """Return expected forward edges with an exact reverse present in the same session."""
    found = []
    for edge in expected_edges:
        _validate_route_edge(edge)
        source = _node("a", edge.source.label, "source")
        target = _node("b", edge.target.label, "target")
        if history.query(
            f"MATCH {target}-[r]->{source} WHERE type(r)=$relation RETURN 1 AS observed LIMIT 1",
            {"session": history.session_id, "source": edge.source.id,
             "target": edge.target.id, "relation": edge.relation},
        ):
            found.append(edge)
    return tuple(sorted(found))


def _validate_route_edge(edge: RouteEdge) -> None:
    _validate_ref(edge.source)
    _validate_ref(edge.target)
    if edge.relation not in _AUTHORIZATION_RELATIONS.get(edge.source.label, ()):
        raise ValueError("The dependency contract contains an unsupported relationship")
    if not _allows(edge.source, Link(edge.relation, edge.target)):
        raise ValueError("The dependency contract contains an invalid target type")


def _validate_limits(depth_bound: int, max_nodes: int, max_edges: int) -> None:
    for limit, minimum in ((depth_bound, 0), (max_nodes, 1), (max_edges, 0)):
        if type(limit) is not int or not minimum <= limit < 2**63 - 1:
            raise ValueError("Route limits must be bounded nonnegative integers")


def _collect(history, root, selected, depth_bound, max_nodes, max_edges, observed) -> None:
    frontier = deque([(root, 0)])
    discovered = {root}
    while frontier:
        source, depth = frontier.popleft()
        if history.get(source) is None:
            raise _RouteLimited("ROUTE_REFERENCE_MISSING")
        relations = _AUTHORIZATION_RELATIONS.get(source.label, ())
        if not relations:
            continue
        remaining = max_edges - len(observed)
        links = _outgoing(history, source, relations, selected, remaining)
        for link in links:
            observed.append(RouteEdge(source, link.relation, link.target))
            if link.target in discovered:
                continue
            discovered.add(link.target)
            if len(discovered) > max_nodes:
                raise _RouteLimited("ROUTE_TRUNCATED")
            if depth < depth_bound:
                frontier.append((link.target, depth + 1))


def _outgoing(history, source, relations, selected, remaining) -> tuple[Link, ...]:
    origin = _node("n", source.label, "id")
    selector = " AND p.decision_id=$decision" if source.label == "Action" else ""
    params = {"session": history.session_id, "id": source.id,
              "relations": list(relations), "probe": remaining + 1}
    if selected is not None and source.label == "Action":
        params["decision"] = selected.id
    rows = history.query(
        f"MATCH {origin}-[r]->(p) WHERE type(r) IN $relations{selector} "
        "RETURN type(r) AS relation, labels(p) AS labels, properties(p) AS record LIMIT $probe",
        params,
    )
    if len(rows) > remaining:
        raise _RouteLimited("ROUTE_TRUNCATED")
    links = tuple(_restore_link(source, row, history.session_id) for row in rows)
    if len(set(links)) != len(links):
        raise _RouteLimited("ROUTE_INTEGRITY_ERROR")
    return tuple(sorted(links))


def _adjacency(root: Ref, edges) -> dict[Ref, list[RouteEdge]]:
    graph = defaultdict(list, {root: []})
    for edge in edges:
        graph[edge.source].append(edge)
        graph.setdefault(edge.target, [])
    return graph


def _witnesses(root: Ref, graph: dict[Ref, list[RouteEdge]]) -> dict[Ref, RouteEdge | None]:
    witness = {root: None}
    frontier = deque([root])
    while frontier:
        for edge in sorted(graph[frontier.popleft()]):
            if edge.target not in witness:
                witness[edge.target] = edge
                frontier.append(edge.target)
    return witness


def _longest_depth(graph: dict[Ref, list[RouteEdge]]) -> int:
    incoming = dict.fromkeys(graph, 0)
    depths = dict.fromkeys(graph, 0)
    for edges in graph.values():
        for edge in edges:
            incoming[edge.target] += 1
    ready = deque(node for node, count in incoming.items() if count == 0)
    remaining = len(graph)
    while ready:
        source = ready.popleft()
        remaining -= 1
        for edge in graph[source]:
            target = edge.target
            depths[target] = max(depths[target], depths[source] + 1)
            incoming[target] -= 1
            if not incoming[target]:
                ready.append(target)
    if remaining:
        raise _RouteLimited("ROUTE_CYCLE")
    return max(depths.values())


def _terminal_paths(root: Ref, graph: dict[Ref, list[RouteEdge]], *,
                    terminal=None, max_steps: int | None = None) -> tuple[tuple[RouteEdge, ...], ...]:
    prefixes = _witnesses(root, graph)
    suffixes = _evidence_successors(graph, terminal)
    paths = []
    covered = set()
    steps = 0
    for edges in graph.values():
        for edge in edges:
            if edge in covered or edge.target not in suffixes:
                continue
            # The current edge and each repeated prefix/suffix edge use one step.
            remaining = None if max_steps is None else max_steps - steps - 1
            if remaining is not None and remaining < 0:
                raise _RouteLimited("ROUTE_TRUNCATED")
            before = _trace(edge.source, prefixes, lambda item: item.source, limit=remaining)
            after = _trace(edge.target, suffixes, lambda item: item.target,
                           limit=None if remaining is None else remaining - len(before))
            path = (*reversed(before), edge, *after)
            steps += len(path)
            covered.update(path)
            paths.append(path)
    return tuple(sorted(paths))


def _evidence_successors(graph: dict[Ref, list[RouteEdge]], terminal) -> dict[Ref, RouteEdge | None]:
    incoming = defaultdict(list)
    for edges in graph.values():
        for edge in edges:
            incoming[edge.target].append(edge)
    if terminal is None:
        terminal = lambda node: node.label not in _AUTHORIZATION_RELATIONS
    terminals = [node for node in sorted(graph) if terminal(node)]
    successors = dict.fromkeys(terminals)
    frontier = deque(terminals)
    while frontier:
        for edge in sorted(incoming[frontier.popleft()]):
            if edge.source not in successors:
                successors[edge.source] = edge
                frontier.append(edge.source)
    return successors


def _trace(start: Ref, steps: dict[Ref, RouteEdge | None], next_ref, *,
           limit: int | None = None) -> list[RouteEdge]:
    edges = []
    edge = steps[start]
    while edge is not None:
        if limit is not None and len(edges) >= limit:
            raise _RouteLimited("ROUTE_TRUNCATED")
        edges.append(edge)
        edge = steps[next_ref(edge)]
    return edges


def _limitation(error: Exception) -> str:
    if isinstance(error, _RouteLimited):
        return str(error)
    if isinstance(error, CommandRejected):
        return "ROUTE_INTEGRITY_ERROR"
    if isinstance(error, TimeoutError) or getattr(error, "neo4j_code", None) == _TIMED_OUT:
        return "ROUTE_TIMEOUT"
    return "ROUTE_QUERY_ERROR"
