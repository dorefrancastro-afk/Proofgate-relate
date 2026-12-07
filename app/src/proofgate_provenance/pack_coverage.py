"""Compare a trusted v2 route contract with one native workspace observation."""

from dataclasses import dataclass

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import Ref

from .coverage import _node_refs, _query_reason, _valid_path, _validated_paths
from .pack_routes import (
    observe_pack_routes, read_pack_route_ref, reversed_pack_expected, validate_pack_dependency_dag,
)
from .routes import RouteEdge


_READ_ERRORS = (CommandRejected, StoreUnavailable, relate.RelateError, TimeoutError, ValueError)
_MAX_VERIFY_NODES = 2_000
_MAX_VERIFY_EDGES = 6_000


@dataclass(frozen=True)
class PackRouteComparison:
    expected_edges: tuple[RouteEdge, ...] = ()
    observed_edges: tuple[RouteEdge, ...] = ()
    missing_edges: tuple[RouteEdge, ...] = ()
    unexpected_edges: tuple[RouteEdge, ...] = ()
    reversed_edges: tuple[RouteEdge, ...] = ()
    mismatched_refs: tuple[Ref, ...] = ()
    validated_paths: tuple[tuple[RouteEdge, ...], ...] = ()
    limitations: tuple[str, ...] = ()

    @property
    def complete(self):
        return not self.limitations


def _require_route_shape(condition):
    if not condition:
        raise ValueError("Unexpected native VERIFY route shape")


def validate_complete_verify_routes(coverage, *, action_id, revision_id, decision_id,
                                    max_nodes=_MAX_VERIFY_NODES, max_edges=_MAX_VERIFY_EDGES):
    """Validate the directed routes in a complete, action-bound VERIFY observation."""
    _require_route_shape(type(coverage) is PackRouteComparison and coverage.complete)
    _validate_verify_route_shape(coverage, action_id=action_id, revision_id=revision_id,
                                 decision_id=decision_id, max_nodes=max_nodes, max_edges=max_edges)


def validate_partial_verify_paths(coverage, *, action_id, revision_id, decision_id,
                                  max_nodes=_MAX_VERIFY_NODES, max_edges=_MAX_VERIFY_EDGES):
    """Ensure retained paths in incomplete coverage still witness the exact VERIFY."""
    _require_route_shape(type(coverage) is PackRouteComparison and not coverage.complete)
    expected, observed, paths = coverage.expected_edges, coverage.observed_edges, coverage.validated_paths
    _require_route_shape(type(paths) is tuple)
    if not paths:
        return
    _require_route_shape(
        all(type(edges) is tuple and len(edges) <= max_edges for edges in (expected, observed))
        and len(paths) <= len(expected)
    )
    expected_set = set(expected)
    _require_route_shape(len(_node_refs(expected_set)) <= max_nodes)
    root = Ref("Action", action_id)
    _require_verify_root(expected_set, root, revision_id, decision_id)
    depth = validate_pack_dependency_dag(root, expected)
    _require_route_shape(
        all(type(path) is tuple and 0 < len(path) <= depth for path in paths)
        and sum(map(len, paths)) <= max_edges
        and len(set(paths)) == len(paths)
    )
    corroborated = _validated_paths(paths, (root,), expected_set, set(observed), set(coverage.mismatched_refs))
    _require_route_shape(len(corroborated) == len(paths))


def _validate_verify_route_shape(coverage, *, action_id, revision_id, decision_id, max_nodes=_MAX_VERIFY_NODES, max_edges=_MAX_VERIFY_EDGES):
    """Check the recorded subgraph's shape independently of evidence completeness."""
    expected, observed, paths = coverage.expected_edges, coverage.observed_edges, coverage.validated_paths
    _require_route_shape(
        all(type(items) is tuple for items in (expected, observed, paths))
        and 0 < len(expected) == len(observed) <= max_edges
        and not (coverage.missing_edges or coverage.unexpected_edges
                 or coverage.reversed_edges or coverage.mismatched_refs)
    )
    _require_route_shape(all(type(edge) is RouteEdge for edge in (*expected, *observed)))
    available = set(expected)
    _require_route_shape(len(available) == len(expected) and available == set(observed))
    _validate_verify_witness_paths(paths, available, action_id=action_id, revision_id=revision_id,
                                   decision_id=decision_id, max_nodes=max_nodes, max_edges=max_edges)


def _require_verify_root(available, root, revision_id, decision_id):
    outgoing = {edge for edge in available if edge.source == root}
    _require_route_shape(outgoing == {
        RouteEdge(root, "EXECUTES", Ref("ActionRevision", revision_id)),
        RouteEdge(root, "VERIFIED_BY", Ref("Decision", decision_id)),
    })


def _validate_verify_witness_paths(paths, available, *, action_id, revision_id, decision_id,
                                   max_nodes=_MAX_VERIFY_NODES, max_edges=_MAX_VERIFY_EDGES):
    """Check witness structure against supplied edges without asserting their provenance."""
    _require_route_shape(0 < len(paths) <= len(available) <= max_edges)
    _require_route_shape(len(_node_refs(available)) <= max_nodes)
    root = Ref("Action", action_id)
    _require_verify_root(available, root, revision_id, decision_id)
    depth = validate_pack_dependency_dag(root, tuple(available))
    consumers = {edge.source for edge in available}
    covered, unique_paths = set(), set()
    remaining_steps = max_edges
    for path in paths:
        _require_route_shape(type(path) is tuple and 0 < len(path) <= depth)
        remaining_steps -= len(path)
        if remaining_steps < 0:
            raise ValueError("ROUTE_TRUNCATED")
        _require_route_shape(_valid_path(path, (root,), available, consumers) and path not in unique_paths)
        unique_paths.add(path)
        covered.update(path)
    _require_route_shape(covered == available)


def _unproven_references(catalog, edges, expected_scope, limitations):
    invalid = set()
    for ref in sorted(_node_refs(edges)):
        try:
            if read_pack_route_ref(catalog, ref, expected_scope=expected_scope) is not None:
                continue
            limitations.add("EVIDENCE_MISSING")
        except _READ_ERRORS as error:
            limitations.add(_query_reason(error))
        invalid.add(ref)
    return invalid


def _compare_observation(catalog, root, expected, observation, scope):
    observed = set(observation.edges)
    missing, unexpected = expected - observed, observed - expected
    limitations = set(observation.limitations)
    if missing:
        limitations.add("MISSING_DEPENDENCY")
    if unexpected:
        limitations.add("UNEXPECTED_DEPENDENCY")
    reversed_edges, invalid = (), set()
    failed_read = limitations & {"ROUTE_TRUNCATED", "ROUTE_TIMEOUT", "ROUTE_QUERY_ERROR"}
    if missing and not failed_read:
        invalid = _unproven_references(catalog, missing, scope, limitations)
        reversible = tuple(sorted(edge for edge in missing if edge.source not in invalid and edge.target not in invalid))
        try:
            reversed_edges = reversed_pack_expected(catalog, reversible, expected_scope=scope)
        except _READ_ERRORS as error:
            limitations.add(_query_reason(error))
        if reversed_edges:
            limitations.add("REVERSED_DEPENDENCY")
    paths = _validated_paths(observation.paths, (root,), expected, observed, invalid)
    if expected - {edge for path in paths for edge in path}:
        limitations.add("UNVERIFIED_REQUIRED_PATH")
    return PackRouteComparison(tuple(sorted(expected)), observation.edges, tuple(sorted(missing)),
                               tuple(sorted(unexpected)), reversed_edges, tuple(sorted(invalid)),
                               paths, tuple(sorted(limitations)))


def compare_pack_routes(catalog, root: Ref, expected_edges: tuple[RouteEdge, ...], *,
                        expected_scope: str, decision_id: str | None = None,
                        max_nodes: int = 2000, max_edges: int = 6000) -> PackRouteComparison:
    """Compare caller-independent expected evidence edges inside the owner's transaction."""
    if not expected_edges:
        return PackRouteComparison(limitations=("EXPECTED_CONTRACT_EMPTY",))
    if (not isinstance(expected_scope, str) or not expected_scope.strip()
            or not all(type(limit) is int and 0 < limit < 2**63 - 1 for limit in (max_nodes, max_edges))):
        return PackRouteComparison(limitations=("CONTRACT_INVALID",))
    try:
        depth = validate_pack_dependency_dag(root, expected_edges)
    except (AttributeError, TypeError, ValueError):
        return PackRouteComparison(limitations=("CONTRACT_INVALID",))
    expected = set(expected_edges)
    if len(expected) > max_edges or len(_node_refs(expected)) > max_nodes:
        ordered = tuple(sorted(expected))
        return PackRouteComparison(expected_edges=ordered, missing_edges=ordered, limitations=("ROUTE_TRUNCATED",))
    observation = observe_pack_routes(catalog, root, depth_bound=depth, expected_scope=expected_scope,
                                      decision_id=decision_id, max_nodes=max_nodes, max_edges=max_edges)
    return _compare_observation(catalog, root, expected, observation, expected_scope)
