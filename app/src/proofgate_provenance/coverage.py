"""Compare persisted authorization routes against an independent expected graph."""

from collections import defaultdict

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import History, Ref

from .model import CoveragePlan, CoverageReport
from .routes import RouteEdge, read_routes, reversed_expected, validate_dependency_dag


_EVIDENCE_LABELS = {"Source", "SourceVersion", "PurchaseProposal", "Approval"}
_ROUTE_QUERY_FAILURES = {"QUERY_TIMEOUT", "QUERY_ERROR", "ROUTE_TIMEOUT", "ROUTE_QUERY_ERROR"}


def _reachable(root: Ref, outgoing: dict[Ref, list[RouteEdge]]) -> set[RouteEdge]:
    pending = [root]
    visited: set[Ref] = set()
    edges: set[RouteEdge] = set()
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        adjacent = outgoing.get(current, ())
        edges.update(adjacent)
        pending.extend(edge.target for edge in adjacent)
    return edges


def _root_depths(plan, expected, limitations):
    outgoing = defaultdict(list)
    for edge in expected:
        outgoing[edge.source].append(edge)
    seen = set()
    depth_by_root = {}
    for root in sorted(set(plan.roots)):
        required = _reachable(root, outgoing)
        seen.update(required)
        if not required:
            limitations.add("ROOT_WITHOUT_REQUIRED_EDGES")
            continue
        if not any(edge.relation == "DEPENDS_ON" and edge.target.label in _EVIDENCE_LABELS for edge in required):
            limitations.add("MISSING_REQUIRED_EVIDENCE")
        try:
            depth_by_root[root] = validate_dependency_dag(root, tuple(sorted(required)))
        except (TypeError, ValueError):
            limitations.add("CONTRACT_INVALID")
    if seen != expected:
        limitations.add("CONTRACT_DISCONNECTED")
    return depth_by_root


def _query_reason(error) -> str:
    if isinstance(error, TimeoutError):
        return "QUERY_TIMEOUT"
    if isinstance(error, CommandRejected) and error.code == "INTEGRITY_ERROR":
        return "EVIDENCE_INTEGRITY"
    return "QUERY_ERROR"


def _observations(history, plan, depths, max_nodes, max_edges, limitations):
    edges, paths = set(), set()
    for root, depth in depths.items():
        try:
            observation = read_routes(
                history, root, depth_bound=depth, decision_id=plan.decision_id,
                max_nodes=max_nodes, max_edges=max_edges,
            )
        except (CommandRejected, StoreUnavailable, relate.Error, TimeoutError, ValueError) as error:
            limitations.add(_query_reason(error))
            continue
        edges.update(observation.edges)
        limitations.update(observation.limitations)
        if not observation.limitations:
            paths.update(observation.paths)
    return edges, paths


def _node_refs(edges):
    return {ref for edge in edges for ref in (edge.source, edge.target)}


def _reference_reason(ref, row, plan):
    if row is None:
        return "EVIDENCE_MISSING"
    if row.get("session_id") != plan.session_id:
        return "SESSION_MISMATCH"
    if ref.label in {"Action", "Decision"}:
        expected = (plan.action_id, plan.action_revision, plan.payload_hash)
        actual = (row.get("action_id"), row.get("action_revision"), row.get("payload_hash"))
        if actual != expected:
            return "EVIDENCE_INTEGRITY"
    return None


def _invalid_refs(history, plan, edges, limitations):
    invalid = set()
    for ref in sorted(_node_refs(edges) | {Ref("Action", plan.action_id)}):
        try:
            reason = _reference_reason(ref, history.get(ref), plan)
        except (CommandRejected, StoreUnavailable, relate.Error, TimeoutError, ValueError) as error:
            reason = _query_reason(error)
        if reason is not None:
            invalid.add(ref)
            limitations.add(reason)
    return invalid


def _validated_paths(paths, roots, expected, observed, invalid):
    available = {
        edge for edge in expected & observed
        if edge.source not in invalid and edge.target not in invalid
    }
    consumers = {edge.source for edge in expected}
    if any(root in invalid for root in roots):
        roots = set(roots) - invalid
    return tuple(sorted(
        path for path in paths
        if _valid_path(path, roots, available, consumers)
    ))


def _valid_path(path, roots, available, consumers):
    if not path or path[0].source not in roots or path[-1].target in consumers:
        return False
    if not set(path) <= available:
        return False
    return all(left.target == right.source for left, right in zip(path, path[1:]))


def _reversed(history, missing, limitations):
    if not missing or limitations & _ROUTE_QUERY_FAILURES:
        return ()
    try:
        return reversed_expected(history, tuple(sorted(missing)))
    except (CommandRejected, StoreUnavailable, relate.Error, TimeoutError, ValueError) as error:
        limitations.add(_query_reason(error))
        return ()


def _report(plan, expected, observed, missing, mismatches, verified, limitations):
    return CoverageReport(
        action_id=plan.action_id, action_revision=plan.action_revision, payload_hash=plan.payload_hash,
        session_id=plan.session_id, effective_at=plan.effective_at,
        knowledge_cutoff_sequence=plan.knowledge_cutoff_sequence, scope_revisions=plan.scope_revisions,
        expected_edges=tuple(sorted(expected)), observed_edges=tuple(sorted(observed)),
        missing_edges=tuple(sorted(missing)), mismatched_refs=tuple(sorted(mismatches)),
        validated_paths=verified, limitations=tuple(sorted(limitations)), complete=not limitations,
        rule_versions=plan.rule_versions,
    )


def _precheck(history, plan, expected, max_nodes, max_edges, limitations):
    if plan.session_id != history.session_id:
        limitations.add("SESSION_MISMATCH")
    if not expected:
        limitations.add("EXPECTED_CONTRACT_EMPTY")
    if not plan.roots:
        limitations.add("MISSING_COVERAGE_ROOT")
    if not all(type(limit) is int and limit > 0 for limit in (max_nodes, max_edges)):
        limitations.add("INVALID_QUERY_LIMITS")
    blockers = {"SESSION_MISMATCH", "EXPECTED_CONTRACT_EMPTY", "MISSING_COVERAGE_ROOT", "INVALID_QUERY_LIMITS"}
    return not (limitations & blockers)


def _mark_route_limits(expected, observed, max_nodes, max_edges, limitations):
    if max(len(expected), len(observed)) > max_edges:
        limitations.add("ROUTE_TRUNCATED")
    if max(len(_node_refs(expected)), len(_node_refs(observed))) > max_nodes:
        limitations.add("ROUTE_TRUNCATED")


def _diagnostics(history, expected, observed, invalid, limitations):
    missing = expected - observed
    unexpected = observed - expected
    reversed_edges = _reversed(history, missing, limitations)
    if missing:
        limitations.add("MISSING_DEPENDENCY")
    if unexpected:
        limitations.add("UNEXPECTED_DEPENDENCY")
    if reversed_edges:
        limitations.add("REVERSED_DEPENDENCY")
    mismatches = {
        edge for edge in expected | observed
        if edge.source in invalid or edge.target in invalid
    }
    return missing, mismatches | unexpected | set(reversed_edges)


def compare(history: History, plan: CoveragePlan, *, max_nodes: int = 2000, max_edges: int = 6000) -> CoverageReport:
    """Verify exact routes and references in the owner's existing read transaction."""
    expected = set(plan.expected_edges)
    limitations = set(plan.limitations)
    if not _precheck(history, plan, expected, max_nodes, max_edges, limitations):
        return _report(plan, expected, set(), expected, set(), (), limitations)
    if len(expected) != len(plan.expected_edges):
        limitations.add("CONTRACT_INVALID")
    depths = _root_depths(plan, expected, limitations)
    observed, paths = _observations(history, plan, depths, max_nodes, max_edges, limitations)
    _mark_route_limits(expected, observed, max_nodes, max_edges, limitations)

    invalid = _invalid_refs(history, plan, expected | observed, limitations)
    missing, mismatches = _diagnostics(history, expected, observed, invalid, limitations)
    verified = _validated_paths(paths, set(plan.roots), expected, observed, invalid)
    if expected - {edge for path in verified for edge in path}:
        limitations.add("UNVERIFIED_REQUIRED_PATH")
    return _report(plan, expected, observed, missing, mismatches, verified, limitations)
