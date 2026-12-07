"""Session-local impact observations from native Relate queries."""

from collections import defaultdict

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import History, Link, Ref, _validate_ref
from proofgate_graph.outcomes import _check_index, _history_rows
from proofgate_graph.procurement import _action_target
from proofgate_provenance.routes import RouteEdge, _limitation, read_routes


_DEPENDENCY_RELATIONS = {"VERIFIED_BY", "DEPENDS_ON"}
_INDEX_INCONSISTENT = "DECISION_INDEX_OR_HISTORY_INCONSISTENT"
_PATH_LIMIT = "PATH_EXPLANATION_TRUNCATED"


def list_actions(history: History, max_actions: int) -> tuple[tuple[dict, ...], bool]:
    """Read a bounded independent action universe, including terminal states."""
    _positive_limit(max_actions)
    rows = history.query(
        "MATCH (a:Action {session_id:$session}) "
        "RETURN properties(a) AS record ORDER BY a.action_id LIMIT $probe",
        {"session": history.session_id, "probe": max_actions + 1},
    )
    return tuple(row["record"] for row in rows[:max_actions]), len(rows) > max_actions


def dependency_paths(
    history: History, action_id: str, decision_id: str, targets: tuple[Ref, ...], *,
    depth_bound: int, max_paths: int = 6000, max_nodes: int = 2000, max_edges: int = 6000,
) -> tuple[tuple[tuple[RouteEdge, ...], ...], tuple[str, ...]]:
    """Read every distinct typed path to the targets up to a separate explanation cap."""
    _positive_limit(max_paths)
    action = Ref("Action", action_id)
    decision = Ref("Decision", decision_id)
    for ref in (action, decision, *targets):
        _validate_ref(ref)
    try:
        latest = _current_decision(history, history.require(action))
    except CommandRejected:
        return (), (_INDEX_INCONSISTENT,)
    except (StoreUnavailable, relate.RelateError, TimeoutError) as error:
        return (), (_limitation(error),)
    if latest is None or latest["decision_id"] != decision_id:
        return (), (_INDEX_INCONSISTENT,)

    observation = read_routes(
        history, action, depth_bound=depth_bound, decision_id=decision_id,
        max_nodes=max_nodes, max_edges=max_edges,
    )
    if observation.limitations:
        return (), observation.limitations
    if RouteEdge(action, "VERIFIED_BY", decision) not in observation.edges:
        return (), (_INDEX_INCONSISTENT,)
    return _target_paths(action, observation.edges, set(targets), max_paths)


def scope_paths(
    history: History, action_id: str, scope_id: str, revision_id: str | None = None,
) -> tuple[tuple[RouteEdge, ...], ...]:
    """Witness a proposal's scope and, if linked, the exact used scope revision."""
    if not isinstance(scope_id, str) or not scope_id:
        raise ValueError("A scope ID is required")
    action = Ref("Action", action_id)
    fields, proposal = _action_target(history, action)
    if history.require(proposal)["scope_id"] != scope_id:
        return ()
    path = (RouteEdge(action, "EXECUTES", proposal),)
    if revision_id is None:
        return (path,)
    revision = Ref("ScopeRegistry", revision_id)
    revision_path = _used_revision(history, fields, action, scope_id, revision)
    return (path, revision_path) if revision_path else (path,)


def approval_binding(
    history: History, action_id: str, approval: Ref, proposal: Ref,
) -> tuple[tuple[RouteEdge, ...], ...]:
    """Witness a newly admitted approval and action against the same exact proposal."""
    action = Ref("Action", action_id)
    for ref in (action, approval, proposal):
        _validate_ref(ref)
    if (approval.label, proposal.label) != ("Approval", "PurchaseProposal"):
        raise ValueError("An exact Approval and PurchaseProposal reference are required")

    rows = history.query(
        "MATCH (a:Action {session_id:$session,action_id:$action})-[:EXECUTES]->"
        "(p:PurchaseProposal {session_id:$session,proposal_revision_id:$proposal})"
        "<-[:APPROVES]-(ap:Approval {session_id:$session,approval_id:$approval}) "
        "WHERE ap.action_id=a.action_id AND a.proposal_id=p.proposal_id AND ap.proposal_id=p.proposal_id "
        "AND a.action_revision=p.action_revision AND ap.action_revision=p.action_revision "
        "AND a.payload_hash=p.payload_hash AND ap.payload_hash=p.payload_hash "
        "RETURN a.action_revision AS action_revision, p.action_revision AS proposal_revision, "
        "ap.action_revision AS approval_revision LIMIT 2",
        {"session": history.session_id, "action": action.id,
         "proposal": proposal.id, "approval": approval.id},
    )
    if not rows:
        return ()
    if len(rows) != 1 or not all(type(revision) is int and revision > 0 for revision in rows[0].values()):
        raise CommandRejected("INTEGRITY_ERROR")
    for ref, relation in ((action, "EXECUTES"), (approval, "APPROVES")):
        if history.links(ref, relation) != (Link(relation, proposal),):
            raise CommandRejected("INTEGRITY_ERROR")
    return (
        (RouteEdge(action, "EXECUTES", proposal),),
        (RouteEdge(approval, "APPROVES", proposal),),
    )


def _positive_limit(value: int) -> None:
    if type(value) is not int or not 1 <= value < 2**63 - 1:
        raise ValueError("Impact query limits must be positive bounded integers")


def _current_decision(history: History, action: dict) -> dict | None:
    rows = _history_rows(history, action)
    _check_index(action, rows)
    return rows[-1] if rows else None


def _used_revision(history: History, fields: dict, action: Ref, scope_id: str, revision: Ref):
    record = history.get(revision)
    if record is None or record.get("scope_id") != scope_id:
        return ()
    try:
        latest = _current_decision(history, fields)
    except CommandRejected:
        # A broken decision index cannot erase independently proven proposal scope.
        return ()
    if latest is None:
        return ()
    decision = Ref("Decision", latest["decision_id"])
    if Link("USES_SCOPE", revision) not in history.links(decision, "USES_SCOPE"):
        return ()
    return (
        RouteEdge(action, "VERIFIED_BY", decision),
        RouteEdge(decision, "USES_SCOPE", revision),
    )


def _target_paths(action: Ref, edges: tuple[RouteEdge, ...], targets: set[Ref], max_paths: int):
    outgoing = defaultdict(list)
    incoming = defaultdict(list)
    for edge in edges:
        if edge.relation in _DEPENDENCY_RELATIONS:
            outgoing[edge.source].append(edge)
            incoming[edge.target].append(edge.source)
    reaches_target = _ancestors(incoming, targets)
    if action not in reaches_target:
        return (), ()

    paths = []
    pending = [(action, ())]
    while pending:
        ref, prefix = pending.pop()
        if prefix and ref in targets:
            if len(paths) == max_paths:
                return tuple(paths), (_PATH_LIMIT,)
            paths.append(prefix)
        pending.extend(
            (edge.target, (*prefix, edge)) for edge in reversed(outgoing[ref])
            if edge.target in reaches_target
        )
    return tuple(paths), ()


def _ancestors(incoming: dict[Ref, list[Ref]], targets: set[Ref]) -> set[Ref]:
    reached = set(targets)
    pending = list(targets)
    while pending:
        for parent in incoming[pending.pop()]:
            if parent not in reached:
                reached.add(parent)
                pending.append(parent)
    return reached
