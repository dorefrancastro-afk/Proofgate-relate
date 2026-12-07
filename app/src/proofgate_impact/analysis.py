"""Analyze the current historical proof of each session-local action."""
from dataclasses import dataclass

import relate

from proofgate.commands import CommandRejected
from proofgate_evaluation.persistence import read_evaluation
from proofgate_graph.history import Link, Ref
from proofgate_graph.outcomes import _check_index, _history_rows, _receipt_for_action
from proofgate_provenance.contracts import action_target
from proofgate_provenance.routes import RouteEdge, validate_dependency_dag
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.storage import EvidenceReader

from . import queries
from .changes import covered_by_evaluation, support_targets
from .model import ImpactReport
from .persistence import path_record


_READ_ERRORS = (CommandRejected, TimeoutError, relate.RelateError, ValueError)
_TERMINAL = {"EXECUTED", "CANCELLED"}


@dataclass(frozen=True)
class _ActionEvidence:
    action_id: str
    terminal: bool
    paths: tuple = ()
    limitations: tuple[str, ...] = ()


def _terminal(history, action):
    if action["state"] in _TERMINAL:
        return True
    return _receipt_for_action(history, Ref("Action", action["action_id"])) is not None


def _decision(history, action, budgets):
    rows = _history_rows(history, action)
    _check_index(action, rows)
    return read_evaluation(history, rows[-1], budgets) if rows else None


def _scope_paths(history, change, action_id, scope, evaluation):
    if change.scope_id != scope or change.revision_id is None:
        return ()
    revisions = () if evaluation is None else evaluation.decision.scope_revision_ids
    revoking = change.type == "REVOKE_SOURCE"
    uses_revision = change.revision_id in revisions
    if revoking != uses_revision:
        return ()
    old_revision = revisions[0] if len(revisions) == 1 else None
    return queries.scope_paths(history, action_id, scope, old_revision)


def _trusted_edges(report):
    return set(report.expected_edges).intersection(report.observed_edges).difference(report.mismatched_refs)


def _registry_paths(history, action_id, targets, change, trusted):
    paths = []
    for target in targets:
        revision = history.require(target)
        current = queries.scope_paths(history, action_id, revision["scope_id"], target.id)
        qualified = (path for path in current if path[-1].target == target and set(path) <= trusted)
        source = Ref("Source", change.source_id) if change.source_id is not None else None
        if source is not None and Link("REQUIRES", source) in history.links(target, "REQUIRES"):
            extension = (RouteEdge(target, "REQUIRES", source),)
        else:
            extension = ()
        paths.extend((*path, *extension) for path in qualified)
    return tuple(paths)


def _read_dependency_paths(history, evaluation, targets, budgets, max_paths, trusted):
    action = Ref("Action", evaluation.decision.action_id)
    depth = validate_dependency_dag(action, evaluation.coverage.expected_edges)
    paths, limits = queries.dependency_paths(
        history, action.id, evaluation.decision.decision_id, targets,
        depth_bound=depth, max_paths=max_paths, **budgets,
    )
    matched = tuple(path for path in paths if set(path) <= trusted)
    if len(matched) != len(paths):
        limits = tuple(sorted(set(limits).union({"IMPACT_PATH_UNVERIFIED"})))
    return matched, limits


def _dependencies(history, evaluation, change, budgets, max_paths):
    targets = support_targets(history, change, evaluation)
    revisions = tuple(ref for ref in targets if ref.label == "ScopeRegistry")
    dependencies = tuple(ref for ref in targets if ref.label != "ScopeRegistry")
    trusted = _trusted_edges(evaluation.coverage)
    action_id = evaluation.decision.action_id
    registry = _registry_paths(history, action_id, revisions, change, trusted)
    if not dependencies:
        return registry, ()
    paths, limits = _read_dependency_paths(history, evaluation, dependencies, budgets, max_paths, trusted)
    return (*registry, *paths), limits


def _approval_paths(history, change, action_id, proposal):
    if change.type != "APPROVE" or change.approval_action_id != action_id:
        return ()
    return queries.approval_binding(history, action_id, change.target, proposal)


def _failure_reason(error):
    if isinstance(error, TimeoutError):
        return "QUERY_TIMEOUT"
    if isinstance(error, CommandRejected):
        return "IMPACT_EVIDENCE_INTEGRITY"
    return "IMPACT_QUERY_ERROR"


def _scope_limitations(history, evaluation, scope):
    reader = EvidenceReader(history._store)
    reader.history = history
    try:
        for identity in evaluation.decision.scope_revision_ids:
            row = history.require(Ref("ScopeRegistry", identity))
            revision = reader._scope_revision(row)
            if revision.scope_id != scope:
                raise CommandRejected("SCOPE_MISMATCH")
    except _READ_ERRORS as error:
        return ("PRIOR_SCOPE_EVIDENCE_INTEGRITY", _failure_reason(error))
    return ()


def _history_evidence(history, action, scope, budgets):
    try:
        evaluation = _decision(history, action, budgets)
    except _READ_ERRORS as error:
        return None, (_failure_reason(error), "PRIOR_COVERAGE_INCOMPLETE")
    if evaluation is None:
        return None, ("PRIOR_DECISION_MISSING",)
    limitations = _scope_limitations(history, evaluation, scope)
    if not evaluation.coverage.complete:
        limitations += ("PRIOR_COVERAGE_INCOMPLETE", *evaluation.coverage.limitations)
    return evaluation, limitations


def _match_paths(history, action_id, scope, target, evaluation, change, budgets, max_paths):
    matched = []
    limits = ()
    if change.scope_id is not None and change.scope_id != scope:
        return matched, limits
    if evaluation is not None and covered_by_evaluation(change, evaluation):
        return matched, limits
    for path in _scope_paths(history, change, action_id, scope, evaluation):
        matched.append(path_record(change, action_id, "SCOPE_CHANGE", path))
    for path in _approval_paths(history, change, action_id, target):
        matched.append(path_record(change, action_id, "APPROVAL_CHANGE", path))
    if evaluation is None:
        return matched, limits
    try:
        paths, limits = _dependencies(history, evaluation, change, budgets, max_paths)
    except _READ_ERRORS as error:
        return matched, (_failure_reason(error),)
    matched.extend(path_record(change, action_id, "DEPENDENCY", path) for path in paths)
    return matched, limits


def _action_evidence(history, row, change, budgets, max_paths):
    action_id = row["action_id"]
    terminal = row.get("state") in _TERMINAL
    try:
        action, target, proposal = action_target(history, action_id, row["action_revision"], row["payload_hash"])
        terminal = _terminal(history, action)
        scope = proposal["scope_id"]
        evaluation, history_limits = _history_evidence(history, action, scope, budgets)
        records, route_limits = _match_paths(
            history, action_id, scope, target, evaluation, change, budgets, max_paths,
        )
    except _READ_ERRORS as error:
        return _ActionEvidence(action_id, terminal, limitations=(_failure_reason(error),))
    return _ActionEvidence(action_id, terminal, tuple(records), (*history_limits, *route_limits))


def _report(history, change, now, actions, limitations, max_paths):
    candidates, unsure, terminals = set(), set(), set()
    paths = {}
    for item in actions:
        limitations.update(item.limitations)
        if item.paths:
            (terminals if item.terminal else candidates).add(item.action_id)
        elif item.limitations:
            unsure.add(item.action_id)
        paths.update((path.path_id, path) for path in item.paths)
    if len(paths) > max_paths:
        limitations.add("PATH_TRUNCATED")
    ordered = tuple(sorted(paths.values(), key=lambda path: (path.action_id, path.cause, path.edges)))
    analyzed = tuple(sorted(item.action_id for item in actions))
    independent = set(analyzed) - candidates - terminals if not limitations else set()
    return ImpactReport(
        change.id, history.session_id, _iso(now), change.recorded_sequence,
        "INCOMPLETE" if limitations else "COMPLETE",
        tuple(sorted(candidates)), tuple(sorted(unsure)), tuple(sorted(independent)),
        tuple(sorted(terminals)), ordered[:max_paths],
        affected_scope_revisions=(change.revision_id,) if change.revision_id else (),
        limitations=tuple(sorted(limitations)), analyzed_action_ids=analyzed,
    )


def _run_actions(history, actions, change, budgets, max_paths):
    result = []
    path_count = 0
    for row in actions:
        item = _action_evidence(history, row, change, budgets, max(1, max_paths - path_count))
        result.append(item)
        path_count += len(item.paths)
    return tuple(result)


def analyze_change(history, change, now, *, max_actions, max_paths, budgets):
    limitations = set(change.limitations)
    if not change.applicable:
        return _report(history, change, now, (), limitations or {"CHANGE_UNAVAILABLE"}, max_paths)
    try:
        actions, truncated = queries.list_actions(history, max_actions)
    except _READ_ERRORS as error:
        limitations.add(_failure_reason(error))
        return _report(history, change, now, (), limitations, max_paths)
    if truncated:
        limitations.add("ACTION_SCAN_TRUNCATED")
    results = _run_actions(history, actions, change, budgets, max_paths)
    return _report(history, change, now, results, limitations, max_paths)
