"""Bounded native publication impact in an admitted owner snapshot."""

from dataclasses import replace

from proofgate.commands import CommandRejected
from proofgate_evidence.integrity import EvidenceError
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_packs.catalog import CompileCatalogPlan, _resolve_catalog, _stored_pack
from proofgate_proposals.operations import _NONTERMINAL, _TERMINAL
from proofgate_proposals.pack_actions import _canonical_body, read_action
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_provenance.routes import RouteEdge
from proofgate_resolution.resolution import Resolution

from .changes import _read_event
from .pack_impact import _ACTION_QUERY, _SnapshotEvidenceReader, _decision, _query_phase, _require
from .publication_record import PublicationCensusRow, publication_universe_digest
from .queries import _target_paths
from .source_impact import _EVENT_PROBE, _InverseBasis, _compare_source_paths, _fixed_sources, _reverse
from .source_publication import SourcePublicationSnapshot, prepare_publication_impact_provenance
from .source_publication_selector import compare_source_publication_selector


def _snapshot(catalog, reader, request, cut, anchors, limits):
    _require(reader.history._native_workspace() == catalog._context["workspace"], "SESSION_MISMATCH")
    rows = catalog._execute(_EVENT_PROBE, probe=limits.max_events + 1)
    _require(len(rows) <= limits.max_events, "EVENT_SCAN_TRUNCATED")
    event = reader.history.require(Ref("ChangeEvent", request.change_id))
    _require(event.get("workspace_id") in (None, catalog._context["workspace"]), "SESSION_MISMATCH")
    change, _ = _read_event(reader.history, request.change_id)
    _require(change.type == "PUBLISH_SOURCE" and change.target.label == "SourceVersion"
             and change.recorded_sequence == cut.recorded_sequence, "PUBLICATION_CUT_NOT_CURRENT")
    reviewed = Resolution(reader, cut.effective_at, cut.recorded_sequence, anchors, historical=True).events
    matches = tuple(item for item in reviewed if item.event.event_id == change.id)
    _require(len(matches) == 1 and matches[0].event.target == change.target, "PUBLICATION_EVENT_UNPROVEN")
    version = reader.version(change.target.id)
    _require(version is not None, "PUBLICATION_VERSION_MISSING")
    predecessor = reader.version(version.supersedes) if version.supersedes is not None else None
    snapshot = SourcePublicationSnapshot(
        catalog._context["workspace"], catalog._context["session"], request.scope_id,
        request.change_id, cut, matches[0], version, predecessor,
    )
    try:
        provenance = prepare_publication_impact_provenance(snapshot)
    except EvidenceError as error:
        raise CommandRejected(error.code) from error
    target = read_pack_route_ref(catalog, change.target, expected_scope=request.scope_id)
    _require(target is not None and target.get("scope_id") == request.scope_id
             and target.get("content_hash") == version.content_hash, "PUBLICATION_TARGET_UNPROVEN")
    return snapshot, provenance


def _selector(catalog, reader, cut, anchors, snapshot, action):
    body = _canonical_body(action)
    plan = _resolve_catalog(catalog, CompileCatalogPlan(
        action.pack_id, action.scope_id, action.action_type, body.get("environment"),
    ), cut, reader, anchors)
    pack = _stored_pack(catalog, {"pack_id": plan.pack_id, "version": plan.pack_version, "digest": plan.pack_digest})
    return compare_source_publication_selector(snapshot, action, plan, pack)


def _publication_actions(catalog, request, limits):
    rows = catalog._execute(_ACTION_QUERY, scope=request.scope_id, probe=limits.max_actions + 1)
    seen, actions = set(), []
    for entry in rows[:limits.max_actions]:
        row = entry["action"]
        identity = row["action_id"]
        _require(identity not in seen, "ACTION_DUPLICATE")
        seen.add(identity)
        action = read_action(catalog, identity, request.scope_id)
        _require(action is not None and action.state == row["state"], "ACTION_INTEGRITY")
        if action.pack_id == request.pack_id:
            census_row = PublicationCensusRow(identity, action.revision_id, action.action_revision,
                                              action.payload_hash, action.state, row.get("current_decision_id"))
            actions.append((action, census_row))
    return tuple(actions), len(rows) > limits.max_actions


def _publication_inverse(catalog, reader, cut, anchors, request, snapshot, actions, selectors, limits):
    from .publication_index import _decision_reference, _subject

    versions = (snapshot.version, snapshot.predecessor)
    targets = {Ref("SourceVersion", row.source_version_id) for row in versions if row is not None}
    basis, forward, independent, problems = _InverseBasis(), {}, set(), set()
    for action, row in actions:
        if action.state in _TERMINAL or row.decision_id is None:
            continue
        try:
            _, seal, edges = _decision_reference(catalog, reader, action, row, cut, anchors, limits, corroborate=True)
            root = Ref("Action", action.action_id)
            paths, gaps = _target_paths(root, edges, targets, limits.max_paths)
            _require(not gaps, min(gaps, default="PUBLICATION_PATH_UNPROVEN"))
            basis.include(action.action_id, edges)
            forward[action.action_id] = paths
            if paths:
                continue
            selector = selectors.get(action.action_id)
            # Certify a negative only for an immutable pin outside the changed
            # logical source and an exact prepublication decision at this instant.
            if (selector is not None and selector.status == "NO_MATCH"
                    and seal[2] == cut.recorded_sequence - 1 and utc_time(seal[1]) == cut.effective_at):
                pinned = reader.version(selector.observation.pinned_version_id)
                if pinned is not None and pinned.source_id != snapshot.version.source_id and _outside_source(
                    reader, edges, snapshot.version.source_id,
                ):
                    saved = _decision(catalog, _subject(row), request.scope_id, cut)
                    if _fixed_sources(catalog, reader, cut, anchors, action, saved, edges, next(iter(targets))):
                        independent.add(action.action_id)
        except (CommandRejected, EvidenceError) as error:
            if error.code == "QUERY_BUDGET_EXHAUSTED":
                raise
            problems.add(error.code)
    with _query_phase(catalog, "inverse_routes"):
        edges = _reverse(catalog, request.scope_id, sorted(targets), limits, basis, logical=True)
    inverse, witnessed, paths = _compare_source_paths(edges, targets, forward, limits, True, problems)
    if inverse != {identity for identity, paths in forward.items() if paths} or inverse != witnessed:
        problems.add("SOURCE_PATH_SHADOW_DIVERGENCE")
    if problems:
        return set(), set(), (), problems
    return witnessed, independent, tuple(sorted(paths)), problems


def _outside_source(reader, edges, changed_source_id):
    sources = {edge.target.id for edge in edges if edge.target.label == "SourceVersion"}
    versions = (reader.version(identity) for identity in sorted(sources))
    return all(version is not None and version.source_id != changed_source_id for version in versions)


def evaluate_source_publication(catalog, reader, cut, anchors, request, report, limits, *,
                                legacy=False, affirmative_dynamic=True):
    """Compare reverse native routes against corroborated forward decision history."""
    snapshot, provenance = _snapshot(catalog, reader, request, cut, anchors, limits)
    if snapshot.version.kind == "POLICY":
        budget = catalog._store
        budget.reuse_snapshot_reads()
        reader = _SnapshotEvidenceReader(budget, cut, writable=budget._prewrite)
    with _query_phase(catalog, "census"):
        actions, truncated = _publication_actions(catalog, request, limits)
    problems = {"SOURCE_PUBLICATION_INVERSE_UNPROVEN", "SOURCE_PUBLICATION_INDEPENDENCE_UNPROVEN"}
    if truncated:
        problems.add("ACTION_SCAN_TRUNCATED")
    pending, terminal, hints, selectors, selector_gaps = [], [], [], {}, {}
    for action, row in actions:
        identity = row.action_id
        if action.state in _TERMINAL:
            terminal.append(identity)
            continue
        pending.append(identity)
        if action.state not in _NONTERMINAL:
            problems.add("ACTION_STATE_UNPROVEN")
            continue
        try:
            comparison = _selector(catalog, reader, cut, anchors, snapshot, action)
        except CommandRejected as error:
            if error.code == "QUERY_BUDGET_EXHAUSTED":
                raise
            problems.add(error.code)
            continue
        if comparison.status == "MATCH":
            hints.append(identity)
        elif comparison.status == "UNKNOWN":
            selector_gaps[identity] = comparison.reason or "PUBLICATION_SELECTOR_UNPROVEN"
        selectors[identity] = comparison

    affected, independent, paths = set(), set(), ()
    checked = not legacy and any(row.decision_id is not None and row.action_id in pending for _, row in actions)
    if checked and not truncated:
        with _query_phase(catalog, "historical"):
            affected, independent, paths, gaps = _publication_inverse(
                catalog, reader, cut, anchors, request, snapshot, actions, selectors, limits,
            )
        problems.update(gaps)
        if affected | independent == set(pending):
            problems.difference_update({"SOURCE_PUBLICATION_INVERSE_UNPROVEN", "SOURCE_PUBLICATION_INDEPENDENCE_UNPROVEN"})

    # A corroborated dependency is affirmative impact evidence even for a
    # dynamic selector. Such a selector still cannot certify a negative.
    dynamic_affected = {identity for identity in affected
                        if selector_gaps.get(identity) == "PUBLICATION_ACTION_VERSION_UNPROVEN"}
    if not affirmative_dynamic:
        dynamic_affected.clear()
    problems.update(reason for identity, reason in selector_gaps.items() if identity not in dynamic_affected)

    source = snapshot.version
    target = RouteEdge(Ref("ChangeEvent", request.change_id), "TARGETS", snapshot.event.event.target)
    census = None if truncated else tuple(row for _, row in actions)
    observed = replace(
        report, source_version_id=source.source_version_id, publication_digest=source.content_hash,
        authority_ids=(snapshot.event.authority_version_id,), publication_target_path=(target,),
        publication_provenance_sha256=provenance.sha256, publication_census=census,
        publication_candidate_hints=tuple(sorted(hints)), action_count=len(actions),
        terminal_ids=tuple(sorted(terminal)), publication_inverse_checked=checked,
        publication_source_kind="POLICY" if snapshot.version.kind == "POLICY" else None,
    )
    watermark = "" if census is None else publication_universe_digest(observed, census)
    if request.expected_watermark is not None and request.expected_watermark != watermark:
        problems.add("STALE_UNIVERSE_WATERMARK")
        affected, paths = set(), ()
    complete = not problems
    independent = independent if complete else set()
    return replace(observed, universe_digest=watermark, limitations=tuple(sorted(problems)), complete=complete,
                   coverage_status="COMPLETE" if complete else "INCOMPLETE", native_source_paths=paths,
                   native_source_candidates=tuple(sorted(affected)), full_candidates=tuple(sorted(affected)),
                   publication_dynamic_coverage=bool(dynamic_affected & affected),
                   independent_ids=tuple(sorted(independent)), uncertain_ids=tuple(sorted(set(pending) - affected - independent)))
