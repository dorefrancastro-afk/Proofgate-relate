"""Build the PG-12 index reference inside an existing owner read, without registration."""

from dataclasses import dataclass
from typing import Literal

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import _coverage_contract_version, _digest, _json
from proofgate_evaluation.pack_preparation import _action_contract, _evidence_names, _selector_contracts
from proofgate_evaluation.persistence import _decode_edges
from proofgate_evidence.integrity import EvidenceError
from proofgate_evidence.v2_history import (
    HistoricalVerifySelection, _historical_coverage, _historical_plan, _historical_verify_grant, _proof_at_cut,
    _read_decision, _verify_checks, _verify_routes,
)
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_packs.catalog import CompileCatalogPlan, _active, _events, _resolve_catalog, _stored_pack
from proofgate_proposals.pack_actions import _canonical_body
from proofgate_proposals.pack_intake import require_action_contract
from proofgate_provenance.pack_routes import _native_outgoing, _require_transaction
from proofgate_provenance.routes import RouteEdge, _RouteLimited
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .pack_impact import _READ_ERRORS, _ReadBudget, _decision, _decision_proof, _require
from .publication_record import PublicationIndex, PublicationIndexEntry, _census, _index_watermark
from .source_publication_impact import _publication_actions, _snapshot


@dataclass(frozen=True)
class ProjectedRequirements:
    action_id: str
    rules: tuple[tuple[str, int, str], ...]
    decision_status: Literal["NO_DECISION", "HISTORICAL_VERIFY", "INCOMPLETE"]
    reason: str | None = None
    historical_edges: tuple[RouteEdge, ...] = ()


@dataclass(frozen=True)
class PublicationIndexReference:
    """Reference from native evidence. Availability does not imply operational coverage."""

    index: PublicationIndex
    requirements: tuple[ProjectedRequirements, ...]


def _catalog_at_cut(catalog, reader, request, cut, anchors):
    versions = _events(catalog, request.scope_id, cut.recorded_sequence, reader, anchors)
    row = _active(versions.get(request.pack_id, ()), cut.effective_at)
    _require(row is not None, "CATALOG_NOT_ACTIVE")
    pack = _stored_pack(catalog, row)
    _require(pack is not None, "CATALOG_INTEGRITY")
    return row, pack


def _subject(row):
    action_id, revision_id, action_revision, payload_hash, _ = row.action_coordinates()
    return {"action_id": action_id, "revision_id": revision_id, "action_revision": action_revision,
            "payload_hash": payload_hash, "current_decision_id": row.decision_id}


def _decision_reference(catalog, reader, action, row, cut, anchors, limits, *, corroborate=False):
    scope = action.scope_id
    try:
        latest = _decision(catalog, _subject(row), scope, cut)
    except CommandRejected as error:
        if error.code != "DECISION_MISSING" or row.decision_id is not None:
            raise
        try:
            linked = _native_outgoing(catalog, Ref("Action", action.action_id), ["VERIFIED_BY"], None, 1)
        except _RouteLimited:
            raise CommandRejected("DECISION_INDEX_INCONSISTENT") from None
        _require(not linked and row.state in ("PROPOSED", "CANCELLED"), "DECISION_INDEX_INCONSISTENT")
        return "NO_DECISION", None, ()
    selection = HistoricalVerifySelection(scope, action.action_id, action.revision_id, action.action_revision,
                                          action.payload_hash, latest["decision_id"])
    saved = _read_decision(catalog, selection)
    _require(saved == latest, "DECISION_INDEX_INCONSISTENT")
    try:
        proof, original_cut = _proof_at_cut(saved, cut)
    except EvidenceError as error:
        if corroborate and error.code == "V2_HISTORICAL_COVERAGE_INCOMPLETE":
            # The bound original record describes incomplete coverage.
            # Keep that distinct from a later failure to corroborate its routes.
            raise CommandRejected("PUBLICATION_PRIOR_VERIFY_INCOMPLETE") from error
        raise
    _require(len(proof["checks"]) <= limits.max_nodes and len(proof["expected"]) <= limits.max_edges,
             "ROUTE_TRUNCATED")
    _, original_plan = _historical_plan(catalog, reader, saved, original_cut, anchors)
    authority, _ = _historical_verify_grant(reader, saved, original_cut, anchors)
    checks = _verify_checks(catalog, saved, original_plan, proof)
    if corroborate:
        coverage, *_ = _historical_coverage(catalog, reader, action, saved, original_plan, original_cut, anchors,
                                            coverage_version=_coverage_contract_version(proof))
        _verify_routes(catalog, saved, proof, coverage, authority, limits=limits)
    else:
        problems = _decision_proof(catalog, saved, scope, limits)
        if problems:
            raise CommandRejected(min(problems))
    seal = (saved["evaluation_contract_sha256"], saved["effective_at"], original_cut.recorded_sequence,
            saved["pack_digest"], tuple(check.row_sha256 for check in checks))
    return "HISTORICAL_VERIFY", seal, tuple(sorted(_decode_edges(proof["expected"])))


def _requirements(catalog, reader, pack, activation, action, row, cut, anchors, limits):
    environment = _canonical_body(action).get("environment")
    command = CompileCatalogPlan(action.pack_id, action.scope_id, action.action_type, environment)
    plan = _resolve_catalog(catalog, command, cut, reader, anchors)
    basis = (plan.pack_id, plan.pack_version, plan.pack_digest, plan.scope_revision)
    _require(basis == (pack.pack_id, pack.version, pack.digest, activation["event_id"])
             and plan.environment == environment and plan.action_type == action.action_type
             and (plan.workspace_id, plan.session_id, plan.scope_id)
             == (action.workspace_id, action.session_id, action.scope_id)
             and type(plan.knowledge_cutoff_sequence) is int and plan.knowledge_cutoff_sequence == cut.recorded_sequence
             and utc_time(plan.effective_at) == cut.effective_at, "PUBLICATION_INDEX_CATALOG_MISMATCH")
    _require(len(plan.rules) <= limits.max_nodes
             and sum(len(rule.requires) for rule in plan.rules) <= limits.max_edges, "ROUTE_TRUNCATED")
    # Confirm the action can be interpreted by the active catalog even when
    # it was created with a previous pack version.
    active_contract = require_action_contract(pack, action)
    if (action.pack_version, action.pack_digest) != (pack.version, pack.digest):
        _, original_contract = _action_contract(catalog, action, action.pack_version, action.pack_digest)
        _require(active_contract == original_contract, "ACTION_SCHEMA_MISMATCH")
    selectors = _selector_contracts(pack, action.scope_id)
    evidence = tuple((name, selectors.get(name)) for name in sorted(_evidence_names(plan, selectors)))
    rules = tuple((rule.rule_id, rule.version, rule.rule_sha256, rule.operator, tuple(sorted(rule.requires)))
                  for rule in plan.rules)

    reason = None
    try:
        status, seal, edges = _decision_reference(catalog, reader, action, row, cut, anchors, limits)
    except (CommandRejected, EvidenceError) as error:
        if error.code == "QUERY_BUDGET_EXHAUSTED":
            raise
        status, reason, seal, edges = "INCOMPLETE", error.code, None, ()
    digest = _digest(_json([
        "proofgate.impact.v2.action-index-requirements.1", basis, plan.effective_at, cut.recorded_sequence,
        row.action_coordinates(), row.decision_id, action.action_type, environment, rules, evidence,
        status, reason, seal,
    ]))
    entry = PublicationIndexEntry(row.action_id, row.revision_id, row.decision_id, digest)
    observed = ProjectedRequirements(action.action_id, tuple(rule[:3] for rule in rules), status, reason, edges)
    return entry, observed


def _reference(catalog, request, report, anchors, clock, limits):
    _require_transaction(catalog)
    _require(catalog._store._catalog_writable is False, "READ_SNAPSHOT_REQUIRED")
    _require(request.change_kind == "SOURCE_PUBLICATION" and request.scope_id in report.scopes
             and (request.change_id, request.pack_id) == (report.change_id, report.pack_id)
             and report.scopes == (request.scope_id,)
             and (catalog._context["workspace"], catalog._context["session"])
             == (report.workspace_id, report.session_id), "PUBLICATION_INDEX_CONTEXT_MISMATCH")
    budget = _ReadBudget(catalog._store, limits)
    view = VersionedCatalog(budget, report.workspace_id)
    reader = EvidenceReader(budget)
    cut = owner_cut(reader, clock)
    _require(type(report.cutoff) is int and type(request.expected_cut.recorded_sequence) is int
             and cut == request.expected_cut
             and cut.recorded_sequence == report.cutoff and cut.effective_at == utc_time(report.effective_at),
             "PUBLICATION_INDEX_CUT_MISMATCH")
    return _reference_at(view, reader, request, report, cut, anchors, limits)


def _reference_at(view, reader, request, report, cut, anchors, limits):
    budget = view._store
    snapshot, provenance = _snapshot(view, reader, request, cut, anchors, limits)
    _require((snapshot.version.source_version_id, snapshot.version.content_hash, provenance.sha256)
             == (report.source_version_id, report.publication_digest, report.publication_provenance_sha256),
             "PUBLICATION_INDEX_CHANGE_MISMATCH")
    _require(request.expected_watermark in (None, report.universe_digest), "STALE_UNIVERSE_WATERMARK")
    census_sha256 = _census(report)
    actions, truncated = _publication_actions(view, request, limits)
    _require(not truncated, "ACTION_SCAN_TRUNCATED")
    _require(tuple(row for _, row in actions) == report.publication_census, "PUBLICATION_INDEX_CENSUS_MISMATCH")
    activation, pack = _catalog_at_cut(view, reader, request, cut, anchors)
    entries, observations = [], []
    for action, row in actions:
        entry, observed = _requirements(view, reader, pack, activation, action, row, cut, anchors, limits)
        entries.append(entry)
        observations.append(observed)
    budget._check_time()
    _require(budget.denied == 0, "QUERY_BUDGET_EXHAUSTED")
    index = PublicationIndex(census_sha256, pack.digest, cut.recorded_sequence, tuple(entries))
    return PublicationIndexReference(index, tuple(observations))


def _prepare_publication_index_reference(catalog, request, report, *, anchors, clock, limits):
    """Prepare owner-side expected bytes. This function grants no operation or evidence of custody."""
    try:
        return _reference(catalog, request, report, anchors, clock, limits)
    except CommandRejected as error:
        raise EvidenceError(error.code) from error
    except (TimeoutError, AttributeError, *_READ_ERRORS) as error:
        raise EvidenceError("PUBLICATION_INDEX_READ_UNPROVEN") from error


def _verify_publication_index_reference(catalog, request, report, observed, manifest_pin, *, anchors, clock, limits):
    """Compare a separately supplied materialization to the same-cut owner projection."""
    expected = _prepare_publication_index_reference(catalog, request, report, anchors=anchors, clock=clock,
                                                   limits=limits)
    if any(item.decision_status == "INCOMPLETE" for item in expected.requirements):
        raise EvidenceError("PUBLICATION_INDEX_REQUIREMENTS_INCOMPLETE")
    _index_watermark(observed, manifest_pin, expected.index.catalog_sha256, report, expected.index.census_sha256)
    if observed.entries != expected.index.entries:
        raise EvidenceError("PUBLICATION_INDEX_REQUIREMENTS_MISMATCH")
    return expected
