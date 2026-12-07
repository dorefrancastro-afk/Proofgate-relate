"""Stage and corroborate one scoped publication report in the native journal."""
from dataclasses import dataclass, field, replace

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import _digest, _json
from proofgate_evidence.integrity import EvidenceError, decode_json, identifier, sha256
from proofgate_graph.context import ChangeEvent, _event_fields, _number
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut

from .pack_impact import (
    PackImpactLimits, PackImpactReport, PackImpactRequest, _ReadBudget, _admit, _admit_impact_context, _require,
)
from .publication_index import PublicationIndexReference, _reference_at
from .publication_record import PublicationRecordPosition, prepare_publication_record, publication_index_bytes
from .publication_update import _publication_index_generation_row
from .source_publication_impact import _publication_actions, evaluate_source_publication


_EVENT = "PACK_IMPACT_ASSESSED"
_LIMITS = PackImpactLimits()
_PINNED_GENERATION = 1


@dataclass(frozen=True)
class PublicationObservation:
    report: PackImpactReport
    reference: PublicationIndexReference
    prepared_by: str | None = field(default=None, compare=False)
    corroboration_queries: int = field(default=0, compare=False)


@dataclass(frozen=True)
class JournaledPublicationImpact:
    observation: PublicationObservation
    position: PublicationRecordPosition


def _require_transaction(catalog, *, writable):
    _require(type(catalog) is VersionedCatalog, "CATALOG_TRANSACTION_REQUIRED")
    store = catalog._store
    _require(store._in_transaction and store._catalog_writable is writable and store.durability == "full",
             "CATALOG_TRANSACTION_REQUIRED")


def _observe(catalog, request, *, anchors, legacy=False, affirmative_dynamic=True, limits=_LIMITS,
             prewrite=False):
    cut = request.expected_cut
    context = catalog._context
    scope = request.scope_id
    report = PackImpactReport(
        request.change_id, context["workspace"], context["session"], (scope,),
        effective_at=cut.effective_at.isoformat().replace("+00:00", "Z"), cutoff=cut.recorded_sequence,
        pack_id=request.pack_id,
    )
    budget = _ReadBudget(catalog._store, limits, prewrite=prewrite)
    view = VersionedCatalog(budget, report.workspace_id)
    reader = EvidenceReader(budget)
    report = evaluate_source_publication(view, reader, cut, anchors, request, report, limits,
                                         legacy=legacy, affirmative_dynamic=affirmative_dynamic)
    report = replace(report, native_queries=budget.dispatched, denied_queries=budget.denied)
    reference = _reference_at(view, reader, request, report, cut, anchors, limits)
    return PublicationObservation(report, reference, corroboration_queries=budget.dispatched)


def prepare_publication_journal(catalog, request, context, *, anchors, clock):
    """Prepare a read snapshot in the existing owner. No command enables staging."""
    _require_transaction(catalog, writable=False)
    _admit(catalog, request, context, _LIMITS)
    _require(request.change_kind == "SOURCE_PUBLICATION"
             and owner_cut(EvidenceReader(catalog._store), clock) == request.expected_cut,
             "PUBLICATION_INDEX_CUT_MISMATCH")
    return replace(_observe(catalog, request, anchors=anchors), prepared_by=context.principal_id)


def _journal_id(report):
    return _digest(_json([_EVENT, report.workspace_id, report.session_id, *report.scopes, report.change_id]))


def _journal_contents(observation, sequence):
    report, reference = observation.report, observation.reference
    index = reference.index
    generation = _publication_index_generation_row(report, reference, _PINNED_GENERATION)
    args = dict(index=index, index_pin=sha256(publication_index_bytes(index)), catalog_sha256=index.catalog_sha256)
    prepared = prepare_publication_record(report, **args)
    position = PublicationRecordPosition(_journal_id(report), sequence, prepared.analyzed_report_sha256)
    saved = prepare_publication_record(report, position=position, **args)
    return position, _json({"record": decode_json(saved.data), "index_generation": generation})


def stage_publication_journal(catalog, observation, context, *, clock):
    """Persist a prepared publication in an owner transaction. Kept outside dispatch."""
    _require_transaction(catalog, writable=True)
    _require(type(observation) is PublicationObservation, "IMPACT_REPORT_INTEGRITY")
    report = observation.report
    scope, = report.scopes
    _admit_impact_context(catalog, scope, context)
    _require((report.workspace_id, report.session_id) == (context.workspace_id, context.session_id),
             "SESSION_MISMATCH")
    actor = context.principal_id
    _require(identifier(actor) and actor == observation.prepared_by, "UNAUTHORIZED")
    cut = WorkCut(utc_time(report.effective_at), report.cutoff)
    request = PackImpactRequest(report.change_id, scope, report.pack_id, cut, change_kind="SOURCE_PUBLICATION")
    history = History(catalog._store)
    current = owner_cut(EvidenceReader(catalog._store), clock)
    sequence = _number(report.cutoff + 1)
    position, contents = _journal_contents(observation, sequence)
    ref = Ref("ChangeEvent", position.report_id)
    existing = history.get(ref)
    _require(current.effective_at == cut.effective_at
             and current.recorded_sequence == (sequence if existing is not None else report.cutoff),
             "IMPACT_REPORT_STALE")
    actions, truncated = _publication_actions(catalog, request, _LIMITS)
    _require(not truncated and tuple(row for _, row in actions) == report.publication_census,
             "IMPACT_REPORT_STALE")
    target = Ref("SourceVersion", report.source_version_id)
    links = (Link("TARGETS", target),)
    _require(history.links(Ref("ChangeEvent", report.change_id)) == links, "IMPACT_REPORT_INTEGRITY")
    event = ChangeEvent(position.report_id, _EVENT, target, actor, report.effective_at, report.effective_at,
                        sequence, contents)
    fields = _event_fields(event) | {
        "workspace_id": report.workspace_id, "scope_id": scope, "impact_change_id": report.change_id,
        "impact_report_sha256": _digest(contents),
    }
    history.insert(ref, fields, links)
    return JournaledPublicationImpact(observation, position)


def read_publication_journal(catalog, change_id, scope_id, cut, *, anchors):
    """Corroborate native bytes at the saved cut before returning a report."""
    _require_transaction(catalog, writable=False)
    return _read_journal(catalog, change_id, scope_id, cut, anchors=anchors)


def _read_journal(catalog, change_id, scope_id, cut, *, anchors, limits=_LIMITS):
    # Also used by the unregistered engineering writer before its first write.
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,scope_id:$scope,event_type:$event,"
        "impact_change_id:$change}) RETURN labels(e) AS labels, properties(e) AS record LIMIT 2",
        scope=scope_id, event=_EVENT, change=change_id,
    )
    _require(rows, "REFERENCE_MISSING")
    _require(len(rows) == 1 and rows[0]["labels"] == ["ChangeEvent"], "IMPACT_REPORT_INTEGRITY")
    row = rows[0]["record"]
    raw = row["details"]
    try:
        _require(type(raw) is str and len(raw) <= 512 * 1024 and _digest(raw) == row["impact_report_sha256"],
                 "IMPACT_REPORT_INTEGRITY")
        body = decode_json(raw.encode())["record"]
        analysis = body["analyzed_cut"]
        at = WorkCut(utc_time(analysis["effective_at"]), _number(analysis["knowledge_cutoff_sequence"]))
        sequence = _number(row["recorded_sequence"])
        _require(sequence == at.recorded_sequence + 1 and row["recorded_at"] == row["effective_at"]
                 == analysis["effective_at"], "IMPACT_REPORT_INTEGRITY")
        _require(sequence == cut.recorded_sequence and at.effective_at <= cut.effective_at, "IMPACT_REPORT_STALE")
        request = PackImpactRequest(change_id, scope_id, body["pack_id"], at, change_kind="SOURCE_PUBLICATION")
        inverse = body.get("inverse", {})
        observation = _observe(catalog, request, anchors=anchors, legacy="inverse" not in body,
                               affirmative_dynamic=inverse.get("selector_coverage") == "AFFIRMATIVE",
                               limits=limits, prewrite=catalog._store._catalog_writable)
        position, expected = _journal_contents(observation, sequence)
        _require(raw == expected and row["event_id"] == position.report_id, "IMPACT_REPORT_INTEGRITY")
        history = History(catalog._store)
        links = (Link("TARGETS", Ref("SourceVersion", observation.report.source_version_id)),)
        _require(history.links(Ref("ChangeEvent", position.report_id)) == links, "IMPACT_REPORT_INTEGRITY")
        return JournaledPublicationImpact(
            replace(observation, corroboration_queries=observation.corroboration_queries + 2), position,
        )
    except CommandRejected as error:
        if error.code in {"QUERY_BUDGET_EXHAUSTED", "IMPACT_REPORT_STALE"}:
            raise
        raise CommandRejected("IMPACT_REPORT_INTEGRITY") from error
    except (EvidenceError, AttributeError, KeyError, TypeError, ValueError) as error:
        raise CommandRejected("IMPACT_REPORT_INTEGRITY") from error
