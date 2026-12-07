"""Durable publication revalidation for isolated engineering stores.

The native owner can call this primitive within a transaction. It has no
dispatch registration and its journal records observations, never Decisions.
"""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from time import monotonic

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.pack_decisions import _digest, _json
from proofgate_evidence.integrity import decode_json, identifier, reject_sensitive
from proofgate_graph.context import ChangeEvent, _event_fields, _number
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.source_binding import _hex
from proofgate_graph.validation import utc_time
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest, _QueryPhases, _require
from proofgate_impact.publication_journal import _read_journal, _require_transaction, read_publication_journal
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut

from .pack_original_verify import _native_grant_digests
from .pack_shadow import _compare_arms, _evaluate_reference


_OPERATION = "REVALIDATE_IMPACT"
_EVENT = "PACK_REVALIDATION_OBSERVED"
_SCHEMA = "proofgate.revalidation.publication-observation.v1"
_MAX_BYTES = 512 * 1024


@dataclass(frozen=True)
class PublicationRevalidation:
    change_id: str
    scope_id: str
    operation_key: str
    report_id: str
    report_sha256: str
    effective_at: str
    knowledge_cutoff: int
    universe_digest: str


@dataclass(frozen=True)
class JournaledRevalidation:
    event_id: str
    canonical: str


def _bind(catalog, command, context):
    _require(type(command) is PublicationRevalidation and type(context) is TrustedContext
             and context.operation == _OPERATION and identifier(context.principal_id), "UNAUTHORIZED")
    _require((context.workspace_id, context.session_id)
             == (catalog._context["workspace"], catalog._context["session"]), "SESSION_MISMATCH")
    _require(type(context.scopes) is frozenset and context.scopes == frozenset({command.scope_id}), "UNAUTHORIZED")
    _require(identifier(command.scope_id) and identifier(command.change_id)
             and type(command.operation_key) is str and 1 <= len(command.operation_key) <= 128
             and all(33 <= ord(char) <= 126 for char in command.operation_key),
             "REVALIDATION_REQUEST_INVALID")
    try:
        for digest in (command.report_id, command.report_sha256, command.universe_digest):
            _hex(digest, 64)
        cut = WorkCut(utc_time(command.effective_at), _number(command.knowledge_cutoff))
    except ValueError as error:
        raise CommandRejected("REVALIDATION_REQUEST_INVALID") from error
    _require(_stamp(cut) == command.effective_at, "REVALIDATION_REQUEST_INVALID")
    key = _digest(_json([_OPERATION, context.workspace_id, context.session_id, command.scope_id,
                         context.principal_id, command.operation_key]))
    fields = asdict(command)
    del fields["operation_key"]
    binding = dict(schema=_SCHEMA, operation=_OPERATION, workspace_id=context.workspace_id,
                   session_id=context.session_id, principal_id=context.principal_id, key_sha256=key, request=fields)
    return binding, cut


def _stamp(cut):
    return cut.effective_at.isoformat().replace("+00:00", "Z")


def _lookup(catalog, key):
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,event_type:$event,"
        "revalidation_key_sha256:$key}) RETURN labels(e) AS labels, properties(e) AS row LIMIT 2",
        event=_EVENT, key=key,
    )
    _require(len(rows) <= 1 and all(row["labels"] == ["ChangeEvent"] for row in rows),
             "REVALIDATION_JOURNAL_INTEGRITY")
    return rows[0]["row"] if rows else None


def _suffix(catalog, position, batch_id=None):
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {session_id:$session}) WHERE e.recorded_sequence >= $sequence "
        "RETURN e.event_id AS id, e.recorded_sequence AS sequence ORDER BY e.recorded_sequence LIMIT 3",
        sequence=position.recorded_sequence,
    )
    expected = [{"id": position.report_id, "sequence": position.recorded_sequence}]
    if batch_id is not None:
        expected.append({"id": batch_id, "sequence": position.recorded_sequence + 1})
    _require(rows == expected, "REVALIDATION_TRANSITION_STALE")


def _authority(catalog, context, scope, cut, sources, anchors):
    source = sources.get((context.principal_id, scope)) if isinstance(sources, Mapping) else None
    _require(source is not None, "UNAUTHORIZED")
    reader = EvidenceReader(catalog._store)
    ids = _grant(reader, source, context.principal_id, "REVALIDATE", scope, cut.effective_at,
                 cut.recorded_sequence, anchors)
    return _native_grant_digests(catalog, (Ref("SourceVersion", identity) for identity in ids), scope)


def _require_report(journal, command):
    report, position = journal.observation.report, journal.position
    _require((position.report_id, position.analyzed_report_sha256, position.recorded_sequence,
              report.universe_digest, report.effective_at)
             == (command.report_id, command.report_sha256, command.knowledge_cutoff,
                 command.universe_digest, command.effective_at), "REVALIDATION_REPORT_MISMATCH")
    _require(report.complete, "REVALIDATION_EVIDENCE_INCOMPLETE")
    return report


def _arm_record(comparison):
    if comparison.status != "MATCH":
        limitations = {*comparison.exhaustive.limitations, *comparison.selective.limitations}
        for code in ("QUERY_BUDGET_EXHAUSTED", "REVALIDATION_BUDGET_EXHAUSTED", "REVALIDATION_SHADOW_TIMEOUT",
                     "UNAUTHORIZED", "VERIFY_AUTHORITY_MISSING"):
            if code in limitations:
                _require(False, code)
        _require(False, "REVALIDATION_DIVERGENCE" if comparison.status == "DIVERGENCE" else "REVIEW_REQUIRED")
    full, selective = comparison.exhaustive, comparison.selective
    _require((full.mode, selective.mode) == ("FULL_REFERENCE_PREPARED", "SELECTIVE_SHADOW_PREPARED"),
             "REVALIDATION_EVIDENCE_INCOMPLETE")
    actions = []
    reuse = set(selective.reused_check_ids)
    for baseline, item in zip(full.reference, selective.reference, strict=True):
        prepared, coverage = item.prepared, item.expected_coverage
        current = item.current_rule_coverage
        _require(current == baseline.current_rule_coverage and current is not None and current.reason is None
                 and prepared.evaluation.outcome in ("PASS", "FAIL"),
                 "REVALIDATION_EVIDENCE_INCOMPLETE")
        historical = {(check.observation.rule_id, check.observation.rule_revision): check.observation.check_id
                      for check in item.prior_verify.verified_checks}
        checks = []
        for declaration, result, fingerprint in zip(coverage.checks, prepared.evaluation.checks,
                                                     current.rules, strict=True):
            identity = declaration.rule_id, declaration.rule_version
            _require((result.rule_id, result.version) == identity == (fingerprint.rule_id, fingerprint.rule_version)
                     and fingerprint.check_id == declaration.check.id and fingerprint.coverage_sha256 is not None,
                     "REVALIDATION_EVIDENCE_INCOMPLETE")
            reused = declaration.check.id in reuse
            checks.append(dict(check_id=declaration.check.id, rule_id=identity[0], rule_version=identity[1],
                               rule_sha256=declaration.rule_sha256, coverage_sha256=fingerprint.coverage_sha256,
                               outcome=result.check.outcome, disposition="REUSED" if reused else "RECOMPUTED",
                               prior_check_id=historical[identity] if reused else None))
        actions.append(dict(action_id=prepared.action.action_id, revision_id=prepared.action.revision_id,
                            prior_decision_id=item.prior_verify.decision_id, evaluated_decision_id=coverage.decision.id,
                            outcome=prepared.evaluation.outcome, checks=checks, coverage=asdict(coverage),
                            evaluation_sha256=_digest(_json(asdict(prepared.evaluation)))))
    return actions, {"exhaustive_queries": full.native_queries, "selective_queries": selective.native_queries,
                     "exhaustive_predicates": full.predicate_calls, "selective_predicates": selective.predicate_calls}


def _observation_body(row):
    raw = row["details"]
    _require(type(raw) is str and len(raw.encode()) <= _MAX_BYTES, "REVALIDATION_JOURNAL_INTEGRITY")
    body = decode_json(raw.encode())
    _require(_json(body) == raw and _digest(raw) == row["event_id"], "REVALIDATION_JOURNAL_INTEGRITY")
    return body


def _verify_marker(catalog, command, binding, cut, journal, row, body):
    ref = Ref("ChangeEvent", row["event_id"])
    _require((row["workspace_id"], row["session_id"], row["scope_id"], row["actor_id"],
              row["effective_at"], row["recorded_at"], row["recorded_sequence"], row["revalidation_key_sha256"])
             == (binding["workspace_id"], binding["session_id"], command.scope_id, binding["principal_id"],
                 _stamp(cut), _stamp(cut), cut.recorded_sequence + 1, binding["key_sha256"])
             and binding["schema"] == _SCHEMA and binding["operation"] == _OPERATION
             and body["analysis_cut"] == journal.observation.report.cutoff
             and body["status"] == "ENGINEERING_MATCH", "REVALIDATION_JOURNAL_INTEGRITY")
    _suffix(catalog, journal.position, ref.id)
    target = Ref("SourceVersion", journal.observation.report.source_version_id)
    _require(History(catalog._store).links(ref) == (Link("TARGETS", target),), "REVALIDATION_JOURNAL_INTEGRITY")


def read_publication_across_engineering_marker(catalog, change_id, scope_id, current, *, anchors):
    """Keep the admitted impact projection available over one verified audit marker."""
    try:
        return read_publication_journal(catalog, change_id, scope_id, current, anchors=anchors)
    except CommandRejected as error:
        if error.code != "IMPACT_REPORT_STALE":
            raise
    rows = catalog._execute(
        "MATCH (e:ChangeEvent {workspace_id:$workspace,session_id:$session,scope_id:$scope,"
        "recorded_sequence:$cutoff,event_type:$event}) RETURN labels(e) AS labels, properties(e) AS row LIMIT 2",
        scope=scope_id, cutoff=current.recorded_sequence, event=_EVENT,
    )
    _require(len(rows) == 1 and rows[0]["labels"] == ["ChangeEvent"], "IMPACT_REPORT_STALE")
    row = rows[0]["row"]
    body = _observation_body(row)
    binding = body["binding"]
    command = PublicationRevalidation(operation_key="read-only", **binding["request"])
    _require((binding["workspace_id"], binding["session_id"], command.change_id, command.scope_id)
             == (catalog._context["workspace"], catalog._context["session"], change_id, scope_id)
             and command.knowledge_cutoff + 1 == current.recorded_sequence,
             "IMPACT_REPORT_STALE")
    cut = WorkCut(utc_time(command.effective_at), command.knowledge_cutoff)
    _require(cut.effective_at <= current.effective_at, "IMPACT_REPORT_STALE")
    journal = _read_journal(catalog, change_id, scope_id, cut, anchors=anchors)
    _require_report(journal, command)
    _verify_marker(catalog, command, binding, cut, journal, row, body)
    return journal


def stage_publication_revalidation(catalog, command, context, *, clock, anchors, authority_sources,
                                   limits=PackImpactLimits()):
    """Evaluate and stage one complete matching observation before the owner commits."""
    _require_transaction(catalog, writable=True)
    binding, cut = _bind(catalog, command, context)
    current = owner_cut(EvidenceReader(catalog._store), clock)
    existing = _lookup(catalog, binding["key_sha256"])
    existing_body = None
    if existing is not None:
        # Detect key collisions before treating the requested cut as a retry.
        existing_body = _observation_body(existing)
        _require(existing_body["binding"] == binding, "VERSION_CONFLICT")
    expected = cut.recorded_sequence if existing is None else cut.recorded_sequence + 1
    _require(current == WorkCut(cut.effective_at, expected), "REVALIDATION_TRANSITION_STALE")
    authority = _authority(catalog, context, command.scope_id, current, authority_sources, anchors)
    started = monotonic()
    journal = _read_journal(catalog, command.change_id, command.scope_id, cut, anchors=anchors, limits=limits)
    report = _require_report(journal, command)
    if existing_body is not None:
        _require(existing_body["authority"] == [asdict(item) for item in authority],
                 "REVALIDATION_JOURNAL_INTEGRITY")
        _verify_marker(catalog, command, binding, cut, journal, existing, existing_body)
        return JournaledRevalidation(existing["event_id"], existing["details"])
    _suffix(catalog, journal.position)
    request = PackImpactRequest(command.change_id, command.scope_id, report.pack_id,
                                WorkCut(cut.effective_at, report.cutoff), report.universe_digest,
                                "SOURCE_PUBLICATION")
    elapsed = monotonic() - started
    comparison = _compare_arms(lambda selective: _evaluate_reference(
        catalog, request, context, report, anchors, authority_sources, limits, selective,
        _QueryPhases(), monotonic() - elapsed, transition_cut=cut,
        corroboration_queries=journal.observation.corroboration_queries,
    ))
    actions, measures = _arm_record(comparison)
    raw = _json(dict(binding=binding, analysis_cut=report.cutoff, status="ENGINEERING_MATCH", actions=actions,
                     authority=[asdict(item) for item in authority], comparison=measures))
    _require(len(raw.encode()) <= _MAX_BYTES, "REVALIDATION_JOURNAL_TOO_LARGE")
    reject_sensitive(raw.encode())
    event_id = _digest(raw)
    sequence = _number(cut.recorded_sequence + 1)
    target = Ref("SourceVersion", report.source_version_id)
    event = ChangeEvent(event_id, _EVENT, target, context.principal_id, _stamp(cut), _stamp(cut), sequence, raw)
    props = _event_fields(event) | {"workspace_id": context.workspace_id, "scope_id": command.scope_id,
                                    "revalidation_key_sha256": binding["key_sha256"]}
    History(catalog._store).insert(Ref("ChangeEvent", event_id), props, (Link("TARGETS", target),))
    return JournaledRevalidation(event_id, raw)
