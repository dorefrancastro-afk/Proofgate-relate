"""Project the typed, non-executable records used by a historical expediente."""

from dataclasses import asdict
import json

from proofgate_approvals.validation import _visible_records
from proofgate_graph.history import Link, Ref
from proofgate_graph.validation import utc_time

from .integrity import EvidenceError


_EVENT_TYPES = {
    "PUBLISH_SOURCE", "REVOKE_SOURCE", "REVOKE_AUTHORITY", "APPROVE", "REVOKE_APPROVAL", "SIMULATED_EXECUTION",
}
_EVENT_FIELDS = ("event_id", "event_type", "actor_id", "effective_at", "recorded_at", "recorded_sequence")
_EVENT_DETAILS = ("authority_version_id", "scope_id", "scope_revision_id", "supersedes_scope_revision_id",
                  "supersedes_version_id", "invalidate_prior_approvals", "reason", "approval_id",
                  "effect_id", "receipt_id", "decision_id")
_APPROVAL_FIELDS = ("approval_id", "session_id", "proposal_id", "action_id", "action_revision", "payload_hash",
                    "actor_id", "authority_version_id", "intent", "valid_from", "valid_to",
                    "knowledge_cutoff_sequence", "recorded_at", "recorded_sequence")
_PROPOSAL_FIELDS = ("session_id", "proposal_id", "proposal_revision_id", "action_revision", "payload_hash",
                    "canonical_payload", "amount_cents", "schema_version", "run_id")
_RUN_FIELDS = ("session_id", "run_id", "mode", "model", "provider", "principal_id", "scope_id",
               "started_at", "finished_at", "status", "error_code")
_READ_FIELDS = ("read_id", "tool", "scope_id", "observed_at", "outcome")


def _fields(record, names):
    return {name: record[name] for name in names if name in record}


def _target(history, row):
    links = history.links(Ref("ChangeEvent", row["event_id"]), "TARGETS")
    if len(links) != 1:
        raise EvidenceError("HISTORICAL_EVENT_INTEGRITY")
    return asdict(links[0].target)


def _known_event(history, row):
    return _fields(row, _EVENT_FIELDS) | {
        "target": _target(history, row), "details": _fields(json.loads(row["details"]), _EVENT_DETAILS),
    }


def event_documents(history, cutoff):
    known, later = [], []
    rows = history.find("ChangeEvent", {}, order_by="recorded_sequence")
    for row in rows:
        if row["event_type"] not in _EVENT_TYPES:
            continue
        if row["recorded_sequence"] <= cutoff:
            known.append(_known_event(history, row))
        else:
            later.append(_fields(row, _EVENT_FIELDS))
    return {"knowledge_cutoff_sequence": cutoff, "known": known, "after_cutoff": later}


def _published_refs(events):
    for event in events["known"]:
        if event["event_type"] == "PUBLISH_SOURCE" and event["target"]["label"] == "SourceVersion":
            yield event["target"]["id"]
        witness = event["details"].get("authority_version_id")
        if witness:
            yield witness


def _used_source_refs(evaluation):
    yield from evaluation.decision.evaluation_authority_refs
    yield from evaluation.evidence_version_ids
    yield from evaluation.policy_versions


def source_documents(reader, evaluation, events, anchors):
    identities = set(_published_refs(events)).union(_used_source_refs(evaluation),
                                                    (anchor.version_id for anchor in anchors))
    versions = []
    for identity in sorted(identities):
        record = reader.version(identity)
        if record is None:
            raise EvidenceError("HISTORICAL_SOURCE_MISSING")
        versions.append(asdict(record))
    return {"authority_anchors": [asdict(anchor) for anchor in anchors], "versions": versions}


def scope_documents(reader, scope_ids):
    if not scope_ids:
        raise EvidenceError("HISTORICAL_SCOPE_MISSING")
    records = []
    for identity in scope_ids:
        scope = reader.history.require(Ref("ScopeRegistry", identity))
        decoded = reader._scope_revision(scope)
        records.append(asdict(decoded) | {"revision": scope["revision"], "session_id": reader.history.session_id})
    return records


def _tool_read(history, row, run_ref):
    ref = Ref("ToolRead", row["read_id"])
    if history.links(ref, "IN_RUN") != (Link("IN_RUN", run_ref),):
        raise EvidenceError("HISTORICAL_RUN_INTEGRITY")
    versions = [edge.target.id for edge in history.links(ref, "READ")]
    return _fields(row, _READ_FIELDS) | {"source_version_ids": sorted(versions)}


def _run_documents(history, proposal, proposal_ref, at):
    run_ref = Ref("AgentRun", proposal["run_id"])
    if history.links(proposal_ref, "PREPARED_BY") != (Link("PREPARED_BY", run_ref),):
        raise EvidenceError("HISTORICAL_RUN_INTEGRITY")
    run = history.require(run_ref)
    if run.get("mode") not in {"replay", "offline-double"}:
        raise EvidenceError("HISTORICAL_ORIGIN_UNSUPPORTED")
    rows = history.find("ToolRead", {"run_id": run_ref.id}, order_by="read_id")
    reads = [_tool_read(history, row, run_ref) for row in rows if utc_time(row["observed_at"]) <= at]
    return _fields(run, _RUN_FIELDS) | {"tool_reads": reads, "tool_reads_are_context": True}


def archived_inputs(reader, evaluation, proposal, proposal_ref, anchors, at):
    record, history = evaluation.decision, reader.history
    cutoff = record.knowledge_cutoff_sequence
    events = event_documents(history, cutoff)
    approvals = _visible_records(history, record.action_id, cutoff)
    return {
        "proposal.json": _fields(proposal, _PROPOSAL_FIELDS),
        "approvals.json": [_fields(row, _APPROVAL_FIELDS) for row in approvals],
        "scope.json": scope_documents(reader, record.scope_revision_ids),
        "sources.json": source_documents(reader, evaluation, events, anchors),
        "events.json": events,
        "agent_run.json": _run_documents(history, proposal, proposal_ref, at),
    }
