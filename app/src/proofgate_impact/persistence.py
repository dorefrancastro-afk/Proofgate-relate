"""Persist one versioned impact report and its Action state projections."""
from dataclasses import asdict, replace
from hashlib import sha256
import json

from proofgate.commands import CommandRejected
from proofgate_evaluation.persistence import _decode_edges, _encode_edges, _json
from proofgate_graph.context import ChangeEvent, _event_fields, _last_sequence
from proofgate_graph.history import Link, Ref

from .model import ImpactPath, ImpactReport


_REPORT_TYPE = "IMPACT_ASSESSED"
_TERMINAL_STATES = {"EXECUTED", "CANCELLED"}


def impact_identity(session, actor, request):
    raw = _json(["proofgate:impact:v1", session, actor, request])
    return sha256(raw.encode()).hexdigest()


def path_record(change, action_id, cause, edges):
    encoded = _encode_edges(edges)
    path_id = sha256(_json([change.id, action_id, cause, encoded]).encode()).hexdigest()
    return ImpactPath(path_id, action_id, cause, change.target, edges)


def _pack(report):
    body = asdict(report)
    body["path_records"] = [
        {**asdict(record), "edges": _encode_edges(record.edges)}
        for record in report.path_records
    ]
    return _json({"version": 1, "report": body})


def _path(payload):
    return ImpactPath(
        payload["path_id"], payload["action_id"], payload["cause"],
        Ref(**payload["origin"]), _decode_edges(payload["edges"]),
    )


def _unpack(history, row, change_id):
    raw = row["details"]
    envelope = json.loads(raw)
    if envelope.get("version") != 1:
        raise CommandRejected("INCOMPATIBLE_IMPACT_REPORT")
    if sha256(raw.encode()).hexdigest() != row.get("impact_report_sha256"):
        raise CommandRejected("IMPACT_REPORT_INTEGRITY")
    body = envelope["report"]
    expected = (history.session_id, change_id, row["event_id"], row["recorded_sequence"])
    actual = (body["session_id"], body["change_id"], body["report_id"], body["report_recorded_sequence"])
    if expected != actual or row["event_type"] != _REPORT_TYPE:
        raise CommandRejected("IMPACT_REPORT_INTEGRITY")
    links = history.links(Ref("ChangeEvent", row["event_id"]), "TARGETS")
    source_links = history.links(Ref("ChangeEvent", change_id), "TARGETS")
    if not source_links or links != source_links:
        raise CommandRejected("IMPACT_REPORT_INTEGRITY")
    for key, value in body.items():
        if isinstance(value, list):
            body[key] = tuple(value)
    body["path_records"] = tuple(_path(path) for path in body["path_records"])
    return ImpactReport(**body)


def existing_report(history, report_id, change_id):
    row = history.get(Ref("ChangeEvent", report_id))
    if row is None:
        return None
    if row.get("impact_change_id") != change_id:
        raise CommandRejected("VERSION_CONFLICT")
    return _unpack(history, row, change_id)


def latest_report(history, change_id):
    rows = history.query(
        "MATCH (e:ChangeEvent {session_id:$session, event_type:$event_type, impact_change_id:$change}) "
        "RETURN properties(e) AS record ORDER BY e.recorded_sequence DESC LIMIT 1",
        {"session": history.session_id, "event_type": _REPORT_TYPE, "change": change_id},
    )
    if not rows:
        raise CommandRejected("REFERENCE_MISSING")
    return _unpack(history, rows[0]["record"], change_id)


def _mark_review(history, action_id):
    action = Ref("Action", action_id)
    row = history.require(action)
    if row["state"] in _TERMINAL_STATES:
        raise CommandRejected("IMPACT_ACTION_INTEGRITY")
    history.update(action, {"state": "REVIEW_REQUIRED"})


def record_report(history, report, change, report_id, actor):
    """Caller owns the transaction. A journal failure rolls all markers back."""
    for action_id in report.candidate_action_ids:
        _mark_review(history, action_id)
    sequence = _last_sequence(history) + 1
    saved = replace(report, report_id=report_id, report_recorded_sequence=sequence, durable=True)
    contents = _pack(saved)
    event = ChangeEvent(report_id, _REPORT_TYPE, change.target, actor,
                        report.evaluated_at, report.evaluated_at, sequence, contents)
    fields = _event_fields(event)
    fields["impact_change_id"] = change.id
    fields["impact_report_sha256"] = sha256(fields["details"].encode()).hexdigest()
    history.insert(Ref("ChangeEvent", report_id), fields, (Link("TARGETS", change.target),))
    return saved
