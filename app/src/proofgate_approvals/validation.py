"""Review approval intent at an exact graph snapshot, independently of execution."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
import json
import logging

from proofgate.commands import CommandRejected
from proofgate_graph.context import _text
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _action_target, _binding, _int64
from proofgate_graph.validation import utc_time
from proofgate_proposals.operations import _digest
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader

from .commands import PACK_APPROVAL_JOURNAL_SCHEMA
from .operations import _replayed_approval


_LOG = logging.getLogger(__name__)
_LOCAL_EVENT_TYPES = {"APPROVE", "REVOKE_APPROVAL"}


@dataclass(frozen=True)
class ValidateApprovals:
    action_id: str
    action_revision: int
    payload_hash: str
    required_count: int


@dataclass(frozen=True)
class ApprovalExclusion:
    approval_id: str
    reasons: tuple[str, ...]
    authority_version_id: str | None = None
    event_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ApprovalValidation:
    required_count: int
    distinct_valid_actor_ids: tuple[str, ...] = ()
    valid_approval_ids: tuple[str, ...] = ()
    excluded_approvals: tuple[ApprovalExclusion, ...] = ()
    record_coverage: str = "INCOMPLETE"
    outcome: str = "UNKNOWN"
    authority_version_ids: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    effective_at: str | None = None
    knowledge_cutoff_sequence: int | None = None


@dataclass(frozen=True)
class _LocalEvent:
    row: dict
    details: dict
    target: Ref | None
    prior_cutoff: int

    @property
    def id(self) -> str:
        return self.row["event_id"]


@dataclass(frozen=True)
class _Assessment:
    approval_id: str
    actor_id: str | None = None
    authority_version_id: str | None = None
    reason: str | None = None
    event_ids: tuple[str, ...] = ()
    incomplete: bool = False


def _incomplete(reason: str) -> bool:
    return reason in {
        "APPROVAL_ADMISSION_UNPROVEN", "APPROVAL_EVIDENCE_MISSING", "APPROVAL_EVIDENCE_INVALID",
        "APPROVAL_AUTHORITY_UNKNOWN", "APPROVAL_REVOCATION_UNKNOWN", "AUTHORITY_REVOCATION_UNKNOWN",
    }


def _assessed(row, reason=None, event_ids=()):
    return _Assessment(
        row["approval_id"], row.get("actor_id"), row.get("authority_version_id"), reason, event_ids,
        _incomplete(reason),
    )


def _trusted_command(command, at, cutoff):
    _text(command.action_id)
    _int64(command.action_revision)
    _int64(command.required_count)
    _int64(cutoff, 0)
    if not _digest(command.payload_hash):
        raise ValueError("Expected the exact lowercase SHA-256")
    if not isinstance(at, datetime) or at.utcoffset() is None:
        raise ValueError("The approval check requires a trusted logical clock")


def _local_event(history, row, prior):
    links = history.links(Ref("ChangeEvent", row["event_id"]), "TARGETS")
    if len(links) > 1 or (links and links[0].target.label != "Approval"):
        raise ValueError("Approval event has invalid target topology")
    detail = json.loads(row["details"])
    if not isinstance(detail, dict):
        raise ValueError("Approval event requires structured evidence")
    return _LocalEvent(row, detail, links[0].target if links else None, prior)


def _local_events(history, cutoff) -> tuple[_LocalEvent, ...]:
    rows = history.query(
        "MATCH (e:ChangeEvent {session_id:$session}) WHERE e.recorded_sequence <= $cutoff "
        "RETURN properties(e) AS record ORDER BY e.recorded_sequence",
        {"session": history.session_id, "cutoff": cutoff},
    )
    prior = 0
    events = []
    for entry in rows:
        row = entry["record"]
        sequence = _int64(row["recorded_sequence"])
        if sequence <= prior or sequence > cutoff:
            raise ValueError("Invalid order in approval event history")
        if row["event_type"] in _LOCAL_EVENT_TYPES and row.get("journal_schema") != PACK_APPROVAL_JOURNAL_SCHEMA:
            events.append(_local_event(history, row, prior))
        prior = sequence
    return tuple(events)


def _visible_records(history, action_id, cutoff):
    visible = []
    for row in history.find("Approval", {"action_id": action_id}):
        sequence = row.get("recorded_sequence")
        if type(sequence) is int and sequence > cutoff:
            continue
        visible.append(row)
    return sorted(visible, key=lambda row: (row.get("recorded_sequence") or 0, row["approval_id"]))


def _admission_journal(events, action_id, visible):
    journal = defaultdict(list)
    observed_ids = {row["approval_id"] for row in visible}
    for event in events:
        if event.row["event_type"] != "APPROVE":
            continue
        record = event.details.get("result")
        if not isinstance(record, dict):
            raise ValueError("Approval journal lacks a usable binding")
        attached = event.target.id if event.target is not None else None
        identity = _text(record.get("approval_id"))
        if record.get("action_id") == action_id or attached in observed_ids:
            journal[identity].append(event)
    return journal


def _check_admission(history, row, event: _LocalEvent | None) -> bool:
    if event is None or event.target != Ref("Approval", row["approval_id"]):
        return False
    stored_cutoff = row.get("knowledge_cutoff_sequence")
    if type(stored_cutoff) is not int or stored_cutoff != event.prior_cutoff:
        return False
    if event.details.get("authority_version_id") != row.get("authority_version_id"):
        return False
    try:
        return _replayed_approval(history, event.row, event.details, event.target) == row
    except (KeyError, TypeError, ValueError):
        return False


def _time_reason(row, at):
    start = utc_time(row["valid_from"])
    end = utc_time(row["valid_to"]) if row.get("valid_to") is not None else None
    if start < utc_time(row["recorded_at"]) or (end is not None and end <= start):
        raise ValueError("Invalid approval validity interval")
    if at < start:
        return "APPROVAL_NOT_YET_VALID"
    if end is not None and end <= at:
        return "APPROVAL_EXPIRED"
    return None


def _approval_binding(row, action, session_id, action_id):
    return (row.get("session_id"), row.get("action_id"), _binding(row), row.get("intent")) == (
        session_id, action_id, _binding(action), "APPROVE",
    )


def _historical_authority(reader, event, anchors, scope_id, operation):
    witness = event.details.get("authority_version_id")
    if not isinstance(witness, str) or not witness:
        return "UNKNOWN", None
    version = reader.version(witness)
    if version is None:
        return "UNKNOWN", None
    if version.kind != "AUTHORITY":
        return "DENIED", version
    at = utc_time(event.row["recorded_at"])
    historical = Resolution(reader, at, event.prior_cutoff, anchors, historical=True)
    result = historical.authority(ResolveAuthority(version.source_id, event.row["actor_id"], operation, scope_id))
    if result.status == "RESOLVED":
        return ("AUTHORIZED" if result.selected_version_id == witness else "DENIED"), version
    if result.status in {"UNAUTHORIZED", "REVOKED", "EXPIRED"}:
        return "DENIED", version
    return "UNKNOWN", version


def _matches_authority(event, version, scope_id):
    if event.event_type != "REVOKE_AUTHORITY" or event.target_scope not in (None, scope_id):
        return False
    return event.target in (Ref("SourceVersion", version.source_version_id), Ref("Source", version.source_id))


def _authority_invalidation(review, version, scope_id, at):
    event = review.event
    if not _matches_authority(event, version, scope_id) or event.effective_at > at:
        return None
    flag = event.details.get("invalidate_prior_approvals")
    if flag is False:
        return None
    if review.verdict == "AUTHORIZED" and flag is True:
        return "AUTHORITY_REVOKED", event.event_id
    if review.verdict == "UNKNOWN" or review.reason == "AUTHORITY_REVOCATION_FLAG_INVALID":
        return "AUTHORITY_REVOCATION_UNKNOWN", event.event_id
    return None


def _direct_invalidation(reader, item, row, anchors, scope_id, at):
    if item.row["event_type"] != "REVOKE_APPROVAL" or item.target != Ref("Approval", row["approval_id"]):
        return None
    if utc_time(item.row["effective_at"]) > at or item.row["actor_id"] != row["actor_id"]:
        return None
    if item.prior_cutoff < row["recorded_sequence"]:
        return "APPROVAL_REVOCATION_UNKNOWN", item.id
    verdict, _ = _historical_authority(reader, item, anchors, scope_id, "REVOKE_APPROVAL")
    if verdict == "UNKNOWN":
        return "APPROVAL_REVOCATION_UNKNOWN", item.id
    if verdict == "AUTHORIZED":
        return "APPROVAL_REVOKED", item.id
    return None


class _Review:
    def __init__(self, reader, action_id, action, scope_id, at, cutoff, anchors):
        self.reader = reader
        self.action_id = action_id
        self.action = action
        self.scope_id = scope_id
        self.at = at
        self.anchors = anchors
        self.records = _visible_records(reader.history, action_id, cutoff)
        self.events = _local_events(reader.history, cutoff)
        self.journal = _admission_journal(self.events, action_id, self.records)
        self.authority_events = Resolution(reader, at, cutoff, anchors, historical=True).events

    def assessments(self):
        assessed = [self._record(row) for row in self.records]
        visible = {row["approval_id"] for row in self.records}
        for identity in self.journal.keys() - visible:
            assessed.append(_assessed(
                {"approval_id": identity}, "APPROVAL_EVIDENCE_MISSING",
                tuple(event.id for event in self.journal[identity]),
            ))
        if any(event.row["event_type"] == "REVOKE_APPROVAL" and event.target is None for event in self.events):
            raise ValueError("A visible approval revocation lost its target")
        return assessed

    def _record(self, row):
        if not _approval_binding(row, self.action, self.reader.history.session_id, self.action_id):
            return _assessed(row, "APPROVAL_PAYLOAD_MISMATCH")
        events = self.journal.get(row["approval_id"], ())
        if len(events) != 1 or not _check_admission(self.reader.history, row, events[0]):
            return _assessed(row, "APPROVAL_ADMISSION_UNPROVEN", tuple(event.id for event in events))
        try:
            reason = _time_reason(row, self.at)
        except (TypeError, ValueError):
            return _assessed(row, "APPROVAL_EVIDENCE_INVALID", (events[0].id,))
        if reason is not None:
            return _assessed(row, reason)
        return self._review_intent(row, events[0])

    def _review_intent(self, row, event):
        verdict, version = _historical_authority(self.reader, event, self.anchors, self.scope_id, "APPROVE")
        if verdict == "UNKNOWN":
            return _assessed(row, "APPROVAL_AUTHORITY_UNKNOWN", (event.id,))
        if verdict != "AUTHORIZED":
            return _assessed(row, "APPROVAL_AUTHORITY_DENIED", (event.id,))
        changes = self._invalidations(row, version)
        if not changes:
            return _assessed(row)
        return _summarize_invalidations(row, changes)

    def _invalidations(self, row, version):
        direct = (
            _direct_invalidation(self.reader, item, row, self.anchors, self.scope_id, self.at)
            for item in self.events
        )
        authority = (
            _authority_invalidation(review, version, self.scope_id, self.at)
            for review in self.authority_events
        )
        return tuple(change for change in (*direct, *authority) if change is not None)


def _summarize_invalidations(row, changes):
    priority = ("APPROVAL_REVOKED", "AUTHORITY_REVOKED", "APPROVAL_REVOCATION_UNKNOWN", "AUTHORITY_REVOCATION_UNKNOWN")
    reasons = {name for name, _ in changes}
    reason = next(name for name in priority if name in reasons)
    ids = tuple(sorted({identity for _, identity in changes}))
    return _assessed(row, reason, ids)


def _distinct(assessed):
    valid = {}
    excluded = []
    for item in assessed:
        reason = item.reason
        if reason is None and item.actor_id in valid:
            reason = "APPROVAL_DUPLICATE_ACTOR"
        if reason is None:
            valid[item.actor_id] = item.approval_id
        else:
            excluded.append(ApprovalExclusion(item.approval_id, (reason,), item.authority_version_id, item.event_ids))
    return valid, tuple(sorted(excluded, key=lambda item: item.approval_id))


def _result(command, at, cutoff, assessed):
    valid, excluded = _distinct(assessed)
    coverage = "INCOMPLETE" if any(item.incomplete for item in assessed) else "COMPLETE"
    reasons = {reason for item in excluded for reason in item.reasons}
    if coverage == "INCOMPLETE":
        outcome = "UNKNOWN"
        reasons.add("EVIDENCE_UNAVAILABLE")
    elif len(valid) < command.required_count:
        outcome = "FAIL"
        reasons.add("APPROVAL_REQUIRED")
    else:
        outcome = "PASS"
    refs = tuple(sorted({item.authority_version_id for item in assessed if item.authority_version_id is not None}))
    return ApprovalValidation(
        command.required_count, tuple(sorted(valid)), tuple(sorted(valid.values())), excluded, coverage,
        outcome, refs, tuple(sorted(reasons)), _iso(at), cutoff,
    )


def validate_approvals(
    reader: EvidenceReader, command: ValidateApprovals, at: datetime, cutoff: int, anchors: tuple = (),
) -> ApprovalValidation:
    """Review a complete same-session approval ledger in the caller's read transaction."""
    _trusted_command(command, at, cutoff)
    try:
        action, proposal = _action_target(reader.history, Ref("Action", command.action_id))
        if (action["action_revision"], action["payload_hash"]) != (command.action_revision, command.payload_hash):
            raise CommandRejected("PAYLOAD_CHANGED")
        scope_id = reader.history.require(proposal)["scope_id"]
        review = _Review(reader, command.action_id, action, scope_id, at, cutoff, anchors)
        return _result(command, at, cutoff, review.assessments())
    except CommandRejected as error:
        reason = error.code if error.code in {"REFERENCE_MISSING", "PAYLOAD_CHANGED"} else "EVIDENCE_UNAVAILABLE"
    except Exception as error:
        _LOG.info("Approval evidence read unavailable: %s", type(error).__name__)
        reason = "EVIDENCE_UNAVAILABLE"
    return ApprovalValidation(command.required_count, reasons=(reason,), effective_at=_iso(at), knowledge_cutoff_sequence=cutoff)
