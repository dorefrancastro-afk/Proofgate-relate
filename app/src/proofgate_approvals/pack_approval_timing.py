"""Observe proven approval timing at one owner-held VERIFY cut."""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Literal

from relate import Error as RelateError

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

from .pack_authority import approval_subject
from .pack_ledger import _REVISION_NOT_VISIBLE, _proven_approvals, _revision_admission_at
from .validation import _authority_invalidation, _time_reason


@dataclass(frozen=True)
class ApprovalRevocationTime:
    kind: Literal["DIRECT", "AUTHORITY"]
    event_ref: Ref
    authority_ref: Ref
    effective_at: datetime
    recorded_at: datetime
    recorded_sequence: int
    effective_at_cut: bool


@dataclass(frozen=True)
class ApprovalTime:
    approval_ref: Ref
    intent_ref: Ref
    authority_ref: Ref
    actor_id: str
    roles: tuple[str, ...]
    origin: str
    valid_from: datetime
    valid_to: datetime | None
    recorded_sequence: int
    state: Literal["ACTIVE_AT_CUT", "NOT_YET_VALID", "EXPIRED", "REVOKED"]
    expired_at_cut: bool
    revocations: tuple[ApprovalRevocationTime, ...] = ()
    recheck_at: datetime | None = None


@dataclass(frozen=True)
class ApprovalTimesAtCut:
    status: Literal["OBSERVED_AT_CUT", "INCOMPLETE"]
    cut: WorkCut | None = None
    workspace_id: str | None = None
    session_id: str | None = None
    scope_id: str | None = None
    action_id: str | None = None
    revision_id: str | None = None
    action_revision: int | None = None
    payload_hash: str | None = None
    approvals: tuple[ApprovalTime, ...] = ()
    reason: str | None = None
    reuse_evidence: Literal["INCOMPLETE"] = "INCOMPLETE"


def _revocation_time(kind, event_id, authority_id, effective, recorded, sequence, at):
    return ApprovalRevocationTime(kind, Ref("ChangeEvent", event_id), Ref("SourceVersion", authority_id),
                                  effective, recorded, sequence, effective <= at)


def _revocations(approved, events, at):
    result = [
        _revocation_time("DIRECT", row["event_id"], row["authority_version_id"],
                         utc_time(row["effective_at"]), utc_time(row["recorded_at"]), row["recorded_sequence"], at)
        for row in approved.direct_revocations
    ]
    for reviewed in events:
        event = reviewed.event
        # Inspect the proven event at its own effective boundary, then mark
        # separately whether that boundary has been reached at this cut.
        finding = _authority_invalidation(reviewed, approved.grant.version,
                                          approved.row["scope_id"], event.effective_at)
        if finding is None:
            continue
        if finding[0] != "AUTHORITY_REVOKED" or reviewed.authority_version_id is None:
            raise CommandRejected("APPROVAL_REVOCATION_UNPROVEN")
        result.append(_revocation_time("AUTHORITY", event.event_id, reviewed.authority_version_id,
                                       event.effective_at, event.recorded_at, event.recorded_sequence, at))
    return tuple(sorted(result, key=lambda item: (item.recorded_sequence, item.event_ref.id)))


def _approval_time(approved, events, at):
    row, intent, grant = approved.row, approved.intent, approved.grant
    reason = _time_reason(row, at)
    start = utc_time(row["valid_from"])
    end = utc_time(row["valid_to"]) if row.get("valid_to") is not None else None
    revoked = _revocations(approved, events, at)
    expired = reason == "APPROVAL_EXPIRED"
    if reason == "APPROVAL_NOT_YET_VALID":
        state = "NOT_YET_VALID"
    elif any(item.effective_at_cut for item in revoked):
        state = "REVOKED"
    else:
        state = "EXPIRED" if expired else "ACTIVE_AT_CUT"
    recheck = None
    if state == "ACTIVE_AT_CUT":
        bounds = [item.effective_at for item in revoked]
        if end is not None:
            bounds.append(end)
        recheck = min(bounds, default=None)
    return ApprovalTime(
        Ref("Approval", row["approval_id"]), Ref("ChangeEvent", intent["event_id"]),
        Ref("SourceVersion", grant.version.source_version_id), row["actor_id"], grant.roles, row["origin"],
        start, end, row["recorded_sequence"], state, expired, revoked, recheck,
    )


def _observe_approval_times(catalog, action, cut, *, anchors):
    """Describe facts from PG-09. The caller already owns the admitted read."""
    if (type(catalog) is not VersionedCatalog or not catalog._store._in_transaction
            or type(cut) is not WorkCut or type(cut.effective_at) is not datetime
            or cut.effective_at.tzinfo != timezone.utc or type(cut.recorded_sequence) is not int):
        return ApprovalTimesAtCut("INCOMPLETE", reason="APPROVAL_CUT_UNPROVEN")
    if not 0 <= cut.recorded_sequence < 2**63:
        return ApprovalTimesAtCut("INCOMPLETE", reason="APPROVAL_CUT_UNPROVEN")
    base = ApprovalTimesAtCut("INCOMPLETE", cut)
    try:
        reader = EvidenceReader(catalog._store)
        if cut.recorded_sequence > reader.cutoff():
            return replace(base, reason="APPROVAL_CUT_UNPROVEN")
        subject = approval_subject(catalog, action)
        admission = _revision_admission_at(catalog, subject.action, cut)
        if admission is None:
            return replace(base, reason=_REVISION_NOT_VISIBLE)
        base = replace(base, workspace_id=action.workspace_id, session_id=action.session_id,
                       scope_id=action.scope_id, action_id=action.action_id, revision_id=action.revision_id,
                       action_revision=action.action_revision, payload_hash=action.payload_hash)
        at = cut.effective_at
        events = Resolution(reader, at, cut.recorded_sequence, anchors, historical=True).events
        rows = tuple(
            _approval_time(approved, events, at)
            for approved in _proven_approvals(catalog, reader, subject, cut.recorded_sequence, anchors, admission)
        )
    except CommandRejected as error:
        reason = (error.code if error.code in (_REVISION_NOT_VISIBLE, "APPROVAL_REVOCATION_UNPROVEN")
                  else "APPROVAL_LEDGER_INCOMPLETE")
        return replace(base, reason=reason)
    except (AttributeError, KeyError, RelateError, StoreUnavailable, TimeoutError, TypeError, ValueError):
        return replace(base, reason="APPROVAL_LEDGER_INCOMPLETE")

    observations = tuple(sorted(rows, key=lambda row: (row.recorded_sequence, row.approval_ref.id)))
    if any(row.state == "ACTIVE_AT_CUT" and row.recheck_at is None for row in observations):
        return replace(base, approvals=observations, reason="APPROVAL_END_UNPROVEN")
    return replace(base, status="OBSERVED_AT_CUT", approvals=observations)
