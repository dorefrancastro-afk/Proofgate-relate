"""Read finite temporal boundaries for evidence and VERIFY authority at a fixed cut."""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Literal

import relate

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.history import Ref

from .model import ResolveAuthority, ResolveBoundSource, ResolveSource
from .resolution import Resolution
from .sources import _supersession_agrees
from .storage import EvidenceReader
from .temporal import interval
from .work_unit import WorkCut


@dataclass(frozen=True)
class TemporalBoundary:
    at: datetime
    kind: Literal["VERSION_EXPIRY", "PUBLICATION_ACTIVATION", "REVOCATION_EFFECTIVE"]
    reference: Ref
    event_id: str | None = None
    event_effective_at: datetime | None = None
    recorded_at: datetime | None = None
    recorded_sequence: int | None = None
    authority_version_id: str | None = None
    authority_content_hash: str | None = None


@dataclass(frozen=True)
class TemporalBounds:
    status: Literal["BOUNDED_AT_CUT", "INCOMPLETE"]
    cut: WorkCut | None = None
    scope_id: str | None = None
    workspace_id: str | None = None
    session_id: str | None = None
    source_status: str | None = None
    authority_status: str | None = None
    source_version_id: str | None = None
    authority_version_id: str | None = None
    recheck_at: datetime | None = None
    boundaries: tuple[TemporalBoundary, ...] = ()
    reason: str | None = None
    reuse_evidence: Literal["INCOMPLETE"] = "INCOMPLETE"


def _valid_cut(reader, cut):
    return (type(reader) is EvidenceReader and reader.store._in_transaction and type(cut) is WorkCut
            and type(cut.effective_at) is datetime and cut.effective_at.tzinfo == timezone.utc
            and type(cut.recorded_sequence) is int and 0 <= cut.recorded_sequence < 2**63)


def _event_time(reviewed, candidates, selected):
    event = reviewed.event
    if event.event_type == "PUBLISH_SOURCE":
        version = candidates.get(event.target)
        if version is None:
            return None
        start, end = interval(version)
        activation = max(start, event.effective_at)
        if end is None or activation < end:
            return activation, "PUBLICATION_ACTIVATION", _supersession_agrees(reviewed, version)
        return None
    revoke_types = {"REVOKE_SOURCE", "REVOKE_AUTHORITY"} if selected.kind == "AUTHORITY" else {"REVOKE_SOURCE"}
    if event.event_type in revoke_types and (event.target in candidates or event.target == Ref("Source", selected.source_id)):
        return event.effective_at, "REVOCATION_EFFECTIVE", True
    return None


def _boundaries(resolution, version, scope):
    candidates = {
        Ref("SourceVersion", item.source_version_id): item
        for item in resolution.reader.versions({"source_id": version.source_id}, resolution.known_versions)
        if item.kind == version.kind and item.scope_id in (None, scope)
    }
    reference = Ref("SourceVersion", version.source_version_id)
    if reference not in candidates:
        raise ValueError("Resolved version is missing from the cut")
    _, expiry = interval(version)
    known = [] if expiry is None else [TemporalBoundary(expiry, "VERSION_EXPIRY", reference)]
    unproven = []
    for reviewed in resolution.events:
        event = reviewed.event
        if reviewed.verdict == "DENIED" or event.target_scope not in (None, scope):
            continue
        boundary = _event_time(reviewed, candidates, version)
        if boundary is None:
            continue
        at, kind, consistent = boundary
        if at <= resolution.at:
            continue
        if (reviewed.verdict != "AUTHORIZED" or not consistent
                or reviewed.authority_version_id is None or reviewed.authority_content_hash is None):
            unproven.append(at)
            continue
        known.append(TemporalBoundary(at, kind, event.target, event.event_id, event.effective_at,
                                      event.recorded_at, event.recorded_sequence,
                                      reviewed.authority_version_id, reviewed.authority_content_hash))
    return known, unproven


def _observe_temporal_bounds(reader, source, authority, cut, *, anchors):
    """Report a recheck boundary from the owner's reviewed prefix, without granting validity.

    This covers evidence and VERIFY authority only. A later knowledge cut can
    change what is known even before the bound. Catalog and approval horizons
    stay outside this observation.
    """
    if not _valid_cut(reader, cut):
        return TemporalBounds("INCOMPLETE", reason="TEMPORAL_CUT_UNPROVEN")
    if (type(source) not in (ResolveSource, ResolveBoundSource) or type(authority) is not ResolveAuthority
            or not isinstance(source.scope_id, str) or not source.scope_id.strip()
            or source.scope_id != authority.scope_id):
        return TemporalBounds("INCOMPLETE", cut, reason="TEMPORAL_SCOPE_MISMATCH")
    if authority.operation != "VERIFY":
        return TemporalBounds("INCOMPLETE", cut, reason="TEMPORAL_AUTHORITY_OPERATION_UNSUPPORTED")
    base = TemporalBounds("INCOMPLETE", cut, source.scope_id)
    try:
        # Rebuild from this transaction to keep candidate rows and the event
        # prefix together, even when the caller retained an earlier reader.
        snapshot = EvidenceReader(reader.store)
        if cut.recorded_sequence > snapshot.cutoff():
            return replace(base, reason="TEMPORAL_CUT_UNPROVEN")
        base = replace(base, workspace_id=snapshot.history._native_workspace(), session_id=snapshot.history.session_id)
        resolution = Resolution(snapshot, cut.effective_at, cut.recorded_sequence, anchors, historical=True)
        (requirement,) = resolution.run(source).requirements
        selected = requirement.resolution
        verifier = resolution.authority(authority)
        base = replace(base, source_status=selected.status, authority_status=verifier.status,
                       source_version_id=selected.selected_version_id, authority_version_id=verifier.selected_version_id)
        if selected.status != "RESOLVED":
            return replace(base, reason="TEMPORAL_SOURCE_UNRESOLVED")
        if verifier.status != "RESOLVED":
            return replace(base, reason="TEMPORAL_AUTHORITY_UNRESOLVED")
        source_version = resolution.reader.version(selected.selected_version_id)
        grant_version = resolution.reader.version(verifier.selected_version_id)
        source_limits, source_unknown = _boundaries(resolution, source_version, source.scope_id)
        grant_limits, grant_unknown = _boundaries(resolution, grant_version, source.scope_id)
    except (AttributeError, CommandRejected, KeyError, StoreUnavailable, TimeoutError,
            TypeError, ValueError, relate.RelateError):
        return replace(base, reason="TEMPORAL_EVIDENCE_UNPROVEN")

    known, unknown = source_limits + grant_limits, source_unknown + grant_unknown
    end = min((boundary.at for boundary in known), default=None)
    if unknown and (end is None or min(unknown) < end):
        return replace(base, reason="TEMPORAL_CHANGE_UNPROVEN")
    if end is None:
        return replace(base, reason="TEMPORAL_END_UNPROVEN")
    earliest = tuple(sorted(set(boundary for boundary in known if boundary.at == end),
                            key=lambda item: (item.kind, item.reference, item.event_id or "")))
    return replace(base, status="BOUNDED_AT_CUT", recheck_at=end, boundaries=earliest)
