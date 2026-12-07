"""Review publication authority at the recorded act and resolve explicit scope revisions."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json

from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.history import Ref

from .temporal import interval as _read_interval
from .model import AuthorityAnchor, EvidenceEvent, ReviewedEvent, ScopeRevision, ScopeSelection


_EVENT_TARGETS = {
    "PUBLISH_SOURCE": {"SourceVersion", "ScopeRegistry"},
    "REVOKE_SOURCE": {"Source", "SourceVersion", "ScopeRegistry"},
    "REVOKE_AUTHORITY": {"Source", "SourceVersion"},
}


@dataclass(frozen=True)
class AuthorityData:
    actor_id: str
    operations: tuple[str, ...]


def _nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def read_authority_data(raw_content: str) -> AuthorityData:
    """Decode the actor and exact operation identifiers in a structured source."""
    data = json.loads(raw_content)
    if not isinstance(data, dict) or not _nonempty(data.get("actor_id")):
        raise ValueError("Authority data requires an actor ID")
    operations = data.get("operations")
    if not isinstance(operations, list) or not operations or not all(map(_nonempty, operations)):
        raise ValueError("Authority data requires operation IDs")
    if len(set(operations)) != len(operations):
        raise ValueError("Authority data has duplicate operation IDs")
    return AuthorityData(data["actor_id"], tuple(operations))


def _valid_at(version: SourceVersionRecord, at: datetime) -> bool:
    start, end = _read_interval(version)
    return start <= at and (end is None or at < end)


def _grant_data(version: SourceVersionRecord) -> AuthorityData:
    if version.kind != "AUTHORITY":
        raise ValueError("The witness is not an authority version")
    digest = sha256(version.raw_content.encode("utf-8")).hexdigest()
    if digest != version.content_hash:
        raise ValueError("The authority bytes do not match the recorded hash")
    return read_authority_data(version.raw_content)


def _targets_grant(target: Ref, grant: SourceVersionRecord) -> bool:
    return target in (Ref("Source", grant.source_id), Ref("SourceVersion", grant.source_version_id))


def _authority_target(target: Ref, authorities: dict[str, SourceVersionRecord]) -> bool:
    if target.label == "SourceVersion":
        return target.id in authorities
    if target.label == "Source":
        return any(grant.source_id == target.id for grant in authorities.values())
    return False


def _valid_event_shape(event: EvidenceEvent, authorities: dict[str, SourceVersionRecord]) -> str | None:
    if event.target.label not in _EVENT_TARGETS[event.event_type]:
        return "EVENT_TARGET_INVALID"
    if event.event_type == "REVOKE_AUTHORITY":
        if type(event.details.get("invalidate_prior_approvals")) is not bool:
            return "AUTHORITY_REVOCATION_FLAG_INVALID"
        if not _authority_target(event.target, authorities):
            return "AUTHORITY_TARGET_MISSING"
    if event.event_type == "REVOKE_SOURCE" and _authority_target(event.target, authorities):
        return "AUTHORITY_REVOCATION_REQUIRES_EXPLICIT_OPERATION"
    return None


def _supersedes_grant(
    event: EvidenceEvent, version: SourceVersionRecord,
    authorities: dict[str, SourceVersionRecord], at: datetime,
) -> bool:
    if event.event_type != "PUBLISH_SOURCE" or event.target.label != "SourceVersion":
        return False
    replacement = authorities.get(event.target.id)
    if replacement is None or replacement.source_id != version.source_id:
        return False
    predecessor = replacement.supersedes
    if predecessor != version.source_version_id or event.details.get("supersedes_version_id", predecessor) != predecessor:
        return False
    start, end = _read_interval(replacement)
    activation = max(event.effective_at, start)
    return activation <= at and (end is None or activation < end)


def _grant_events(
    grant: SourceVersionRecord, at: datetime, history: list[ReviewedEvent],
    authorities: dict[str, SourceVersionRecord],
) -> tuple[set[str], set[str]]:
    publications: set[str] = set()
    removals: set[str] = set()
    for reviewed in history:
        event = reviewed.event
        if event.effective_at > at or reviewed.verdict == "DENIED":
            continue
        if event.event_type == "PUBLISH_SOURCE" and event.target == Ref("SourceVersion", grant.source_version_id):
            publications.add(reviewed.verdict)
        if event.event_type == "REVOKE_AUTHORITY" and _targets_grant(event.target, grant):
            removals.add(reviewed.verdict)
        if _supersedes_grant(event, grant, authorities, at):
            removals.add(reviewed.verdict)
    return publications, removals


def _grant_availability(
    version: SourceVersionRecord, at: datetime, prior: list[ReviewedEvent],
    authorities: dict[str, SourceVersionRecord], anchors: dict[str, str],
) -> tuple[str, str]:
    pinned = anchors.get(version.source_version_id)
    if pinned is not None and pinned != version.content_hash:
        return "UNKNOWN", "AUTHORITY_ANCHOR_MISMATCH"
    publications, removals = _grant_events(version, at, prior, authorities)
    if "AUTHORIZED" in removals:
        return "DENIED", "AUTHORITY_REVOKED_OR_SUPERSEDED"
    if "UNKNOWN" in removals:
        return "UNKNOWN", "AUTHORITY_REVOCATION_UNKNOWN"
    if pinned is not None or "AUTHORIZED" in publications:
        return "AUTHORIZED", "AUTHORITY_VERIFIED_AT_RECORDING"
    if "UNKNOWN" in publications:
        return "UNKNOWN", "AUTHORITY_PUBLICATION_UNKNOWN"
    return "DENIED", "AUTHORITY_UNPUBLISHED"


def _is_peer(peer: SourceVersionRecord, witness: SourceVersionRecord, scope_id: str | None) -> bool:
    return (
        peer.source_id == witness.source_id
        and peer.source_version_id != witness.source_version_id
        and peer.scope_id in (None, scope_id)
    )


def _peer_status(
    peer: SourceVersionRecord, at: datetime, prior: list[ReviewedEvent],
    authorities: dict[str, SourceVersionRecord], anchors: dict[str, str],
) -> str:
    try:
        status, _ = _grant_availability(peer, at, prior, authorities, anchors)
        if status == "DENIED" or not _valid_at(peer, at):
            return "DENIED"
        _grant_data(peer)
    except (TypeError, ValueError, AttributeError):
        return "UNKNOWN"
    return status


def _peer_uncertainty(
    event: EvidenceEvent, witness: SourceVersionRecord, prior: list[ReviewedEvent],
    authorities: dict[str, SourceVersionRecord], anchors: dict[str, str],
) -> str | None:
    statuses = {
        _peer_status(peer, event.recorded_at, prior, authorities, anchors)
        for peer in authorities.values()
        if _is_peer(peer, witness, event.target_scope)
    }
    if "AUTHORIZED" in statuses:
        return "AUTHORITY_CONFLICT"
    if "UNKNOWN" in statuses:
        return "AUTHORITY_PEER_UNKNOWN"
    return None


def _review_witness(
    event: EvidenceEvent, version: SourceVersionRecord, prior: list[ReviewedEvent],
    authorities: dict[str, SourceVersionRecord], anchors: dict[str, str],
) -> tuple[str, str]:
    data = _grant_data(version)
    if event.actor_id != data.actor_id or event.event_type not in data.operations:
        return "DENIED", "AUTHORITY_ACTOR_OR_OPERATION_MISMATCH"
    if version.scope_id is not None and version.scope_id != event.target_scope:
        return "DENIED", "AUTHORITY_SCOPE_MISMATCH"
    if not _valid_at(version, event.recorded_at):
        return "DENIED", "AUTHORITY_OUTSIDE_VALIDITY"
    status, reason = _grant_availability(version, event.recorded_at, prior, authorities, anchors)
    if status != "AUTHORIZED":
        return status, reason
    uncertainty = _peer_uncertainty(event, version, prior, authorities, anchors)
    if uncertainty is not None:
        return "UNKNOWN", uncertainty
    return status, reason


def _review_event(
    event: EvidenceEvent, prior: list[ReviewedEvent],
    authorities: dict[str, SourceVersionRecord], anchors: dict[str, str],
) -> ReviewedEvent:
    if event.event_type not in _EVENT_TARGETS:
        return ReviewedEvent(event, "DENIED", "UNSUPPORTED_EVENT_OPERATION")
    witness = event.details.get("authority_version_id")
    if not _nonempty(witness):
        return ReviewedEvent(event, "UNKNOWN", "AUTHORITY_REFERENCE_MISSING")
    version = authorities.get(witness)
    if version is None or version.source_version_id != witness:
        return ReviewedEvent(event, "UNKNOWN", "AUTHORITY_VERSION_MISSING", witness)
    try:
        verdict, reason = _review_witness(event, version, prior, authorities, anchors)
    except (TypeError, ValueError, AttributeError):
        return ReviewedEvent(event, "UNKNOWN", "AUTHORITY_EVIDENCE_INVALID", witness)
    if verdict == "AUTHORIZED":
        malformed = _valid_event_shape(event, authorities)
        if malformed is not None:
            return ReviewedEvent(event, "DENIED", malformed, witness)
        return ReviewedEvent(event, verdict, reason, witness, authority_content_hash=version.content_hash)
    return ReviewedEvent(event, verdict, reason, witness)


def review_events(
    events: tuple[EvidenceEvent, ...], authorities: dict[str, SourceVersionRecord],
    anchors: tuple[AuthorityAnchor, ...],
) -> tuple[ReviewedEvent, ...]:
    """Review durable order so an event can use only previously available authority."""
    pins = {anchor.version_id: anchor.content_hash for anchor in anchors}
    identities = {event.event_id for event in events}
    sequences = {event.recorded_sequence for event in events}
    if len(pins) != len(anchors):
        raise ValueError("Repeated authority anchor")
    if len(identities) != len(events) or len(sequences) != len(events):
        raise ValueError("Repeated event identity or sequence")
    reviewed: list[ReviewedEvent] = []
    for event in sorted(events, key=lambda entry: entry.recorded_sequence):
        reviewed.append(_review_event(event, reviewed, authorities, pins))
    return tuple(reviewed)


def _scope_target(event: EvidenceEvent) -> str | None:
    if event.target.label == "ScopeRegistry":
        return event.target.id
    if event.event_type == "PUBLISH_SOURCE" and event.target.label == "SourceVersion":
        scope_id = event.details.get("scope_revision_id")
        return scope_id if _nonempty(scope_id) else None
    return None


@dataclass(frozen=True)
class _ScopeEvent:
    reviewed: ReviewedEvent
    revision_id: str
    replaces: str | None


def _applicable_scope_events(
    scope_id: str, revisions: dict[str, ScopeRevision], events: tuple[ReviewedEvent, ...], at: datetime,
) -> tuple[_ScopeEvent, ...]:
    applicable = []
    for reviewed in sorted(events, key=lambda entry: entry.event.recorded_sequence):
        event = reviewed.event
        if event.effective_at > at or event.event_type not in {"PUBLISH_SOURCE", "REVOKE_SOURCE"}:
            continue
        identity = _scope_target(event)
        if identity is None or event.target_scope not in (None, scope_id):
            continue
        if identity in revisions or event.target_scope == scope_id:
            applicable.append(_ScopeEvent(reviewed, identity, event.details.get("supersedes_scope_revision_id")))
    return tuple(applicable)


def _scope_precedence(
    events: tuple[_ScopeEvent, ...], revisions: dict[str, ScopeRevision],
) -> tuple[dict[str, str | None], set[str]]:
    published: dict[str, str | None] = {}
    revoked: set[str] = set()
    for item in events:
        if item.reviewed.verdict != "AUTHORIZED":
            continue
        if item.revision_id not in revisions:
            raise ValueError("Missing scope registry revision")
        if item.reviewed.event.event_type == "REVOKE_SOURCE":
            revoked.add(item.revision_id)
            continue
        _check_scope_publication(item, published)
        published[item.revision_id] = item.replaces
    return published, revoked


def _check_scope_publication(item: _ScopeEvent, published: dict[str, str | None]) -> None:
    if item.replaces is not None:
        if item.replaces == item.revision_id or item.replaces not in published:
            raise ValueError("Invalid prior scope revision")
    if item.revision_id in published and item.replaces != published[item.revision_id]:
        raise ValueError("Scope publication changed the declared precedence")


def _scope_outcome(
    events: tuple[_ScopeEvent, ...], revisions: dict[str, ScopeRevision],
) -> tuple[str, ScopeRevision | None, tuple[str, ...]]:
    if any(item.reviewed.verdict == "UNKNOWN" for item in events):
        return "UNKNOWN", None, ("SCOPE_AUTHORITY_UNKNOWN",)
    try:
        published, revoked = _scope_precedence(events, revisions)
    except (TypeError, ValueError):
        return "UNKNOWN", None, ("SCOPE_PRECEDENCE_OR_EVIDENCE_INVALID",)
    replaced = {prior for prior in published.values() if prior is not None}
    remaining = published.keys() - (revoked | replaced)
    if len(remaining) > 1:
        return "CONFLICT", None, ("SCOPE_CONFLICT",)
    if remaining:
        return "RESOLVED", revisions[next(iter(remaining))], ()
    if events and not published and all(item.reviewed.verdict == "DENIED" for item in events):
        return "UNAUTHORIZED", None, ("SCOPE_PUBLICATION_UNAUTHORIZED",)
    return "MISSING", None, ("SCOPE_REGISTRY_MISSING",)


def select_scope(
    scope_id: str, revisions: tuple[ScopeRevision, ...], events: tuple[ReviewedEvent, ...], at: datetime,
) -> ScopeSelection:
    """Resolve the applicable revision without inventing precedence between revisions."""
    matching = tuple(revision for revision in revisions if revision.scope_id == scope_id)
    by_id = {revision.scope_revision_id: revision for revision in matching}
    if len(by_id) != len(matching):
        return ScopeSelection("UNKNOWN", reasons=("SCOPE_REGISTRY_DUPLICATE",))
    applicable = _applicable_scope_events(scope_id, by_id, events, at)
    status, selected, reasons = _scope_outcome(applicable, by_id)
    ids = tuple(item.reviewed.event.event_id for item in applicable)
    return ScopeSelection(status, selected, ids, reasons)
