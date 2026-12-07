"""Deterministic source selection from the graph and a reviewed event prefix."""

from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime

from proofgate_graph.commands import BoundSourceVersionRecord, SourceVersionRecord
from proofgate_graph.source_binding import RevisionBinding, _revision as _validate_revision

from .pg35_admissions import OwnerEvidenceAdmissions
from .temporal import interval as _interval
from .model import BoundSourceResolution, Exclusion, ObservedBinding, ReviewedEvent, SourceResolution


_PUBLISH = "PUBLISH_SOURCE"
_REVOKE = "REVOKE_SOURCE"
_AUTHORITY_REVOCATION = "REVOKE_AUTHORITY"
_Events = tuple[ReviewedEvent, ...]
_EventIndex = dict[tuple[str, str, str], _Events]
_UNKNOWN_REASONS = {"CHANGE_UNVERIFIED", "INVALID_VERSION"}
_BINDING_UNKNOWNS = ("EVIDENCE_ORIGIN_UNVERIFIED", "EVIDENCE_BINDING_MISSING", "EVIDENCE_BINDING_REQUIRED")
_BINDING_DRIFT = "DRIFT_BINDING_MISMATCH"


@dataclass(frozen=True)
class _Assessment:
    version: SourceVersionRecord
    reason: str | None = None
    events: _Events = ()
    precedence_events: _Events = ()


def select_source(
    source_id: str, scope_id: str | None, kind: str,
    versions: tuple[SourceVersionRecord, ...], events: _Events, at: datetime,
    *, pinned_version_id: str | None = None, required_binding: RevisionBinding | None = None,
    owner_admissions: OwnerEvidenceAdmissions | None = None, cutoff: int | None = None,
) -> SourceResolution:
    """Resolve one logical source using the graph, time, and cutoff reviewed by the caller."""
    if required_binding is not None:
        _validate_revision(required_binding)
    index = _event_index(events)
    versions = tuple(sorted(
        (version for version in versions if version.source_id == source_id),
        key=lambda version: version.source_version_id,
    ))
    if len({version.source_version_id for version in versions}) != len(versions):
        return SourceResolution(source_id, "UNKNOWN", reasons=("INVALID_VERSION",))
    assessed = tuple(_assess(version, scope_id, kind, index, at) for version in versions)
    reviewed = _apply_precedence(assessed, pinned_version_id, bound_pin=required_binding is not None)
    eligible = tuple(_check_binding(item, required_binding, owner_admissions, at, cutoff) for item in reviewed)
    if required_binding is None:
        return _result(source_id, eligible)
    return _result(source_id, eligible, required_binding=required_binding, observed=_observed_bindings(reviewed))


def _event_index(events: _Events) -> _EventIndex:
    grouped = defaultdict(list)
    for reviewed in events:
        event = reviewed.event
        grouped[event.event_type, event.target.label, event.target.id].append(reviewed)
    return {key: tuple(items) for key, items in grouped.items()}


def _assess(
    version: SourceVersionRecord, scope_id: str | None, kind: str, events: _EventIndex, at: datetime,
) -> _Assessment:
    if version.scope_id not in (None, scope_id):
        return _Assessment(version, "OUT_OF_SCOPE")
    if version.kind != kind:
        return _Assessment(version, "WRONG_KIND")

    try:
        start, end = _interval(version)
    except ValueError:
        return _Assessment(version, "INVALID_VERSION")

    publications = events.get((_PUBLISH, "SourceVersion", version.source_version_id), ())
    if start > at:
        return _Assessment(version, "NOT_YET_VALID", publications)

    reason, authorized = _check_publications(publications, version, at)
    if reason is not None:
        return _Assessment(version, reason, publications)

    revoked = _revocations(version, events, at)
    reason = _current_reason(revoked, end, at)
    precedence = authorized if end is None else tuple(
        reviewed for reviewed in authorized if reviewed.event.effective_at < end
    )
    return _Assessment(version, reason, (*publications, *revoked), precedence)


def _check_publications(
    publications: _Events, version: SourceVersionRecord, at: datetime,
) -> tuple[str | None, _Events]:
    if not publications:
        return "UNPUBLISHED", ()
    effective = _effective(publications, at)
    if not effective:
        return "PUBLICATION_NOT_EFFECTIVE", ()
    if any(_is_unverified(reviewed) for reviewed in effective):
        return "CHANGE_UNVERIFIED", ()
    authorized = tuple(reviewed for reviewed in effective if reviewed.verdict == "AUTHORIZED")
    if not authorized:
        return "PUBLICATION_UNAUTHORIZED", ()
    if any(not _supersession_agrees(reviewed, version) for reviewed in authorized):
        return "CHANGE_UNVERIFIED", ()
    return None, authorized


def _supersession_agrees(reviewed: ReviewedEvent, version: SourceVersionRecord) -> bool:
    details = reviewed.event.details
    return details.get("supersedes_version_id", version.supersedes) == version.supersedes


def _revocations(version: SourceVersionRecord, events: _EventIndex, at: datetime) -> _Events:
    kinds = (_REVOKE, _AUTHORITY_REVOCATION) if version.kind == "AUTHORITY" else (_REVOKE,)
    targets = (("SourceVersion", version.source_version_id), ("Source", version.source_id))
    revocations = tuple(
        reviewed for kind in kinds for label, identifier in targets
        for reviewed in events.get((kind, label, identifier), ())
    )
    return _effective(revocations, at)


def _effective(events: _Events, at: datetime) -> _Events:
    return tuple(reviewed for reviewed in events if reviewed.event.effective_at <= at)


def _is_unverified(reviewed: ReviewedEvent) -> bool:
    return reviewed.verdict not in {"AUTHORIZED", "DENIED"}


def _current_reason(revocations: _Events, end: datetime | None, at: datetime) -> str | None:
    if any(reviewed.verdict == "AUTHORIZED" for reviewed in revocations):
        return "SOURCE_REVOKED"
    if any(_is_unverified(reviewed) for reviewed in revocations):
        return "CHANGE_UNVERIFIED"
    if end is not None and end <= at:
        return "SOURCE_EXPIRED"
    return None


def _apply_precedence(
    assessed: tuple[_Assessment, ...], pinned: str | None, *, bound_pin: bool,
) -> tuple[_Assessment, ...]:
    if bound_pin and pinned is not None:
        return _apply_bound_pin(assessed, pinned)
    superseded = defaultdict(list)
    for item in assessed:
        if item.version.supersedes is not None:
            superseded[item.version.supersedes].extend(item.precedence_events)
    return tuple(_apply_selector(item, pinned, superseded) for item in assessed)


def _apply_bound_pin(assessed, pinned):
    selected = next((item for item in assessed if item.version.source_version_id == pinned), None)
    if selected is not None and selected.reason is None and isinstance(selected.version, BoundSourceVersionRecord):
        revision = selected.version.evidence_binding.revision
        corrections = tuple(
            item for item in assessed
            if item.version.supersedes == pinned and isinstance(item.version, BoundSourceVersionRecord)
            and item.version.evidence_binding.revision == revision
        )
        authorized = tuple(event for item in corrections for event in item.precedence_events)
        if authorized:
            selected = replace(selected, reason="SUPERSEDED", events=(*selected.events, *authorized))
        else:
            uncertain = tuple(event for item in corrections if item.reason == "CHANGE_UNVERIFIED"
                              for event in item.events)
            if uncertain:
                selected = replace(selected, reason="CHANGE_UNVERIFIED", events=(*selected.events, *uncertain))
    return tuple(selected if item.version.source_version_id == pinned else replace(item, reason="NOT_PINNED_VERSION")
                 for item in assessed)


def _apply_selector(item: _Assessment, pinned: str | None, superseded) -> _Assessment:
    version_id = item.version.source_version_id
    if item.reason in _UNKNOWN_REASONS:
        return item
    if pinned is not None and pinned != version_id:
        return replace(item, reason="NOT_PINNED_VERSION")
    overriding = superseded.get(version_id)
    if overriding and item.reason is None:
        return replace(item, reason="SUPERSEDED", events=(*item.events, *overriding))
    return item


def _binding_reason(item, required, owner_admissions, at, cutoff):
    version = item.version
    if not isinstance(version, BoundSourceVersionRecord):
        return "EVIDENCE_BINDING_MISSING" if required is not None else None
    if required is None:
        return "EVIDENCE_BINDING_REQUIRED"
    binding = version.evidence_binding
    if binding.origin.method != "fictional_fixture":
        if type(owner_admissions) is not OwnerEvidenceAdmissions or owner_admissions.verify(
            version, item.precedence_events, at=at, cutoff=cutoff,
        ) is None:
            return "EVIDENCE_ORIGIN_UNVERIFIED"
    if binding.revision != required:
        return _BINDING_DRIFT
    return None


def _check_binding(item, required, owner_admissions, at, cutoff):
    if item.reason is not None:
        return item
    reason = _binding_reason(item, required, owner_admissions, at, cutoff)
    return item if reason is None else replace(item, reason=reason)


def _observed_bindings(assessed):
    for item in assessed:
        version = item.version
        if item.reason is None and isinstance(version, BoundSourceVersionRecord):
            binding = version.evidence_binding
            yield ObservedBinding(version.source_version_id, binding.revision, binding.origin.method,
                                  version.content_hash, version.valid_from, version.valid_to)


def _result(source_id: str, assessed: tuple[_Assessment, ...], *, required_binding=None, observed=()) -> SourceResolution:
    candidates = tuple(item.version.source_version_id for item in assessed if item.reason is None)
    reasons = {item.reason for item in assessed if item.reason is not None}
    observed = tuple(observed)
    # A content match alone cannot supply missing precedence between co-active sources.
    count = len(observed) if len(observed) > 1 else len(candidates)
    status, reason = _outcome(reasons, count)
    if status == "CONFLICT" and observed:
        candidates = tuple(item.version_id for item in observed)
    events = tuple(event for item in assessed for event in item.events)
    exclusions = tuple(
        Exclusion(item.version.source_version_id, item.reason, _event_ids(item.events))
        for item in assessed if item.reason is not None
    )
    details = dict(
        source_id=source_id, status=status, selected_version_id=candidates[0] if status == "RESOLVED" else None,
        candidate_ids=candidates, exclusions=exclusions, event_ids=_event_ids(events),
        authority_version_ids=tuple(sorted({
            event.authority_version_id for event in events if event.authority_version_id is not None
        })),
        reasons=(reason,) if reason is not None else (),
    )
    if required_binding is None:
        return SourceResolution(**details)
    return BoundSourceResolution(**details, required_binding=required_binding, observed_bindings=observed)


def _event_ids(events: _Events) -> tuple[str, ...]:
    return tuple(sorted({reviewed.event.event_id for reviewed in events}))


def _outcome(reasons: set[str], candidate_count: int) -> tuple[str, str | None]:
    if reasons & _UNKNOWN_REASONS:
        return "UNKNOWN", "COVERAGE_INCOMPLETE"
    for reason in _BINDING_UNKNOWNS:
        if reason in reasons:
            return "UNKNOWN", reason
    if candidate_count > 1:
        return "CONFLICT", "SOURCE_CONFLICT"
    if candidate_count == 1:
        return "RESOLVED", None
    rejected = (
        (_BINDING_DRIFT, "MISSING"), ("SOURCE_REVOKED", "REVOKED"), ("SOURCE_EXPIRED", "EXPIRED"),
        ("PUBLICATION_UNAUTHORIZED", "UNAUTHORIZED"),
    )
    for reason, status in rejected:
        if reason in reasons:
            return status, reason
    return "MISSING", "EVIDENCE_MISSING"
