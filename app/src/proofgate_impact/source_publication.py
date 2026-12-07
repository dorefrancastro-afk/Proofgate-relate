"""Classify supported source publications from an owner snapshot."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from typing import Literal

from proofgate_evidence.integrity import EvidenceError, decode_json, identifier, reject_sensitive, sha256
from proofgate_graph.commands import BoundSourceVersionRecord, SourceVersionRecord
from proofgate_graph.context import _number
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex
from proofgate_resolution.model import EvidenceEvent, ReviewedEvent
from proofgate_resolution.temporal import interval
from proofgate_resolution.work_unit import WorkCut


_PROVENANCE_SCHEMA = "proofgate.impact.v2.publication-provenance.1"
_MAX_PROVENANCE_BYTES = 4096

@dataclass(frozen=True)
class SourcePublicationSnapshot:
    """Inputs selected in one owner read snapshot, never from an action payload."""

    workspace_id: str
    session_id: str
    scope_id: str
    change_id: str
    cut: WorkCut
    event: ReviewedEvent | None
    version: SourceVersionRecord | None
    predecessor: SourceVersionRecord | None = None


@dataclass(frozen=True)
class DocumentarySourceVersion:
    source_id: str
    version_id: str
    content_sha256: str
    document_id: str
    reviewed_document_sha256: str
    valid_from: datetime
    valid_to: datetime | None


@dataclass(frozen=True)
class PolicySourceVersion:
    source_id: str
    version_id: str
    content_sha256: str
    valid_from: datetime
    valid_to: datetime | None


@dataclass(frozen=True)
class SourcePublicationFacts:
    workspace_id: str
    session_id: str
    scope_id: str
    change_id: str
    cut: WorkCut
    event_effective_at: datetime
    event_recorded_at: datetime
    event_recorded_sequence: int
    version: DocumentarySourceVersion | PolicySourceVersion
    predecessor: DocumentarySourceVersion | PolicySourceVersion | None


@dataclass(frozen=True)
class SourcePublicationClassification:
    status: Literal["CLASSIFIED", "UNKNOWN"]
    facts: SourcePublicationFacts | None = None
    reason: str | None = None


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _utc(instant):
    return type(instant) is datetime and instant.tzinfo is timezone.utc


def _coordinates(snapshot):
    _require(type(snapshot) is SourcePublicationSnapshot, "INVALID_PUBLICATION_SNAPSHOT")
    _require(all(identifier(item) for item in (
        snapshot.workspace_id, snapshot.session_id, snapshot.scope_id, snapshot.change_id,
    )), "INVALID_PUBLICATION_CONTEXT")
    _require(type(snapshot.cut) is WorkCut and _utc(snapshot.cut.effective_at), "INVALID_PUBLICATION_CUT")
    try:
        _number(snapshot.cut.recorded_sequence, minimum=0)
    except ValueError:
        raise ValueError("INVALID_PUBLICATION_CUT") from None


def _event(snapshot):
    reviewed = snapshot.event
    _require(reviewed is not None, "PUBLICATION_EVENT_MISSING")
    _require(type(reviewed) is ReviewedEvent and type(reviewed.event) is EvidenceEvent,
             "INVALID_PUBLICATION_EVENT")
    event = reviewed.event
    _require(event.event_id == snapshot.change_id and event.event_type == "PUBLISH_SOURCE"
             and type(event.target) is Ref and event.target.label == "SourceVersion"
             and identifier(event.actor_id),
             "PUBLICATION_EVENT_MISMATCH")
    _require(event.target_scope == snapshot.scope_id, "PUBLICATION_SCOPE_MISMATCH")
    _require(type(event.details) is dict, "INVALID_PUBLICATION_DETAILS")
    _require(not {"scope_revision_id", "supersedes_scope_revision_id"} & event.details.keys(),
             "COMBINED_PUBLICATION_UNSUPPORTED")
    _require(reviewed.verdict == "AUTHORIZED" and identifier(reviewed.authority_version_id)
             and reviewed.authority_version_id == event.details.get("authority_version_id"),
             "PUBLICATION_AUTHORITY_UNCONFIRMED")
    _require(_utc(event.effective_at) and _utc(event.recorded_at), "INVALID_PUBLICATION_CLOCK")
    try:
        _number(event.recorded_sequence)
    except ValueError:
        raise ValueError("INVALID_PUBLICATION_SEQUENCE") from None
    _require(event.recorded_sequence == snapshot.cut.recorded_sequence, "PUBLICATION_CUT_NOT_CURRENT")
    _require(max(event.effective_at, event.recorded_at) <= snapshot.cut.effective_at,
             "PUBLICATION_NOT_EFFECTIVE_AT_CUT")
    return event


def _source_version(record, snapshot):
    _require(type(record) is not BoundSourceVersionRecord, "BOUND_SOURCE_ADMISSION_REQUIRED")
    _require(type(record) is SourceVersionRecord and record.kind in ("DOCUMENT_REVIEW", "POLICY")
             and record.origin == "fictional_fixture", "SOURCE_PUBLICATION_VARIANT_UNSUPPORTED")
    _require((record.session_id, record.scope_id) == (snapshot.session_id, snapshot.scope_id),
             "PUBLICATION_SOURCE_CONTEXT_MISMATCH")
    _require(all(identifier(item) for item in (record.source_id, record.source_version_id))
             and type(record.raw_content) is str, "INVALID_PUBLICATION_SOURCE")
    try:
        _hex(record.content_hash, 64)
        raw = record.raw_content.encode("utf-8")
    except ValueError:
        raise ValueError("INVALID_PUBLICATION_SOURCE") from None
    _require(sha256(raw) == record.content_hash, "SOURCE_CONTENT_HASH_MISMATCH")
    try:
        start, end = interval(record)
    except ValueError:
        raise ValueError("INVALID_PUBLICATION_VALIDITY") from None
    pin = (record.source_id, record.source_version_id, record.content_hash)
    if record.kind == "POLICY":
        # The selected pack still validates policy fields when evaluating it.
        # Publication binds the unbound, scope-local source to its exact bytes.
        try:
            body = decode_json(raw)
            _require(type(body) is dict and body.get("scope_id") == snapshot.scope_id,
                     "INVALID_SCOPE_POLICY")
        except (EvidenceError, ValueError):
            raise ValueError("INVALID_SCOPE_POLICY") from None
        return PolicySourceVersion(*pin, start, end)
    try:
        body = decode_json(raw)
        _require(type(body) is dict and body.keys() == {"document_id", "reviewed_digest"}
                 and identifier(body["document_id"]), "INVALID_DOCUMENT_REVIEW")
        _hex(body["reviewed_digest"], 64)
    except (EvidenceError, ValueError):
        raise ValueError("INVALID_DOCUMENT_REVIEW") from None
    return DocumentarySourceVersion(*pin, body["document_id"], body["reviewed_digest"], start, end)


def _predecessor(snapshot, event, version):
    previous_id = snapshot.version.supersedes
    _require(event.details.get("supersedes_version_id") == previous_id, "PUBLICATION_PREDECESSOR_MISMATCH")
    if previous_id is None:
        _require(snapshot.predecessor is None, "PUBLICATION_PREDECESSOR_MISMATCH")
        return None
    _require(identifier(previous_id) and previous_id != version.version_id, "INVALID_PUBLICATION_PREDECESSOR")
    _require(snapshot.predecessor is not None, "PUBLICATION_PREDECESSOR_MISSING")
    previous = _source_version(snapshot.predecessor, snapshot)
    _require(type(previous) is type(version) and (previous.source_id, previous.version_id)
             == (version.source_id, previous_id), "PUBLICATION_PREDECESSOR_MISMATCH")
    if isinstance(version, DocumentarySourceVersion):
        _require(previous.document_id == version.document_id, "PUBLICATION_PREDECESSOR_MISMATCH")
    return previous


def classify_source_publication(snapshot: SourcePublicationSnapshot) -> SourcePublicationClassification:
    """Describe exact C05 publication inputs for a later analysis.

    The caller obtains the event, topology, review and versions from the same
    owner-bound snapshot. A matching description confers no authority and
    does not resolve current evidence, coverage, routes or any action.
    """
    try:
        _coordinates(snapshot)
        event = _event(snapshot)
        _require(snapshot.version is not None, "PUBLICATION_VERSION_MISSING")
        version = _source_version(snapshot.version, snapshot)
        _require(event.target == Ref("SourceVersion", version.version_id), "PUBLICATION_TARGET_MISMATCH")
        _require(event.effective_at == max(event.recorded_at, version.valid_from), "PUBLICATION_WINDOW_MISMATCH")
        _require(version.valid_to is None or snapshot.cut.effective_at < version.valid_to,
                 "PUBLICATION_OUTSIDE_VALIDITY")
        previous = _predecessor(snapshot, event, version)
        if isinstance(version, PolicySourceVersion):
            _require(previous is not None, "PUBLICATION_POLICY_PREDECESSOR_REQUIRED")
    except ValueError as error:
        return SourcePublicationClassification("UNKNOWN", reason=str(error))
    return SourcePublicationClassification("CLASSIFIED", SourcePublicationFacts(
        snapshot.workspace_id, snapshot.session_id, snapshot.scope_id, snapshot.change_id, snapshot.cut,
        event.effective_at, event.recorded_at, event.recorded_sequence, version, previous,
    ))


@dataclass(frozen=True)
class PublicationImpactProvenance:
    """Canonical publication metadata for a future v2 impact record."""

    canonical_bytes: bytes
    sha256: str


def _utc_stamp(instant):
    return instant.isoformat().replace("+00:00", "Z")


def _version_pin(version):
    return {"version_id": version.version_id, "content_sha256": version.content_sha256}


def prepare_publication_impact_provenance(snapshot: SourcePublicationSnapshot) -> PublicationImpactProvenance:
    """Encode the publication part of an already corroborated owner observation."""
    classified = classify_source_publication(snapshot)
    facts = classified.facts
    if facts is None:
        raise EvidenceError(classified.reason or "PUBLICATION_UNPROVEN")
    event = snapshot.event.event
    predecessor = None if facts.predecessor is None else _version_pin(facts.predecessor)
    envelope = {
        "schema_version": _PROVENANCE_SCHEMA,
        "origin": ("FICTIONAL_POLICY_PUBLICATION" if isinstance(facts.version, PolicySourceVersion)
                   else "FICTIONAL_DOCUMENTARY_PUBLICATION"),
        "context": {"workspace_id": facts.workspace_id, "session_id": facts.session_id, "scope_id": facts.scope_id},
        "cut": {"effective_at": _utc_stamp(facts.cut.effective_at), "recorded_sequence": facts.cut.recorded_sequence},
        "change": {
            "id": facts.change_id, "kind": event.event_type, "target_relation": "TARGETS",
            "target": {"label": event.target.label, "id": event.target.id},
            "publisher_id": event.actor_id, "publisher_authority_version_id": snapshot.event.authority_version_id,
            "effective_at": _utc_stamp(facts.event_effective_at),
            "recorded_at": _utc_stamp(facts.event_recorded_at), "recorded_sequence": facts.event_recorded_sequence,
        },
        "source": {"source_id": facts.version.source_id, "published": _version_pin(facts.version),
                   "predecessor": predecessor},
    }
    raw = json.dumps(envelope, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(raw) > _MAX_PROVENANCE_BYTES:
        raise EvidenceError("IMPACT_PROVENANCE_SIZE")
    reject_sensitive(raw)
    return PublicationImpactProvenance(raw, sha256(raw))


def verify_publication_impact_provenance(
    raw: bytes, *, expected_sha256: str, snapshot: SourcePublicationSnapshot,
) -> PublicationImpactProvenance:
    """Check exact detached bytes against a retained pin and a corroborated snapshot.

    The caller supplies the pin and the independently read snapshot. This codec
    has no authority, persistence or impact coverage semantics.
    """
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_PROVENANCE_BYTES:
        raise EvidenceError("IMPACT_PROVENANCE_SIZE")
    try:
        _hex(expected_sha256, 64)
    except ValueError as error:
        raise EvidenceError("IMPACT_PROVENANCE_DIGEST_MISMATCH") from error
    if sha256(raw) != expected_sha256:
        raise EvidenceError("IMPACT_PROVENANCE_DIGEST_MISMATCH")
    corroborated = prepare_publication_impact_provenance(snapshot)
    if raw != corroborated.canonical_bytes:
        raise EvidenceError("IMPACT_PROVENANCE_SNAPSHOT_MISMATCH")
    return corroborated
