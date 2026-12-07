"""Private correlation of owner-admitted reset and historical review values.

The owner supplies current, role-checked authority observations from its own
transaction. These value checks cannot establish their provenance or turn a
TrustedContext, archived grant or digest into authority.
"""

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Literal

from proofgate_evidence.integrity import EvidenceError, decode_json, export_identifier, identifier
from proofgate_evidence.v2_dossier import HistoricalDossierPins
from proofgate_evidence.v2_history import HistoricalVerifySelection, _validate_selection
from proofgate_evidence.v2_manifest import HistoricalMetadataManifest, verify_historical_manifest
from proofgate_graph.validation import utc_time
from proofgate_resolution.model import ResolveAuthority, SourceResolution
from proofgate_resolution.work_unit import WorkCut

from .api_protocol import TrustedContext
from .commands import CommandEnvelope, CommandRejected, ResetScenario
from .coordinator import SessionInfo
from .session_read import _ActiveSessionRead


@dataclass(frozen=True)
class _ScopedAuthorityObservation:
    command: ResolveAuthority
    result: SourceResolution


@dataclass(frozen=True)
class _OwnerAuthorityObservation:
    context: TrustedContext
    cut: WorkCut
    role: Literal["operator", "reviewer"]
    grants: tuple[_ScopedAuthorityObservation, ...]
    active_read: _ActiveSessionRead | None = None


@dataclass(frozen=True)
class _ResetIntentObservation:
    request_id: str
    authority: _OwnerAuthorityObservation


@dataclass(frozen=True)
class _HistoricalReviewObservation:
    authority: _OwnerAuthorityObservation
    selection: HistoricalVerifySelection
    pins: HistoricalDossierPins


@dataclass(frozen=True)
class _HistoricalVerifySummary:
    historical_session_id: str
    scope_id: str
    decision_id: str
    status: str
    effective_at: str
    knowledge_cutoff_sequence: int
    header_sha256: str


def _require(condition):
    if not condition:
        raise CommandRejected("UNAUTHORIZED")


def _valid_cut(cut):
    return (type(cut) is WorkCut and type(cut.effective_at) is datetime
            and cut.effective_at.tzinfo is timezone.utc
            and type(cut.recorded_sequence) is int and 0 <= cut.recorded_sequence < 2**63)


def _match_current_authority(context, active, cut, observation, sources, scopes, *, operation, role):
    _require(type(context) is TrustedContext and type(active) is SessionInfo
             and export_identifier(active.workspace_id) and export_identifier(active.session_id)
             and active.durability == "full"
             and (context.workspace_id, context.session_id) == (active.workspace_id, active.session_id)
             and context.operation == operation and identifier(context.principal_id)
             and type(context.scopes) is frozenset and all(map(identifier, context.scopes))
             and type(scopes) is frozenset and bool(scopes) and scopes <= context.scopes
             and _valid_cut(cut) and isinstance(sources, Mapping))
    _require(type(observation) is _OwnerAuthorityObservation and observation.role == role
             and type(observation.context) is TrustedContext and observation.context == context
             and _valid_cut(observation.cut) and observation.cut == cut
             and type(observation.grants) is tuple and len(observation.grants) == len(scopes))
    missing = set(scopes)
    for grant in observation.grants:
        _require(type(grant) is _ScopedAuthorityObservation and type(grant.command) is ResolveAuthority
                 and type(grant.result) is SourceResolution)
        subject, result = grant.command, grant.result
        _require(identifier(subject.scope_id) and subject.scope_id in missing)
        source = sources.get((context.principal_id, subject.scope_id))
        _require(identifier(source)
                 and subject == ResolveAuthority(source, context.principal_id, operation, subject.scope_id)
                 and result.source_id == source and result.status == "RESOLVED"
                 and identifier(result.selected_version_id)
                 and result.candidate_ids == (result.selected_version_id,)
                 and type(result.authority_version_ids) is tuple and all(map(identifier, result.authority_version_ids)))
        missing.remove(subject.scope_id)


def _validate_reset_intent(envelope, *, context, active, cut, scope_universe, authority_sources, witness) -> None:
    """Check the exact already-admitted intent. Returns no token or command."""
    _require(type(envelope) is CommandEnvelope and type(envelope.payload) is ResetScenario
             and identifier(envelope.request_id) and type(witness) is _ResetIntentObservation
             and envelope.request_id == witness.request_id and type(context) is TrustedContext
             and envelope.session_id == context.session_id and context.scopes == scope_universe)
    _match_current_authority(context, active, cut, witness.authority, authority_sources, scope_universe,
                             operation="RESET_SCENARIO", role="operator")


def _has_publication_witnesses(result: SourceResolution) -> bool:
    # The native resolver reports canonical event and authority references for
    # a published grant. A RESOLVED label alone is insufficient for review.
    return result.reasons == () and all(
        type(refs) is tuple and bool(refs) and all(map(identifier, refs))
        and refs == tuple(sorted(set(refs)))
        for refs in (result.event_ids, result.authority_version_ids)
    )


def _project_historical_verify(*, header, context, active, active_read, cut, authority_sources, witness) -> _HistoricalVerifySummary:
    """Project exact archived VERIFY metadata after a separate current review admission."""
    _require(type(witness) is _HistoricalReviewObservation and type(header) is HistoricalMetadataManifest
             and type(witness.selection) is HistoricalVerifySelection and type(witness.pins) is HistoricalDossierPins)
    selected, pins = witness.selection, witness.pins
    _require(identifier(selected.scope_id))
    _match_current_authority(context, active, cut, witness.authority, authority_sources,
                             frozenset({selected.scope_id}), operation="EXPORT", role="reviewer")
    _require(type(active_read) is _ActiveSessionRead and active_read.matches_session(active)
             and type(witness.authority.active_read) is _ActiveSessionRead
             and witness.authority.active_read == active_read)
    (grant,) = witness.authority.grants
    _require(cut.recorded_sequence > 0 and _has_publication_witnesses(grant.result))
    _require(pins.workspace_id == active.workspace_id and export_identifier(pins.session_id)
             and pins.session_id != active.session_id and pins.scope_id == selected.scope_id)
    try:
        _validate_selection(selected)
        verified = verify_historical_manifest(
            header.canonical_bytes, expected_sha256=pins.header_sha256, workspace_id=pins.workspace_id,
            session_id=pins.session_id, scope_id=pins.scope_id, runtime_pins=pins.runtime,
        )
        record = decode_json(verified.canonical_bytes)["decision"]
    except (EvidenceError, ValueError, TypeError, KeyError):
        raise CommandRejected("UNAUTHORIZED") from None
    _require(verified == header and record["coverage_status"] == "COMPLETE"
             and all(record[name] == value for name, value in asdict(selected).items())
             and utc_time(record["effective_at"]) <= cut.effective_at)
    # The archive's sequence belongs to a different session and cannot be
    # compared with the active session's sequence.
    return _HistoricalVerifySummary(pins.session_id, selected.scope_id, selected.decision_id, record["status"],
                                    record["effective_at"], record["knowledge_cutoff_sequence"], verified.sha256)
