"""Observe a catalogue transition from the owner's native knowledge cut."""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
from typing import Literal

from relate import Error as RelateError

from proofgate.commands import CommandRejected
from proofgate.storage import StoreUnavailable
from proofgate_graph.context import _text
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedCatalog
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

from .catalog import _PUBLISH, _active, _event_identity, _events, _pack_reference, _stored_pack
from .manifest import validate_publication


_READ_ERRORS = (AttributeError, KeyError, RelateError, StoreUnavailable, TimeoutError, TypeError, ValueError)


@dataclass(frozen=True)
class CatalogActivation:
    version: int
    digest: str
    event_ref: Ref
    recorded_at: datetime
    effective_at: datetime
    recorded_sequence: int
    actor_id: str
    authority_source_id: str
    authority_version_ids: tuple[str, ...]


@dataclass(frozen=True)
class CatalogTimingAtCut:
    status: Literal["BOUNDED_AT_CUT", "INCOMPLETE"]
    cut: WorkCut | None = None
    workspace_id: str | None = None
    session_id: str | None = None
    scope_id: str | None = None
    pack_id: str | None = None
    current: CatalogActivation | None = None
    next_activation: CatalogActivation | None = None
    reason: str | None = None
    reuse_evidence: Literal["INCOMPLETE"] = "INCOMPLETE"


def _valid_cut(catalog, cut):
    return (type(catalog) is VersionedCatalog and catalog._store._in_transaction
            and type(cut) is WorkCut and type(cut.effective_at) is datetime
            and cut.effective_at.tzinfo == timezone.utc
            and type(cut.recorded_sequence) is int and 0 <= cut.recorded_sequence < 2**63)


def _links_agree(catalog, pack_id, scope_id, cutoff, stream):
    # Read the opposite side of TARGETS independently. A malformed event
    # might disappear from the publication query because of its scope or type.
    links = catalog._execute(
        "MATCH (p:DomainPackVersion {workspace_id:$workspace,session_id:$session,logical_id:$pack})"
        "<-[:TARGETS]-(e:ChangeEvent) "
        "WHERE e.recorded_sequence IS NULL OR e.recorded_sequence <= $cutoff "
        "RETURN properties(e) AS event, p.version_id AS target_id, p.version AS target_version",
        pack=pack_id, cutoff=cutoff,
    )
    workspace, session = catalog._context["workspace"], catalog._context["session"]
    arrived = []
    for link in links:
        row = link["event"]
        sequence = row["recorded_sequence"]
        row_scope = _text(row["scope_id"])
        target = _pack_reference(pack_id, link["target_version"])
        expected_event = _event_identity(workspace, session, row_scope, pack_id, target.version)
        if (type(sequence) is not int or not 1 <= sequence <= cutoff
                or (row["workspace_id"], row["session_id"], row["event_type"]) != (workspace, session, _PUBLISH)
                or (row["event_id"], row["pack_id"], row["version"], link["target_id"])
                != (expected_event, pack_id, target.version, target.identity)):
            return False
        if row_scope == scope_id:
            arrived.append((sequence, expected_event))
    declared = [(row["recorded_sequence"], row["event_id"]) for row in stream]
    return sorted(arrived) == declared and len({sequence for sequence, _ in declared}) == len(declared)


def _confirmed_activation(catalog, row, scope_id):
    # Validate the stored manifest and native rule/dependency edges, also after reopen.
    pack = _stored_pack(catalog, row)
    if pack is None or scope_id not in pack.scopes:
        raise ValueError("Catalogue version is incompatible at observation")
    validate_publication(pack)
    return CatalogActivation(
        row["version"], row["digest"], Ref("ChangeEvent", row["event_id"]),
        utc_time(row["recorded_at"]), utc_time(row["effective_at"]), row["recorded_sequence"],
        row["actor_id"], row["authority_source_id"], tuple(json.loads(row["authority_version_ids"])),
    )


def _observe_catalog_timing(catalog, pack_id, scope_id, cut, *, anchors):
    """Read the earliest proven scheduled successor of the active pack at this cut.

    The caller already owns the admitted snapshot. A scheduled successor
    is a recheck boundary over this prefix, and supplies no reuse horizon.
    """
    base = CatalogTimingAtCut("INCOMPLETE", reason="CATALOG_CUT_UNPROVEN")
    if not _valid_cut(catalog, cut):
        return base
    try:
        reader = EvidenceReader(catalog._store)
        if cut.recorded_sequence > reader.cutoff():
            return base
    except _READ_ERRORS:
        return base

    base = replace(base, cut=cut, workspace_id=catalog._context["workspace"], session_id=catalog._context["session"])
    try:
        _pack_reference(pack_id, 1)
        _text(scope_id)
        base = replace(base, pack_id=pack_id, scope_id=scope_id)
        stream = _events(catalog, scope_id, cut.recorded_sequence, reader, anchors).get(pack_id, ())
    except CommandRejected as error:
        reason = ("CATALOG_AUTHORITY_UNVERIFIED" if error.code in {"CATALOG_AUTHORITY_UNVERIFIED", "UNAUTHORIZED"}
                  else "CATALOG_HISTORY_UNPROVEN")
        return replace(base, reason=reason)
    except _READ_ERRORS:
        return replace(base, reason="CATALOG_HISTORY_UNPROVEN")

    try:
        linked = _links_agree(catalog, pack_id, scope_id, cut.recorded_sequence, stream)
    except _READ_ERRORS:
        linked = False
    if not linked:
        return replace(base, reason="CATALOG_LINK_INVENTORY_UNPROVEN")
    row = _active(stream, cut.effective_at)
    if row is None:
        return replace(base, reason="CATALOG_NOT_ACTIVE")
    try:
        base = replace(base, current=_confirmed_activation(catalog, row, scope_id))
    except _READ_ERRORS:
        return replace(base, reason="CATALOG_CURRENT_UNPROVEN")

    successor = next((item for item in stream if utc_time(item["effective_at"]) > cut.effective_at), None)
    if successor is None:
        return replace(base, reason="CATALOG_END_UNPROVEN")
    try:
        boundary = _confirmed_activation(catalog, successor, scope_id)
    except _READ_ERRORS:
        return replace(base, reason="CATALOG_SUCCESSOR_UNPROVEN")
    return replace(base, status="BOUNDED_AT_CUT", next_activation=boundary, reason=None)
