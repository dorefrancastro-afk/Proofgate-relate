"""Canonical PG-12 publication evidence prepared from the owner's read snapshot."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from proofgate_evaluation.pack_decisions import _digest, _json
from proofgate_evaluation.persistence import _encode_edges
from proofgate_evidence.integrity import EvidenceError, identifier, reject_sensitive, sha256
from proofgate_graph.context import _number
from proofgate_graph.history import Ref
from proofgate_graph.source_binding import _hex
from proofgate_graph.validation import utc_time
from proofgate_proposals.operations import _NONTERMINAL, _TERMINAL
from proofgate_provenance.routes import RouteEdge

if TYPE_CHECKING:
    from .pack_impact import PackImpactReport


@dataclass(frozen=True)
class PublicationCensusRow:
    action_id: str
    revision_id: str
    revision: int
    payload_sha256: str
    state: str
    decision_id: str | None

    def action_coordinates(self):
        return self.action_id, self.revision_id, self.revision, self.payload_sha256, self.state


@dataclass(frozen=True)
class PublicationIndexEntry:
    action_id: str
    revision_id: str
    decision_id: str | None
    requirements_sha256: str


@dataclass(frozen=True)
class PublicationIndex:
    # The manifest is observed independently of the impact report.
    census_sha256: str
    catalog_sha256: str
    sequence: int
    entries: tuple[PublicationIndexEntry, ...]


@dataclass(frozen=True)
class PublicationRecordPosition:
    """Coordinates observed in a separate journal read, never assigned here."""

    report_id: str
    recorded_sequence: int
    analyzed_report_sha256: str


@dataclass(frozen=True)
class PreparedPublicationRecord:
    data: bytes
    sha256: str
    analyzed_report_sha256: str


def _require(condition, code):
    if not condition:
        raise EvidenceError(code)


def _coordinates(report):
    return (
        report.workspace_id, report.session_id, *report.scopes, report.pack_id, report.change_id,
        report.source_version_id, report.publication_digest, report.effective_at, report.cutoff,
    )


def publication_universe_digest(report: "PackImpactReport", rows: tuple[PublicationCensusRow, ...]):
    # Retain the preexisting universe pin. The new census also binds each decision pointer.
    return _digest(_json([*_coordinates(report), [row.action_coordinates() for row in rows]]))


def _census(report):
    rows = report.publication_census
    _require(type(rows) is tuple and "ACTION_SCAN_TRUNCATED" not in report.limitations
             and type(report.denied_queries) is int and report.denied_queries == 0
             and "PUBLICATION_SHADOW_TIMEOUT" not in report.limitations, "PUBLICATION_CENSUS_INCOMPLETE")
    _require(type(report.scopes) is tuple and len(report.scopes) == 1
             and all(identifier(value) for value in (
                 report.workspace_id, report.session_id, report.scopes[0], report.pack_id, report.change_id,
                 report.source_version_id,
             )), "PUBLICATION_CENSUS_CONTEXT_INVALID")
    _number(report.cutoff, minimum=0)
    _number(report.action_count, minimum=0)
    _hex(report.publication_digest, 64)
    _hex(report.publication_provenance_sha256, 64)
    instant = utc_time(report.effective_at)
    _require(instant.isoformat().replace("+00:00", "Z") == report.effective_at, "PUBLICATION_CENSUS_CUT_INVALID")
    expected_target = RouteEdge(Ref("ChangeEvent", report.change_id), "TARGETS",
                                Ref("SourceVersion", report.source_version_id))
    _require(report.publication_target_path == (expected_target,), "PUBLICATION_CENSUS_TARGET_MISMATCH")

    ids, pending, terminal, encoded = [], [], [], []
    revision_ids, decision_ids = set(), set()
    for row in rows:
        _require(type(row) is PublicationCensusRow
                 and all(identifier(value) for value in (row.action_id, row.revision_id))
                 and (row.decision_id is None or identifier(row.decision_id))
                 and (row.state in _NONTERMINAL or row.state in _TERMINAL), "PUBLICATION_CENSUS_ROW_INVALID")
        _number(row.revision)
        _hex(row.payload_sha256, 64)
        _require(row.revision_id not in revision_ids and row.decision_id not in decision_ids
                 and (row.decision_id is not None or row.state in ("PROPOSED", "CANCELLED")),
                 "PUBLICATION_CENSUS_MISMATCH")
        revision_ids.add(row.revision_id)
        if row.decision_id is not None:
            decision_ids.add(row.decision_id)
        ids.append(row.action_id)
        (terminal if row.state in _TERMINAL else pending).append(row.action_id)
        encoded.append((*row.action_coordinates(), row.decision_id))
    partition = (*report.native_source_candidates, *report.independent_ids, *report.uncertain_ids)
    _require(ids == sorted(set(ids)) and len(ids) == report.action_count
             and pending == sorted(set(partition)) and len(partition) == len(pending)
             and tuple(terminal) == report.terminal_ids
             and publication_universe_digest(report, rows) == report.universe_digest,
             "PUBLICATION_CENSUS_MISMATCH")
    return _digest(_json(["proofgate.impact.v2.publication-census.1",
                          _coordinates(report), report.publication_provenance_sha256, encoded]))


def publication_index_bytes(index: PublicationIndex) -> bytes:
    """Encode the private format shared by the detached verifier and the owner projection."""
    rows = [(entry.action_id, entry.revision_id, entry.decision_id, entry.requirements_sha256)
            for entry in index.entries]
    return _json(["proofgate.impact.v2.index.1", index.census_sha256, index.catalog_sha256,
                  index.sequence, rows]).encode("utf-8")


def _check_index_basis(index, catalog_sha256, report, census_sha256):
    _hex(catalog_sha256, 64)
    _require(index.catalog_sha256 == catalog_sha256, "PUBLICATION_INDEX_CATALOG_MISMATCH")
    _number(index.sequence, minimum=0)
    _require(index.sequence == report.cutoff and index.census_sha256 == census_sha256,
             "PUBLICATION_INDEX_CUT_MISMATCH")
    _require(type(index.entries) is tuple and len(index.entries) == report.action_count,
             "PUBLICATION_INDEX_MEMBERSHIP_MISMATCH")
    for entry, action in zip(index.entries, report.publication_census, strict=True):
        _require(type(entry) is PublicationIndexEntry and (entry.action_id, entry.revision_id, entry.decision_id)
                 == (action.action_id, action.revision_id, action.decision_id),
                 "PUBLICATION_INDEX_MEMBERSHIP_MISMATCH")
        _hex(entry.requirements_sha256, 64)


def _index_watermark(index, pin, catalog_sha256, report, census_sha256):
    if index is None and pin is None and catalog_sha256 is None:
        return None
    _require(type(index) is PublicationIndex and pin is not None and catalog_sha256 is not None,
             "PUBLICATION_INDEX_EVIDENCE_MISSING")
    _hex(pin, 64)
    _check_index_basis(index, catalog_sha256, report, census_sha256)
    digest = sha256(publication_index_bytes(index))
    _require(digest == pin, "PUBLICATION_INDEX_HASH_MISMATCH")
    return {"sequence": index.sequence, "catalog_sha256": index.catalog_sha256, "manifest_sha256": digest}


def _record_position(position, analyzed_sha256, cutoff):
    if position is None:
        return {"report_id": None, "recorded_sequence": None}
    _require(type(position) is PublicationRecordPosition and identifier(position.report_id),
             "PUBLICATION_RECORD_POSITION_INVALID")
    _number(position.recorded_sequence)
    _require(position.recorded_sequence > cutoff and position.analyzed_report_sha256 == analyzed_sha256,
             "PUBLICATION_RECORD_POSITION_MISMATCH")
    return {"report_id": position.report_id, "recorded_sequence": position.recorded_sequence}


def _inverse(report):
    affected = report.native_source_candidates
    _require(report.coverage_status == ("COMPLETE" if report.complete else "INCOMPLETE")
             and (not report.uncertain_ids and not report.limitations if report.complete else not report.independent_ids)
             and (report.publication_inverse_checked or not (affected or report.independent_ids or report.complete))
             and affected == report.full_candidates == tuple(sorted(set(affected)))
             and affected == tuple(sorted({identity for identity, _ in report.native_source_paths})),
             "PUBLICATION_COVERAGE_UNPROVEN")
    paths = []
    for identity, path in report.native_source_paths:
        _require(path and path[0].source == Ref("Action", identity)
                 and path[-1].target.label == "SourceVersion"
                 and all(left.target == right.source for left, right in zip(path, path[1:])),
                 "PUBLICATION_PATH_UNPROVEN")
        paths.append((identity, _encode_edges(path)))
    inverse = {"affected_ids": affected, "paths": paths}
    if report.publication_dynamic_coverage:
        _require(report.publication_inverse_checked, "PUBLICATION_COVERAGE_UNPROVEN")
        inverse["selector_coverage"] = "AFFIRMATIVE"
    return inverse


def prepare_publication_record(report: "PackImpactReport", *, index: PublicationIndex | None = None,
                               index_pin: str | None = None, catalog_sha256: str | None = None,
                               position: PublicationRecordPosition | None = None):
    """Bind owner observations, with separate trusted catalog and index pins when available."""
    try:
        census_sha256 = _census(report)
        watermark = _index_watermark(index, index_pin, catalog_sha256, report, census_sha256)
        inverse = _inverse(report)
        _require(report.catalog_candidates == () and report.native_catalog_path == ()
                 and type(report.publication_candidate_hints) is tuple
                 and tuple(sorted(set(report.publication_candidate_hints))) == report.publication_candidate_hints
                 and set(report.publication_candidate_hints) <= set((*report.uncertain_ids, *report.native_source_candidates)),
                 "PUBLICATION_COVERAGE_UNPROVEN")
        _number(report.native_queries, minimum=0)
        limitations = set(report.limitations)
        if watermark is None:
            limitations.add("IMPACT_INDEX_UNMATERIALIZED")
        data = {
            "schema": "proofgate.impact.v2.publication-record.1",
            "workspace_id": report.workspace_id, "session_id": report.session_id,
            "scope_id": report.scopes[0], "pack_id": report.pack_id,
            "change_ref": {"label": "ChangeEvent", "id": report.change_id},
            "target_path": ["TARGETS", "SourceVersion", report.source_version_id],
            "source_sha256": report.publication_digest,
            "publication_provenance_sha256": report.publication_provenance_sha256,
            "analyzed_cut": {"effective_at": report.effective_at, "knowledge_cutoff_sequence": report.cutoff},
            "universe": {"count": report.action_count, "sha256": report.universe_digest,
                         "census_sha256": census_sha256},
            "index_watermark": watermark, "coverage": report.coverage_status,
            "candidate_hints": report.publication_candidate_hints,
            "independent_ids": report.independent_ids, "uncertain_ids": report.uncertain_ids, "terminal_ids": report.terminal_ids,
            "limitations": sorted(limitations), "measured_queries": report.native_queries,
        }
        if report.publication_inverse_checked:
            data["inverse"] = inverse
        analyzed_sha256 = _digest(_json(data))
        data["journal_position"] = _record_position(position, analyzed_sha256, report.cutoff)
        raw = _json(data).encode("utf-8")
        reject_sensitive(raw)
    except (AttributeError, TypeError, ValueError) as error:
        raise EvidenceError("PUBLICATION_RECORD_INPUT_INVALID") from error
    return PreparedPublicationRecord(raw, sha256(raw), analyzed_sha256)


def verify_publication_record(raw, expected_sha256, report: "PackImpactReport", **observations):
    """Compare canonical bytes with a retained pin and the owner observations."""
    prepared = prepare_publication_record(report, **observations)
    _require(type(raw) is bytes and raw == prepared.data and expected_sha256 == prepared.sha256,
             "PUBLICATION_RECORD_HASH_MISMATCH")
    return prepared
