"""Private PG-12 index generation validation and update preparation."""

from dataclasses import dataclass

from proofgate.storage import _READ_WORKSPACE
from proofgate_evaluation.pack_decisions import _json
from proofgate_evidence.integrity import sha256
from proofgate_graph.context import _INT64_MAX
from proofgate_graph.history import Ref
from proofgate_graph.schema_v2 import (
    _INDEXED_LAYOUT_REVISION, _PUBLICATION_INDEX_IDENTITY, _PUBLICATION_INDEX_LABEL, check_v2_layout,
)
from proofgate_proposals.operations import _NONTERMINAL
from proofgate_provenance.routes import RouteEdge

from .pack_impact import PackImpactReport
from .publication_index import PublicationIndexReference, ProjectedRequirements
from .publication_record import (
    PublicationIndex, PublicationRecordPosition, _census, _check_index_basis, _coordinates, _require,
    publication_index_bytes, verify_publication_record,
)


@dataclass(frozen=True)
class PublicationIndexBatch:
    """Three canonical values to compare with or stage on a future owner transaction."""

    inputs: bytes
    index: bytes
    watermark: bytes


@dataclass(frozen=True)
class PublicationIndexUpdate:
    action_id: str
    generation: int
    prior: PublicationIndexBatch
    successor: PublicationIndexBatch

    def require_current(self, observed: PublicationIndexBatch):
        """Compare all owner-read bytes again inside the eventual write boundary."""
        _require(type(observed) is PublicationIndexBatch and observed == self.prior, "PUBLICATION_INDEX_UPDATE_STALE")


def _assemble_index_batch(report: PackImpactReport, reference: PublicationIndexReference, generation: int):
    _require(type(generation) is int and 1 <= generation <= _INT64_MAX,
             "PUBLICATION_INDEX_UPDATE_GENERATION_INVALID")
    census_sha256 = _census(report)
    _require(type(reference) is PublicationIndexReference and type(reference.index) is PublicationIndex
             and type(reference.requirements) is tuple
             and len(reference.requirements) == report.action_count, "PUBLICATION_INDEX_UPDATE_INVALID")
    index = reference.index
    _check_index_basis(index, index.catalog_sha256, report, census_sha256)
    rows = []
    for row, observed in zip(report.publication_census, reference.requirements, strict=True):
        _require(type(observed) is ProjectedRequirements and observed.action_id == row.action_id
                 and observed.reason is None and type(observed.historical_edges) is tuple
                 and all(type(edge) is RouteEdge for edge in observed.historical_edges),
                 "PUBLICATION_INDEX_REQUIREMENTS_INCOMPLETE")
        decision_link = tuple(edge for edge in observed.historical_edges if edge.relation == "VERIFIED_BY")
        verified = (observed.decision_status == "HISTORICAL_VERIFY" and row.decision_id is not None
                    and decision_link == (RouteEdge(Ref("Action", row.action_id), "VERIFIED_BY",
                                                   Ref("Decision", row.decision_id)),))
        absent = (observed.decision_status == "NO_DECISION" and row.decision_id is None
                  and row.state in ("PROPOSED", "CANCELLED") and observed.historical_edges == ())
        _require(verified or absent, "PUBLICATION_INDEX_REQUIREMENTS_INCOMPLETE")
        rows.append((*row.action_coordinates(), row.decision_id))

    inputs = _json({
        "schema": "proofgate.impact.v2.index-inputs.1",
        "coordinates": _coordinates(report),
        "publication_provenance_sha256": report.publication_provenance_sha256,
        "census_sha256": census_sha256, "actions": rows,
    }).encode("utf-8")
    manifest = publication_index_bytes(index)
    watermark = _json({
        "schema": "proofgate.impact.v2.index-update-watermark.1",
        "generation": generation, "knowledge_cutoff_sequence": index.sequence,
        "catalog_sha256": index.catalog_sha256, "census_sha256": census_sha256,
        "inputs_sha256": sha256(inputs), "manifest_sha256": sha256(manifest),
    }).encode("utf-8")
    return PublicationIndexBatch(inputs, manifest, watermark)


_PUBLICATION_INDEX_RECORD_VERSION = 1


def _publication_index_generation_row(report, reference, generation):
    """Encode one immutable, scoped generation for the optional native layout."""
    batch = _assemble_index_batch(report, reference, generation)
    identity = (report.workspace_id, report.session_id, report.scopes[0], report.pack_id, report.change_id, generation)
    return dict(zip(_PUBLICATION_INDEX_IDENTITY, identity, strict=True)) | {
        "schema_version": _PUBLICATION_INDEX_RECORD_VERSION,
        "inputs_json": batch.inputs.decode("utf-8"),
        "manifest_json": batch.index.decode("utf-8"),
        "watermark_json": batch.watermark.decode("utf-8"),
    }


def _require_generation_row(row, expected):
    _require(type(row) is dict and type(row.get("schema_version")) is int
             and row["schema_version"] == _PUBLICATION_INDEX_RECORD_VERSION,
             "PUBLICATION_INDEX_RECORD_VERSION_UNSUPPORTED")
    _require(row.keys() == expected.keys()
             and all(type(row[key]) is type(value) and row[key] == value for key, value in expected.items()),
             "PUBLICATION_INDEX_GENERATION_MISMATCH")


def _validate_publication_index_generation(row, report, reference, generation):
    """Verify a native generation against the independently reconstructed owner view."""
    _require_generation_row(row, _publication_index_generation_row(report, reference, generation))


def _verify_durable_publication_record(
    raw, report_pin, report, reference, *, generation, observed_generation, manifest_pin, position,
):
    """Verify a materialized report using separately observed, authorized owner evidence.

    The reference is reconstructed at the report cut. The generation, pins
    and journal position must come from independent reads or custody.
    """
    _require(type(position) is PublicationRecordPosition, "PUBLICATION_RECORD_POSITION_UNPROVEN")
    _require(observed_generation is not None, "PUBLICATION_INDEX_GENERATION_UNAVAILABLE")
    _validate_publication_index_generation(observed_generation, report, reference, generation)
    return verify_publication_record(
        raw, report_pin, report, index=reference.index, index_pin=manifest_pin,
        catalog_sha256=reference.index.catalog_sha256, position=position,
    )


def _read_publication_index_generation(execute, report, reference, generation):
    """Check an explicitly indexed snapshot against the caller's owner reference."""
    check_v2_layout(execute, layout_revision=_INDEXED_LAYOUT_REVISION)
    expected = _publication_index_generation_row(report, reference, generation)
    owner = [{"id": expected["session_id"], "workspace_id": expected["workspace_id"]}]
    _require(execute(_READ_WORKSPACE).data() == owner, "PUBLICATION_INDEX_STORE_CONTEXT_MISMATCH")
    identity = {key: expected[key] for key in _PUBLICATION_INDEX_IDENTITY}
    fields = ", ".join(f"{key}:${key}" for key in _PUBLICATION_INDEX_IDENTITY)
    rows = execute(
        f"MATCH (i:{_PUBLICATION_INDEX_LABEL} {{{fields}}}) RETURN properties(i) AS row LIMIT 2", identity,
    ).data()
    _require(len(rows) == 1, "PUBLICATION_INDEX_GENERATION_UNAVAILABLE")
    _require_generation_row(rows[0]["row"], expected)
    return rows[0]["row"]


def _prepare_publication_index_update(
    before: PackImpactReport, before_reference: PublicationIndexReference,
    after: PackImpactReport, after_reference: PublicationIndexReference, *,
    generation: int, observed_current: PublicationIndexBatch,
):
    """Prepare one VERIFY pointer transition at a fixed catalogue and knowledge cut.

    Both references are from the owner. This validates assembly and the
    expected old generation. It confers no evidence of custody or write permission.
    """
    prior = _assemble_index_batch(before, before_reference, generation)
    _require(type(observed_current) is PublicationIndexBatch and observed_current == prior,
             "PUBLICATION_INDEX_UPDATE_STALE")
    successor = _assemble_index_batch(after, after_reference, generation + 1)
    _require((_coordinates(before), before.publication_provenance_sha256, before_reference.index.catalog_sha256)
             == (_coordinates(after), after.publication_provenance_sha256, after_reference.index.catalog_sha256),
             "PUBLICATION_INDEX_UPDATE_CONTEXT_MISMATCH")
    _require(len(before.publication_census) == len(after.publication_census), "PUBLICATION_INDEX_UPDATE_MEMBERSHIP")
    changed = []
    for old_row, new_row, old_entry, new_entry, old_requirement, new_requirement in zip(
        before.publication_census, after.publication_census, before_reference.index.entries,
        after_reference.index.entries, before_reference.requirements, after_reference.requirements, strict=True,
    ):
        _require(old_row.action_coordinates()[:4] == new_row.action_coordinates()[:4],
                 "PUBLICATION_INDEX_UPDATE_MEMBERSHIP")
        _require(old_requirement.rules == new_requirement.rules, "PUBLICATION_INDEX_UPDATE_CATALOG_CHANGED")
        if old_row == new_row:
            _require(old_entry == new_entry and old_requirement == new_requirement,
                     "PUBLICATION_INDEX_UPDATE_UNRELATED_CHANGE")
            continue
        _require(old_row.state in _NONTERMINAL and new_row.state in _NONTERMINAL and new_row.decision_id is not None
                 and old_row.decision_id != new_row.decision_id
                 and old_entry.requirements_sha256 != new_entry.requirements_sha256,
                 "PUBLICATION_INDEX_UPDATE_DECISION_MISMATCH")
        changed.append(old_row.action_id)
    _require(len(changed) == 1, "PUBLICATION_INDEX_UPDATE_EXPECTED_ONE_ACTION")
    return PublicationIndexUpdate(changed[0], generation + 1, prior, successor)
