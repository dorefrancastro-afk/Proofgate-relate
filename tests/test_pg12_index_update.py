"""PG-12 batches on inert probe values in a new disposable Relate owner."""

from contextlib import contextmanager
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate.storage import StoreUnavailable, _READ_VALUE, _WRITE_VALUE
from proofgate_evidence.integrity import EvidenceError, sha256
from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.publication_index import ProjectedRequirements, PublicationIndexReference
from proofgate_impact.publication_record import (
    PublicationIndex, PublicationIndexEntry, PublicationRecordPosition, _census, prepare_publication_record,
    publication_index_bytes, publication_universe_digest, verify_publication_record,
)
from proofgate_impact.publication_update import (
    PublicationIndexBatch, _assemble_index_batch, _prepare_publication_index_update,
    _publication_index_generation_row, _verify_durable_publication_record,
)
from proofgate_provenance.routes import RouteEdge

from test_pg12_publication_record import example_report


_VALUES = ("inputs", "index", "watermark")
_KEYS = tuple(f"fixture.pg12.index.{field}" for field in _VALUES)


def _rehash(report):
    return replace(report, universe_digest=publication_universe_digest(report, report.publication_census))


def _reference(report):
    entries, observed = [], []
    for row in report.publication_census:
        decision = row.decision_id
        entries.append(PublicationIndexEntry(
            row.action_id, row.revision_id, decision, sha256(f"fixture:{row.action_id}:{decision}".encode()),
        ))
        routes = ((RouteEdge(Ref("Action", row.action_id), "VERIFIED_BY", Ref("Decision", decision)),)
                  if decision is not None else ())
        observed.append(ProjectedRequirements(
            row.action_id, (("fixture-rule", 1, "f" * 64),),
            "HISTORICAL_VERIFY" if decision is not None else "NO_DECISION", historical_edges=routes,
        ))
    return PublicationIndexReference(PublicationIndex(_census(report), "e" * 64, report.cutoff, tuple(entries)),
                                     tuple(observed))


def _reports(**context):
    initial = _rehash(replace(example_report(), **context))
    first, *remaining = initial.publication_census
    updated = _rehash(replace(initial, publication_census=(
        replace(first, state="REVIEW_REQUIRED", decision_id="later-document-verify"), *remaining,
    )))
    return initial, updated


def _values(batch):
    return tuple(zip(_KEYS, (getattr(batch, field).decode("utf-8") for field in _VALUES), strict=True))


def _read_in_transaction(store):
    values = [store._execute(_READ_VALUE, {"session": store._session_id, "key": key}).data() for key in _KEYS]
    if any(len(rows) != 1 or type(rows[0].get("value")) is not str for rows in values):
        raise StoreUnavailable("Incomplete or inconsistent fixture index values")
    return PublicationIndexBatch(*(rows[0]["value"].encode("utf-8") for rows in values))


def _prepare(before, after, *, generation=8, observed=None, after_reference=None):
    baseline = _reference(before)
    current = _assemble_index_batch(before, baseline, generation)
    return _prepare_publication_index_update(
        before, baseline, after, after_reference or _reference(after),
        generation=generation, observed_current=observed or current,
    )


class PublicationIndexUpdateTests(unittest.TestCase):
    def test_pointer_change_replaces_all_three_bytes_at_fixed_sequence(self):
        before, after = _reports()
        update = _prepare(before, after)
        self.assertEqual(update, _prepare(before, after))
        self.assertEqual((update.action_id, update.generation), ("action-a", 9))
        previous = json.loads(update.prior.watermark)
        current = json.loads(update.successor.watermark)
        self.assertEqual(previous["knowledge_cutoff_sequence"], current["knowledge_cutoff_sequence"])
        self.assertEqual((previous["generation"], current["generation"]), (8, 9))
        self.assertNotEqual(previous["census_sha256"], current["census_sha256"])
        self.assertEqual(current["manifest_sha256"], sha256(update.successor.index))
        self.assertEqual(current["inputs_sha256"], sha256(update.successor.inputs))
        update.require_current(update.prior)
        for field in _VALUES:
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_UPDATE_STALE"):
                update.require_current(replace(update.prior, **{field: b"fixture-mismatch"}))

    def test_refuses_wrong_owner_membership_generation_or_requirements(self):
        before, after = _reports()
        prepared = _prepare(before, after)
        for other, code in (
            (_rehash(replace(after, session_id="different-session")), "PUBLICATION_INDEX_UPDATE_CONTEXT_MISMATCH"),
            (_rehash(replace(after, cutoff=15)), "PUBLICATION_INDEX_UPDATE_CONTEXT_MISMATCH"),
            (_rehash(replace(after, publication_census=(replace(after.publication_census[0], revision=2),
                                                       after.publication_census[1]))),
             "PUBLICATION_INDEX_UPDATE_MEMBERSHIP"),
            (before, "PUBLICATION_INDEX_UPDATE_EXPECTED_ONE_ACTION"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(EvidenceError, code):
                _prepare(before, other)
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_UPDATE_STALE"):
            _prepare(before, after, generation=9, observed=prepared.prior)
        for generation in (True, 0, 2**63 - 1):
            with self.subTest(generation=generation), self.assertRaisesRegex(
                EvidenceError, "PUBLICATION_INDEX_UPDATE_GENERATION_INVALID",
            ):
                _prepare(before, after, generation=generation)
        reference = _reference(after)
        first, terminal = reference.requirements
        wrong_link = RouteEdge(Ref("Action", first.action_id), "VERIFIED_BY", Ref("Decision", "other-decision"))
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_REQUIREMENTS_INCOMPLETE"):
            _prepare(before, after, after_reference=replace(reference, requirements=(
                replace(first, historical_edges=(wrong_link,)), terminal,
            )))
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_REQUIREMENTS_INCOMPLETE"):
            _prepare(before, after, after_reference=replace(reference, requirements=(
                replace(first, decision_status="INCOMPLETE", reason="FIXTURE_COVERAGE_UNPROVEN"), terminal,
            )))
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_UPDATE_UNRELATED_CHANGE"):
            modified = replace(reference.index.entries[1], requirements_sha256="1" * 64)
            _prepare(before, after, after_reference=replace(
                reference, index=replace(reference.index, entries=(reference.index.entries[0], modified)),
            ))


class DurablePublicationRecordTests(unittest.TestCase):
    def setUp(self):
        self.report, _ = _reports()
        self.reference = _reference(self.report)
        self.generation = 8
        self.row = _publication_index_generation_row(self.report, self.reference, self.generation)
        self.record, self.position, self.manifest_pin = self.document(self.reference.index)

    def document(self, index):
        pin = sha256(publication_index_bytes(index))
        observed = {"index": index, "index_pin": pin, "catalog_sha256": index.catalog_sha256}
        preview = prepare_publication_record(self.report, **observed)
        position = PublicationRecordPosition("fixture-record", self.report.cutoff + 1, preview.analyzed_report_sha256)
        return prepare_publication_record(self.report, position=position, **observed), position, pin

    def verify(self, record=None, **changes):
        witness = {"generation": self.generation, "observed_generation": self.row,
                   "manifest_pin": self.manifest_pin, "position": self.position}
        record = record or self.record
        return _verify_durable_publication_record(
            record.data, record.sha256, self.report, self.reference, **(witness | changes),
        )

    def test_exact_generation_and_journal_match_without_claiming_independence(self):
        before = self.row.copy()
        self.assertEqual(self.verify(), self.record)
        self.assertEqual(self.row, before)
        body = json.loads(self.record.data)
        self.assertEqual((body["coverage"], body["independent_ids"]), ("INCOMPLETE", []))

    def test_self_consistent_detached_document_cannot_replace_owner_requirements(self):
        index = self.reference.index
        first, second = index.entries
        different_index = replace(index, entries=(replace(first, requirements_sha256="3" * 64), second))
        record, position, pin = self.document(different_index)
        self.assertEqual(verify_publication_record(
            record.data, record.sha256, self.report, index=different_index, index_pin=pin,
            catalog_sha256=different_index.catalog_sha256, position=position,
        ), record)

        other_reference = replace(self.reference, index=different_index)
        other_row = _publication_index_generation_row(self.report, other_reference, self.generation)
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_GENERATION_MISMATCH"):
            self.verify(record, observed_generation=other_row, position=position, manifest_pin=pin)
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_HASH_MISMATCH"):
            self.verify(record, position=position, manifest_pin=pin)

    def test_missing_or_discordant_generation_pin_and_journal_are_rejected(self):
        cases = (
            ({"observed_generation": None}, "PUBLICATION_INDEX_GENERATION_UNAVAILABLE"),
            ({"generation": self.generation + 1}, "PUBLICATION_INDEX_GENERATION_MISMATCH"),
            ({"manifest_pin": None}, "PUBLICATION_INDEX_EVIDENCE_MISSING"),
            ({"position": None}, "PUBLICATION_RECORD_POSITION_UNPROVEN"),
            ({"position": replace(self.position, analyzed_report_sha256="0" * 64)},
             "PUBLICATION_RECORD_POSITION_MISMATCH"),
            ({"position": replace(self.position, report_id="different-fixture")}, "PUBLICATION_RECORD_HASH_MISMATCH"),
        )
        for changes, code in cases:
            with self.subTest(changes=changes), self.assertRaisesRegex(EvidenceError, code):
                self.verify(**changes)
        for field in ("inputs_json", "manifest_json", "watermark_json", "workspace_id"):
            with self.subTest(field=field), self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_GENERATION_MISMATCH"):
                self.verify(observed_generation=self.row | {field: "fixture-disagreement"})


class NativeIndexBatchTests(unittest.TestCase):
    @contextmanager
    def owner(self, workspace):
        with SessionCatalog(workspace) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                yield runtime.store, info
            finally:
                runtime.close()

    def apply(self, store, update, *, fail_after=None):
        # Test-only storage: the native engine applies the three fixture
        # probe values. No actions, decisions, grants or report journal rows.
        with store._transaction():
            update.require_current(_read_in_transaction(store))
            for step, (key, value) in enumerate(_values(update.successor), 1):
                observed = store._execute(_WRITE_VALUE, {
                    "session": store._session_id, "key": key, "value": value,
                }).data()
                self.assertEqual(observed, [{"value": value}])
                if step == fail_after:
                    raise RuntimeError("fixture stopped after native staging")
            self.assertEqual(_read_in_transaction(store), update.successor)

    def assert_no_actions_or_effects(self, store):
        with store._read_transaction():
            counts = [store._execute(f"MATCH (n:{label}) RETURN count(n) AS count").data()[0]["count"]
                      for label in ("Action", "Decision", "ChangeEvent", "ExecutionKey",
                                    "ExecutionReceipt", "SimulatedExecution")]
        self.assertEqual(counts, [0] * len(counts))

    def test_reopens_after_rollback_at_each_stage_then_commits_and_rejects_stale(self):
        temp = Path(self.enterContext(TemporaryDirectory(prefix="pg12-index-transaction-"))).resolve()
        workspace = temp / "fixture"
        workspace.mkdir(mode=0o700)
        with self.owner(workspace) as (store, info):
            self.assertTrue(info.store_path.is_relative_to(workspace))
            before, after = _reports(workspace_id=info.workspace_id, session_id=info.session_id)
            update = _prepare(before, after)
            store.put_many(_values(update.prior))
        for step in (1, 2, 3):
            with self.subTest(step=step), self.owner(workspace) as (store, _):
                with store._read_transaction():
                    self.assertEqual(_read_in_transaction(store), update.prior)
                with self.assertRaisesRegex(RuntimeError, "fixture stopped"):
                    self.apply(store, update, fail_after=step)
        with self.owner(workspace) as (store, _):
            with store._read_transaction():
                self.assertEqual(_read_in_transaction(store), update.prior)
            self.apply(store, update)
            self.assert_no_actions_or_effects(store)
        with self.owner(workspace) as (store, _):
            with store._read_transaction():
                self.assertEqual(_read_in_transaction(store), update.successor)
            with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_UPDATE_STALE"):
                self.apply(store, update)
            with store._read_transaction():
                self.assertEqual(_read_in_transaction(store), update.successor)
            self.assert_no_actions_or_effects(store)
