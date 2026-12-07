"""Exercise the optional index layout on copies of a disposable v2 fixture."""

from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate_evidence.integrity import EvidenceError, sha256
from proofgate_graph.schema import GraphSchemaMismatch
from proofgate_graph.schema_v2 import (
    _INDEXED_LAYOUT_REVISION, _PUBLICATION_INDEX_LABEL, _install_publication_index_layout, check_v2_layout,
)
from proofgate_graph.versioned import CatalogRef, VersionedStore
from proofgate_impact.publication_update import (
    _publication_index_generation_row, _read_publication_index_generation, _validate_publication_index_generation,
)

from test_pg12_index_update import _reference, _reports


_RULE = CatalogRef("RuleVersion", "fixture-previous-rule", 1)


class PublicationIndexSchemaTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="pg12-index-schema-"))).resolve()
        workspace = root / "fixture"
        workspace.mkdir(mode=0o700)
        with SessionCatalog(workspace) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            self.info = runtime.open()
            try:
                catalog = runtime.store.versioned_catalog(self.info.workspace_id)
                with runtime.store._transaction():
                    self.original_rule = catalog.put(_RULE, {"operator": "fixture", "minimum": 1})
                runtime.store.put("fixture.previous", "retained-value")
            finally:
                runtime.close()
        self.source = self.info.store_path
        self.source_sha256 = sha256(self.source.read_bytes())
        self.replica = root / "index-fixture.rl"
        copyfile(self.source, self.replica)

    def test_optional_layout_reopens_without_changing_the_previous_store(self):
        store = VersionedStore(self.replica, self.info.session_id)
        try:
            with self.assertRaisesRegex(CommandRejected, "CATALOG_TRANSACTION_REQUIRED"):
                _install_publication_index_layout(store)
            with store._read_transaction(), self.assertRaisesRegex(CommandRejected, "CATALOG_TRANSACTION_REQUIRED"):
                _install_publication_index_layout(store)
            self.assertEqual(store.get("fixture.previous"), "retained-value")
            before, after = _reports(workspace_id=self.info.workspace_id, session_id=self.info.session_id)
            revisions = ((before, _reference(before), 8), (after, _reference(after), 9))
            with store._transaction():
                _install_publication_index_layout(store)
                for report, reference, generation in revisions:
                    row = _publication_index_generation_row(report, reference, generation)
                    _validate_publication_index_generation(row, report, reference, generation)
                    observed = store._execute(
                        f"CREATE (i:{_PUBLICATION_INDEX_LABEL}) SET i += $row RETURN properties(i) AS row",
                        {"row": row},
                    ).data()
                    self.assertEqual(observed, [{"row": row}])
        finally:
            store.close()

        indexed_sha256 = sha256(self.replica.read_bytes())
        with self.assertRaises(GraphSchemaMismatch):
            VersionedStore(self.replica, self.info.session_id)
        self.assertEqual(sha256(self.replica.read_bytes()), indexed_sha256)
        with VersionedStore._open(self.replica, read_only=True) as native:
            VersionedStore.check_workspace(native, self.info.session_id, self.info.workspace_id)
            check_v2_layout(native.execute, layout_revision=_INDEXED_LAYOUT_REVISION)
            rows = native.execute(
                f"MATCH (i:{_PUBLICATION_INDEX_LABEL}) RETURN properties(i) AS row ORDER BY i.generation",
            ).data()
            self.assertEqual(len(rows), 2)
            for stored, (report, reference, generation) in zip(rows, revisions, strict=True):
                self.assertEqual(_read_publication_index_generation(native.execute, report, reference, generation),
                                 stored["row"])
            with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_GENERATION_UNAVAILABLE"):
                _read_publication_index_generation(native.execute, before, revisions[0][1], 10)
            rule = native.execute(
                "MATCH (n:RuleVersion {version_id:$id}) RETURN n.canonical AS canonical,n.sha256 AS sha256",
                {"id": _RULE.identity},
            ).data()
            self.assertEqual(rule, [{"canonical": self.original_rule.canonical, "sha256": self.original_rule.sha256}])
            values = native.execute(
                "MATCH (:ProofGateSession)-[:HAS_PROBE_VALUE]->"
                "(n:ProofGateValue {key:'fixture.previous'}) RETURN n.value AS value",
            ).data()
            self.assertEqual(values, [{"value": "retained-value"}])
            for label in ("ChangeEvent", "Action", "Decision", "ExecutionKey", "ExecutionReceipt", "SimulatedExecution"):
                count = native.execute(f"MATCH (n:{label}) RETURN count(n) AS count").data()
                self.assertEqual(count, [{"count": 0}])
        self.assertEqual(sha256(self.source.read_bytes()), self.source_sha256)
        with VersionedStore._open(self.source, read_only=True) as native:
            check_v2_layout(native.execute)
            self.assertEqual(native.execute(
                f"MATCH (i:{_PUBLICATION_INDEX_LABEL}) RETURN count(i) AS count",
            ).data(), [{"count": 0}])

    def test_unknown_layout_revision_refuses_before_opening_for_write(self):
        store = VersionedStore(self.replica, self.info.session_id)
        try:
            with store._transaction():
                store._execute(
                    "MATCH (s:ProofGateSchema {namespace:'proofgate'}) SET s.layout_revision=$revision",
                    {"revision": 99},
                )
        finally:
            store.close()
        before = sha256(self.replica.read_bytes())
        with self.assertRaises(GraphSchemaMismatch):
            VersionedStore(self.replica, self.info.session_id)
        with VersionedStore._open(self.replica, read_only=True) as native:
            for revision in (True, 3.0, 99, _INDEXED_LAYOUT_REVISION):
                with self.subTest(revision=revision), self.assertRaises(GraphSchemaMismatch):
                    check_v2_layout(native.execute, layout_revision=revision)
        self.assertEqual(sha256(self.replica.read_bytes()), before)
        self.assertEqual(sha256(self.source.read_bytes()), self.source_sha256)

    def test_native_index_reader_refuses_unknown_record_version(self):
        report = _reports(workspace_id=self.info.workspace_id, session_id=self.info.session_id)[0]
        reference = _reference(report)
        row = _publication_index_generation_row(report, reference, 8)
        store = VersionedStore(self.replica, self.info.session_id)
        try:
            with store._transaction():
                _install_publication_index_layout(store)
                store._execute(
                    f"CREATE (i:{_PUBLICATION_INDEX_LABEL}) SET i += $row", {"row": row | {"schema_version": 99}},
                )
        finally:
            store.close()

        before = sha256(self.replica.read_bytes())
        with VersionedStore._open(self.replica, read_only=True) as native:
            with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_RECORD_VERSION_UNSUPPORTED"):
                _read_publication_index_generation(native.execute, report, reference, 8)
        self.assertEqual(sha256(self.replica.read_bytes()), before)
        self.assertEqual(sha256(self.source.read_bytes()), self.source_sha256)

    def test_matching_generation_does_not_substitute_for_the_physical_owner(self):
        report = _reports(workspace_id=self.info.workspace_id, session_id=self.info.session_id)[0]
        reference = _reference(report)
        row = _publication_index_generation_row(report, reference, 8)
        store = VersionedStore(self.replica, self.info.session_id)
        try:
            with store._transaction():
                _install_publication_index_layout(store)
                store._execute(f"CREATE (i:{_PUBLICATION_INDEX_LABEL}) SET i += $row", {"row": row})
                store._execute("MATCH (s:ProofGateSession) SET s.workspace_id=$workspace",
                               {"workspace": "f" * 32})
        finally:
            store.close()

        before = sha256(self.replica.read_bytes())
        with VersionedStore._open(self.replica, read_only=True) as native:
            with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_STORE_CONTEXT_MISMATCH"):
                _read_publication_index_generation(native.execute, report, reference, 8)
        self.assertEqual(sha256(self.replica.read_bytes()), before)
        self.assertEqual(sha256(self.source.read_bytes()), self.source_sha256)

    def test_generation_rejects_unknown_version_and_disagrees_with_unrelated_owner(self):
        report = _reports(workspace_id=self.info.workspace_id, session_id=self.info.session_id)[0]
        reference = _reference(report)
        row = _publication_index_generation_row(report, reference, 8)
        for version in (None, True, 1.0, "1", 99):
            with self.subTest(version=version), self.assertRaisesRegex(
                EvidenceError, "PUBLICATION_INDEX_RECORD_VERSION_UNSUPPORTED",
            ):
                _validate_publication_index_generation(row | {"schema_version": version}, report, reference, 8)
        for invalid in ({"manifest_json": "{}"}, {"inputs_json": "{}"}, {"watermark_json": "{}"},
                        {"generation": 8.0}, {"scope_id": "OTHER"}, {"extra": "field"}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                EvidenceError, "PUBLICATION_INDEX_GENERATION_MISMATCH",
            ):
                _validate_publication_index_generation(row | invalid, report, reference, 8)
        with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_GENERATION_MISMATCH"):
            _validate_publication_index_generation(row, report, reference, 9)
