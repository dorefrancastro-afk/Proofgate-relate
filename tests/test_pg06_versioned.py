"""Exercise scoped immutable catalog records on the actual v2 graph layout."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate.storage import WorkspaceMismatch
from proofgate_execution.ledger import ExecutionStore
from proofgate_graph.schema import GraphSchemaMismatch
from proofgate_graph.versioned import CatalogRef, VersionedStore


PACK = CatalogRef("DomainPackVersion", "taller-norte", 1)
POLICY = CatalogRef("PolicyVersion", "approval-threshold", 1)
RULE = CatalogRef("RuleVersion", "distinct-approval", 1)
RULE_V2 = CatalogRef("RuleVersion", "distinct-approval", 2)


class VersionedCatalogTests(unittest.TestCase):
    def root(self):
        return Path(self.enterContext(TemporaryDirectory(prefix="proofgate-v2-catalog-"))).resolve()

    def test_native_versions_and_exact_references_survive_reopen(self):
        root = self.root()
        with SessionCatalog(root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with self.assertRaises(CommandRejected) as error:
                    catalog.put(RULE, {"operator": "distinct_approvals"})
                self.assertEqual(error.exception.code, "CATALOG_TRANSACTION_REQUIRED")
                with runtime.store._read_transaction(), self.assertRaises(CommandRejected) as readonly:
                    catalog.put(RULE, {"operator": "distinct_approvals"})
                self.assertEqual(readonly.exception.code, "CATALOG_TRANSACTION_REQUIRED")
                with runtime.store._transaction():
                    catalog.put(RULE, {"operator": "distinct_approvals", "minimum": 1})
                    catalog.put(RULE_V2, {"operator": "distinct_approvals", "minimum": 2})
                    catalog.put(POLICY, {"scope": "OPERACIONES"}, (RULE,))
                    catalog.put(PACK, {"name": "Taller Norte"}, (POLICY,))
            finally:
                runtime.close()
        self.assertEqual(info.durability, "full")
        with self.assertRaises(GraphSchemaMismatch):
            ExecutionStore(info.store_path, info.session_id)
        with SessionCatalog(root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            reopened = runtime.open()
            try:
                self.assertEqual(reopened.session_id, info.session_id)
                self.assertEqual(runtime.store.schema_version(), "proofgate.graph.v2")
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._read_transaction():
                    self.assertEqual(catalog.get(PACK).references, (POLICY,))
                    self.assertEqual(catalog.get(POLICY).references, (RULE,))
                    self.assertEqual(catalog.get(RULE_V2).document, {"minimum": 2, "operator": "distinct_approvals"})
                    self.assertTrue(all(catalog.get(ref).sha256 for ref in (RULE, RULE_V2, POLICY, PACK)))
            finally:
                runtime.close()

    def test_immutable_collision_and_incomplete_references_leave_no_partial_record(self):
        with SessionCatalog(self.root()) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                with self.assertRaises(WorkspaceMismatch):
                    runtime.store.versioned_catalog("f" * 32)
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._transaction():
                    original = catalog.put(RULE, {"minimum": 1})
                    self.assertEqual(catalog.put(RULE, {"minimum": 1}), original)
                with self.assertRaises(CommandRejected) as collision:
                    with runtime.store._transaction():
                        catalog.put(RULE, {"minimum": 9})
                self.assertEqual(collision.exception.code, "VERSION_CONFLICT")
                with self.assertRaises(CommandRejected) as unproven:
                    with runtime.store._transaction():
                        catalog.put(POLICY, {"scope": "OPERACIONES"}, (RULE_V2,))
                self.assertEqual(unproven.exception.code, "REFERENCE_MISSING")
                with runtime.store._read_transaction():
                    self.assertEqual(catalog.get(RULE), original)
                    self.assertIsNone(catalog.get(POLICY))
            finally:
                runtime.close()
