"""Compare independently prescribed edges against the same native v2 scope."""

import unittest

from proofgate_provenance.pack_coverage import compare_pack_routes
from proofgate_provenance.routes import RouteEdge

import test_pg09_pack_approvals as fixtures
import test_pg10_pack_routes as routes


class PackCoverageComparisonTests(unittest.TestCase):
    def setUp(self):
        test = routes.PackRoutesTests()
        self.addCleanup(test.doCleanups)
        test.setUp()
        self.native = test
        self.approves = RouteEdge(test.approval, "APPROVES", test.revision)
        self.authorized = RouteEdge(test.approval, "AUTHORIZED_BY", test.grant)
        self.expected = (self.approves, self.authorized)

    def compare(self, expected, **limits):
        with self.native.runtime() as (store, catalog), store._read_transaction():
            return compare_pack_routes(catalog, self.native.approval, expected,
                                       expected_scope=fixtures.SCOPE, **limits)

    def test_reopened_independent_expected_edges_have_native_witness_paths(self):
        report = self.compare(self.expected)
        self.assertTrue(report.complete, report.limitations)
        self.assertEqual((report.expected_edges, report.observed_edges), (self.expected,) * 2)
        self.assertEqual({edge for path in report.validated_paths for edge in path}, set(self.expected))
        self.assertEqual((report.missing_edges, report.unexpected_edges, report.reversed_edges), ((), (), ()))

    def test_contextual_read_is_not_an_authorization_edge(self):
        before = self.compare(self.expected)
        with self.native.runtime() as (store, catalog), store._transaction():
            catalog._execute(
                "MATCH (g:SourceVersion {session_id:$session,source_version_id:$grant}) "
                "CREATE (read:ToolRead {session_id:$session,read_id:'pg10-contextual-read'})-[:READ]->(g) "
                "RETURN read.read_id AS id", grant=self.native.grant.id,
            )
        self.assertEqual(self.compare(self.expected), before)

    def test_detects_reversed_exact_relation_and_retains_forward_observation(self):
        with self.native.runtime() as (store, catalog), store._transaction():
            catalog._execute(
                "MATCH (a:Approval {approval_id:$approval})-[r:AUTHORIZED_BY]->"
                "(g:SourceVersion {source_version_id:$grant}) DELETE r "
                "CREATE (g)-[:AUTHORIZED_BY]->(a) RETURN a.approval_id AS id",
                approval=self.native.approval.id, grant=self.native.grant.id,
            )
        report = self.compare(self.expected)
        self.assertFalse(report.complete)
        self.assertEqual(report.observed_edges, (self.approves,))
        self.assertEqual((report.missing_edges, report.reversed_edges), ((self.authorized,),) * 2)
        self.assertIn("REVERSED_DEPENDENCY", report.limitations)

    def test_declared_inventory_omission_and_budget_never_become_complete(self):
        limited = self.compare(self.expected, max_edges=1)
        self.assertFalse(limited.complete)
        self.assertIn("ROUTE_TRUNCATED", limited.limitations)
        short = self.compare((self.authorized,))
        self.assertFalse(short.complete)
        self.assertEqual(short.unexpected_edges, (self.approves,))
        self.assertIn("UNEXPECTED_DEPENDENCY", short.limitations)
        self.assertIn("EXPECTED_CONTRACT_EMPTY", self.compare(()).limitations)

    def test_foreign_grant_names_the_mismatched_ref_without_a_witness_path(self):
        with self.native.runtime() as (store, catalog), store._transaction():
            catalog._execute(
                "MATCH (g:SourceVersion {session_id:$session,source_version_id:$grant}) "
                "SET g.workspace_id=$foreign RETURN g.source_version_id AS id",
                grant=self.native.grant.id, foreign="d" * 32,
            )
        report = self.compare(self.expected)
        self.assertFalse(report.complete)
        self.assertEqual(report.mismatched_refs, (self.native.grant,))
        self.assertEqual(report.validated_paths, ())
        self.assertIn("EVIDENCE_INTEGRITY", report.limitations)
