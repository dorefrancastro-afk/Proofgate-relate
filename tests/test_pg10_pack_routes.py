"""Check bounded v2 authorization routes in independent native fixture stores."""

from contextlib import contextmanager
import unittest
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_provenance.pack_routes import (
    observe_pack_routes, read_pack_route_ref, reversed_pack_expected, validate_pack_dependency_dag,
)
from proofgate_provenance.routes import RouteEdge

import test_pg09_pack_approvals as fixture


class PackRoutesTests(unittest.TestCase):
    def setUp(self):
        case = fixture.NativePackApprovalTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        pack = fixture.approvals_pack(case.pack)
        with case.worker() as owner:
            case.activate(owner, pack)
            action = case.propose(owner)
            approval = case.approve(owner, action, fixture._ENGINEER)
        self.case = case
        self.action = Ref("Action", action.action_id)
        self.revision = Ref("ActionRevision", action.revision_id)
        self.approval = Ref("Approval", approval["approval_id"])
        self.grant = Ref("SourceVersion", fixture.grant_version(fixture._ENGINEER))

    @contextmanager
    def runtime(self):
        with SessionCatalog(self.case.directory) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            runtime.open()
            try:
                yield runtime.store, runtime.store.versioned_catalog(runtime.workspace_id)
            finally:
                runtime.close()

    def test_native_action_approval_and_catalog_reopen(self):
        with self.runtime() as (store, catalog), store._read_transaction():
            action = observe_pack_routes(catalog, self.action, depth_bound=1, expected_scope=fixture.SCOPE)
            approval = observe_pack_routes(catalog, self.approval, depth_bound=1, expected_scope=fixture.SCOPE)
            pack = observe_pack_routes(catalog, Ref("DomainPackVersion", "devops@1"), depth_bound=3)
            record = read_pack_route_ref(catalog, self.revision, expected_scope=fixture.SCOPE)
            read_only = catalog._execute("MATCH (n:SimulatedExecution) RETURN count(n) AS effects")
        self.assertEqual(action.limitations, ())
        self.assertEqual(action.edges, (RouteEdge(self.action, "EXECUTES", self.revision),))
        self.assertEqual(approval.limitations, ())
        self.assertEqual(set(approval.edges), {
            RouteEdge(self.approval, "APPROVES", self.revision),
            RouteEdge(self.approval, "AUTHORIZED_BY", self.grant),
        })
        self.assertEqual(pack.limitations, ())
        self.assertIn(RouteEdge(
            Ref("RuleVersion", "devops:coverage_min@1"), "REQUIRES_RULE",
            Ref("RuleVersion", "devops:artifact_matches@1"),
        ), pack.edges)
        self.assertEqual({edge for path in pack.paths for edge in path}, set(pack.edges))
        self.assertEqual(record["revision_id"], self.revision.id)
        self.assertEqual(read_only, [{"effects": 0}])

    def test_bounded_results_and_exact_scope(self):
        with self.runtime() as (store, catalog), store._read_transaction():
            self.assertIsNone(read_pack_route_ref(catalog, Ref("ActionRevision", "missing")))
            self.assertEqual(observe_pack_routes(
                catalog, Ref("ActionRevision", "missing"), depth_bound=1,
            ).limitations, ("ROUTE_REFERENCE_MISSING",))
            with self.assertRaises(CommandRejected):
                read_pack_route_ref(catalog, self.revision, expected_scope="SERVICIOS")
            for limits, expected in (
                ({"depth_bound": 0}, "ROUTE_DEPTH_EXCEEDED"),
                ({"depth_bound": 1, "max_edges": 1}, "ROUTE_TRUNCATED"),
                ({"depth_bound": 1, "max_nodes": 1}, "ROUTE_TRUNCATED"),
            ):
                with self.subTest(limits=limits):
                    observation = observe_pack_routes(catalog, self.approval, **limits)
                    self.assertEqual((observation.limitations, observation.paths), ((expected,), ()))

    def test_missing_approval_edge_and_exact_reverse_are_observed(self):
        expected = RouteEdge(self.approval, "AUTHORIZED_BY", self.grant)
        with self.runtime() as (store, catalog):
            with store._transaction():
                catalog._execute(
                    "MATCH (a:Approval {approval_id:$approval})-[r:AUTHORIZED_BY]->"
                    "(s:SourceVersion {source_version_id:$grant}) DELETE r "
                    "CREATE (s)-[:AUTHORIZED_BY]->(a) RETURN a.approval_id AS id",
                    approval=self.approval.id, grant=self.grant.id,
                )
        with self.runtime() as (store, catalog), store._read_transaction():
            observation = observe_pack_routes(catalog, self.approval, depth_bound=1)
            self.assertEqual(reversed_pack_expected(catalog, (expected,)), (expected,))
        self.assertNotIn(expected, observation.edges)
        self.assertIn("ROUTE_REFERENCE_MISSING", observation.limitations)

    def test_duplicate_native_relationship_with_valid_target_is_incomplete(self):
        with self.runtime() as (store, catalog):
            with store._transaction():
                catalog._execute(
                    "MATCH (a:Approval {approval_id:$approval})-[:AUTHORIZED_BY]->(s:SourceVersion) "
                    "CREATE (a)-[:AUTHORIZED_BY]->(s) RETURN a.approval_id AS id",
                    approval=self.approval.id,
                )
            with store._read_transaction():
                report = observe_pack_routes(catalog, self.approval, depth_bound=1)
        self.assertEqual((report.limitations, report.paths), (("ROUTE_INTEGRITY_ERROR",), ()))

    def test_native_query_timeout_and_closed_transaction(self):
        with self.runtime() as (store, catalog):
            with self.assertRaises(CommandRejected):
                read_pack_route_ref(catalog, self.action)
            with store._read_transaction(), patch.object(
                catalog, "_execute", side_effect=TimeoutError("fixture route read timed out"),
            ):
                report = observe_pack_routes(catalog, self.action, depth_bound=1)
        self.assertEqual((report.limitations, report.paths), (("ROUTE_TIMEOUT",), ()))

    def test_foreign_workspace_grant_is_not_a_valid_route(self):
        with self.runtime() as (store, catalog):
            with store._transaction():
                catalog._execute(
                    "MATCH (g:SourceVersion {source_version_id:$grant}) "
                    "SET g.workspace_id=$foreign RETURN g.source_version_id AS id",
                    grant=self.grant.id, foreign="f" * 32,
                )
            with store._read_transaction():
                report = observe_pack_routes(catalog, self.approval, depth_bound=1)
                with self.assertRaises(CommandRejected):
                    read_pack_route_ref(catalog, self.grant)
        self.assertEqual((report.limitations, report.paths), (("ROUTE_INTEGRITY_ERROR",), ()))

    def test_selected_decision_filters_only_verification_edges(self):
        chosen = Ref("Decision", "pg10-selected")
        omitted = Ref("Decision", "pg10-other")
        with self.runtime() as (store, catalog):
            with store._transaction():
                for ref in (chosen, omitted):
                    catalog._execute(
                        "MATCH (a:Action {action_id:$action}) "
                        "CREATE (a)-[:VERIFIED_BY]->(:Decision {decision_id:$identity, "
                        "workspace_id:a.workspace_id, session_id:a.session_id, action_id:a.action_id, "
                        "revision_id:a.revision_id, action_revision:a.action_revision, "
                        "payload_hash:a.payload_hash, scope_id:a.scope_id}) "
                        "RETURN a.action_id AS id",
                        action=self.action.id, identity=ref.id,
                    )
            with store._read_transaction():
                report = observe_pack_routes(
                    catalog, self.action, depth_bound=1, decision_id=chosen.id, expected_scope=fixture.SCOPE,
                )
        self.assertEqual(report.limitations, ())
        self.assertEqual(set(report.edges), {
            RouteEdge(self.action, "EXECUTES", self.revision),
            RouteEdge(self.action, "VERIFIED_BY", chosen),
        })

    def test_expected_rule_dag_rejects_invalid_type_cycle_and_disconnection(self):
        coverage = Ref("RuleVersion", "devops:coverage_min@1")
        artifact = Ref("RuleVersion", "devops:artifact_matches@1")
        first = RouteEdge(coverage, "REQUIRES_RULE", artifact)
        second = RouteEdge(artifact, "REQUIRES_RULE", coverage)
        self.assertEqual(validate_pack_dependency_dag(coverage, (first,)), 1)
        for root, edges in (
            (coverage, (first, second)),
            (coverage, (RouteEdge(artifact, "DEPENDS_ON", coverage),)),
            (self.action, (first,)),
        ):
            with self.subTest(root=root, edges=edges), self.assertRaises(ValueError):
                validate_pack_dependency_dag(root, edges)
