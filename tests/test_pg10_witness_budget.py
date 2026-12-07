"""Bound a small documentary graph with two witnesses that share steps."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedCatalog
from proofgate_provenance.pack_coverage import (
    PackRouteComparison, compare_pack_routes, validate_complete_verify_routes,
)
from proofgate_provenance.pack_routes import observe_pack_routes
from proofgate_provenance.routes import RouteEdge, _adjacency, _terminal_paths


class WitnessBudgetTests(TestCase):
    def setUp(self):
        self.root = Ref("Action", "document-publication")
        revision = Ref("ActionRevision", "document-revision")
        decision = Ref("Decision", "document-decision")
        check = Ref("CheckResult", "document-review")
        revision_edge = RouteEdge(self.root, "EXECUTES", revision)
        decision_edge = RouteEdge(self.root, "VERIFIED_BY", decision)
        check_edge = RouteEdge(decision, "DEPENDS_ON", check)
        source_a = RouteEdge(check, "DEPENDS_ON", Ref("SourceVersion", "document-review-a"))
        source_b = RouteEdge(check, "DEPENDS_ON", Ref("SourceVersion", "document-review-b"))
        self.edges = tuple(sorted((revision_edge, decision_edge, check_edge, source_a, source_b)))
        self.paths = tuple(sorted(((revision_edge,), (decision_edge, check_edge, source_a),
                                   (decision_edge, check_edge, source_b))))
        self.catalog = VersionedCatalog(SimpleNamespace(_session_id="document-session", _in_transaction=True),
                                        "document-workspace")
        self.options = {"expected_scope": "DOCUMENTS", "decision_id": decision.id}

    def read_edges(self, catalog, root, scope, decision, limits, observed):
        self.assertIs(catalog, self.catalog)
        self.assertEqual((root, scope, decision), (self.root, *self.options.values()))
        self.assertEqual(limits[:2], (3, 2000))
        self.assertLessEqual(len(self.edges), limits[2])
        observed.extend(self.edges)

    def test_exact_budget_counts_every_occurrence_of_shared_edges(self):
        self.assertEqual((len(self.edges), sum(map(len, self.paths))), (5, 7))
        with patch("proofgate_provenance.pack_routes._walk", side_effect=self.read_edges):
            observed = compare_pack_routes(self.catalog, self.root, self.edges, max_edges=7, **self.options)
        self.assertTrue(observed.complete)
        self.assertEqual(observed.validated_paths, self.paths)

    def test_all_graph_edges_can_fit_without_certifying_partial_witnesses(self):
        with patch("proofgate_provenance.pack_routes._walk", side_effect=self.read_edges):
            for limit in (5, 6):
                with self.subTest(limit=limit):
                    observed = compare_pack_routes(self.catalog, self.root, self.edges, max_edges=limit, **self.options)
                    self.assertFalse(observed.complete)
                    self.assertEqual(observed.observed_edges, self.edges)
                    self.assertEqual(observed.missing_edges, ())
                    self.assertEqual(observed.validated_paths, ())
                    self.assertIn("ROUTE_TRUNCATED", observed.limitations)

    def test_persisted_paths_use_the_same_cumulative_budget(self):
        recorded = PackRouteComparison(expected_edges=self.edges, observed_edges=self.edges,
                                       validated_paths=self.paths)
        subject = {"action_id": self.root.id, "revision_id": "document-revision",
                   "decision_id": "document-decision"}
        for limit in (6, 7, 8):
            with self.subTest(limit=limit):
                if limit < 7:
                    with self.assertRaisesRegex(ValueError, "^ROUTE_TRUNCATED$"):
                        validate_complete_verify_routes(recorded, max_edges=limit, **subject)
                else:
                    validate_complete_verify_routes(recorded, max_edges=limit, **subject)
        self.assertEqual(recorded.validated_paths, self.paths)

    def test_route_observer_withholds_every_witness_on_truncation(self):
        with patch("proofgate_provenance.pack_routes._walk", side_effect=self.read_edges):
            observed = observe_pack_routes(self.catalog, self.root, depth_bound=3, max_edges=6, **self.options)
        self.assertEqual((observed.edges, observed.paths, observed.limitations),
                         (self.edges, (), ("ROUTE_TRUNCATED",)))

    def test_legacy_builder_still_has_the_same_default_output(self):
        graph = _adjacency(self.root, self.edges)
        self.assertEqual(_terminal_paths(self.root, graph, terminal=lambda node: not graph[node]), self.paths)
