"""Verify archival route corroboration before a private impact read credits coverage."""

from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from proofgate_evaluation.pack_decisions import _digest, _json
from proofgate_evaluation.persistence import _encode_edges
from proofgate_graph.history import Ref
from proofgate_impact import pack_impact
from proofgate_provenance.pack_coverage import PackRouteComparison
from proofgate_provenance.routes import RouteEdge


class ArchivedImpactWitnessTests(TestCase):
    def setUp(self):
        cut_at = "2026-11-22T12:00:01Z"
        self.record = {
            "workspace_id": "doc-workspace", "session_id": "doc-session", "scope_id": "DOCUMENTS",
            "action_id": "doc-action", "revision_id": "doc-revision", "action_revision": 2,
            "decision_id": "doc-decision", "decision_sequence": 1, "payload_hash": "4" * 64,
            "coverage_status": "COMPLETE", "evaluation_operation": "VERIFY",
            "evaluator_version": "proofgate.declarative.v2", "evaluated_at": cut_at, "effective_at": cut_at,
            "knowledge_cutoff_sequence": 14,
        }
        root = Ref("Action", self.record["action_id"])
        decision = Ref("Decision", self.record["decision_id"])
        revision = RouteEdge(root, "EXECUTES", Ref("ActionRevision", self.record["revision_id"]))
        evaluation = RouteEdge(root, "VERIFIED_BY", decision)
        check = Ref("CheckResult", "doc-check")
        support = RouteEdge(decision, "DEPENDS_ON", check)
        edges = (revision, evaluation, support)
        paths = ((revision,), (evaluation, support))
        self.coverage = PackRouteComparison(expected_edges=edges, observed_edges=edges, validated_paths=paths)
        self.check = {"check_id": check.id, "outcome": "PASS"}
        self.proof = {
            "version": 1, "record": self.record,
            "checks": [[check.id, _digest(_json(self.check))]], "limitations": [],
            "expected": _encode_edges(edges), "observed": _encode_edges(edges),
            "paths": [_encode_edges(path) for path in paths],
        }

    def read(self, proof, coverage=None):
        raw = _json(proof)
        saved = self.record | {"evaluation_contract_json": raw, "evaluation_contract_sha256": _digest(raw)}
        catalog = object()
        scope = self.record["scope_id"]
        limits = pack_impact.PackImpactLimits()
        with patch.object(pack_impact, "compare_pack_routes", return_value=coverage or self.coverage) as observe:
            with patch.object(pack_impact, "read_pack_route_ref", return_value=self.check) as read_check:
                result = pack_impact._decision_proof(catalog, saved, scope, limits)
        observe.assert_called_once_with(
            catalog, Ref("Action", self.record["action_id"]), self.coverage.expected_edges,
            expected_scope=scope, decision_id=self.record["decision_id"], max_nodes=limits.max_nodes,
            max_edges=limits.max_edges,
        )
        read_check.assert_called_once_with(catalog, Ref("CheckResult", self.check["check_id"]), expected_scope=scope)
        return result

    def test_exact_archive_preserves_complete_coverage(self):
        self.assertEqual(self.read(self.proof), set())

    def test_archive_must_retain_native_routes_links_and_coordinates(self):
        paths = self.proof["paths"]
        variants = {
            "missing routes": {key: value for key, value in self.proof.items() if key != "paths"},
            "fewer routes": self.proof | {"paths": paths[:1]},
            "repeated route": self.proof | {"paths": paths + paths[:1]},
            "different links": self.proof | {"observed": self.proof["observed"][:-1]},
            "missing cut": self.proof | {"record": {key: value for key, value in self.record.items()
                                                   if key != "knowledge_cutoff_sequence"}},
            "missing decision": self.proof | {"record": {key: value for key, value in self.record.items()
                                                        if key != "decision_id"}},
        }
        for name, proof in variants.items():
            with self.subTest(name=name):
                self.assertEqual(self.read(proof), {"STORED_COVERAGE_INCOMPLETE"})

    def test_archived_routes_cannot_override_incomplete_native_coverage(self):
        truncated = replace(self.coverage, validated_paths=(), limitations=("ROUTE_TRUNCATED",))
        self.assertEqual(self.read(self.proof, truncated), {"ROUTE_TRUNCATED", "STORED_COVERAGE_INCOMPLETE"})
