"""Validate VERIFY dependency coordinates through the existing read-only comparison."""

from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedCatalog
from proofgate_provenance.pack_coverage import compare_pack_routes
from proofgate_provenance.routes import RouteEdge


class VerifyCheckCoordinatesTests(TestCase):
    def setUp(self):
        self.root = Ref("Decision", "publish-document-verify")
        self.check = Ref("CheckResult", "document-approval")
        self.prerequisite = Ref("CheckResult", "document-digest")
        self.outgoing = {self.root.id: (self.check,), self.check.id: (self.prerequisite,)}
        self.relations = {}
        self.observed_records = {}
        self.decision_id = None
        self.expected = (
            RouteEdge(self.root, "DEPENDS_ON", self.check),
            RouteEdge(self.check, "DEPENDS_ON", self.prerequisite),
        )
        coords = {
            "workspace_id": "f" * 32, "session_id": "document-session", "scope_id": "DOCUMENTS",
            "action_id": "publish-document", "revision_id": "f" * 32,
            "action_revision": 1, "payload_hash": "a" * 64, "decision_id": self.root.id,
            "evaluator_version": "proofgate.declarative.v2", "evaluated_at": "2026-11-22T12:00:00Z",
            "effective_at": "2026-11-22T12:00:00Z", "knowledge_cutoff_sequence": 0,
        }
        self.records = {
            self.root.id: coords | {"evaluation_operation": "VERIFY"},
            **{ref.id: coords | {"check_id": ref.id} for ref in (self.check, self.prerequisite)},
        }
        self.labels = {ref.id: ref.label for ref in (self.root, self.check, self.prerequisite)}
        store = SimpleNamespace(_session_id=coords["session_id"], _in_transaction=True)
        self.catalog = VersionedCatalog(store, coords["workspace_id"])

    def row(self, identity):
        return {"labels": [self.labels[identity]], "record": self.records[identity]}

    def read_rows(self, query, **parameters):
        if "AS observed" in query:
            return []
        identity = parameters["identity"]
        if "type(r) AS relation" in query:
            return [
                self.row(ref.id) | {
                    "relation": self.relations.get((identity, ref.id), "DEPENDS_ON"),
                    "record": self.observed_records.get((identity, ref.id), self.records[ref.id]),
                }
                for ref in self.outgoing.get(identity, ())
            ]
        return [self.row(identity)] if identity in self.records else []

    def read(self):
        with patch.object(self.catalog, "_execute", side_effect=self.read_rows):
            return compare_pack_routes(self.catalog, self.root, self.expected, expected_scope="DOCUMENTS",
                                       decision_id=self.decision_id)

    def assert_integrity_abstention(self):
        result = self.read()
        self.assertFalse(result.complete)
        self.assertEqual(result.validated_paths, ())
        self.assertIn("ROUTE_INTEGRITY_ERROR", result.limitations)

    def test_same_verify_cut_includes_both_the_check_and_its_prerequisite(self):
        result = self.read()
        self.assertTrue(result.complete)
        self.assertEqual(result.validated_paths, (self.expected,))

    def test_mismatched_check_coordinates_prevent_a_witness_with_same_native_ids(self):
        for ref in (self.check, self.prerequisite):
            variants = (
                ("decision_id", "another-decision"), ("action_id", "another-action"),
                ("revision_id", "0" * 32), ("payload_hash", "b" * 64),
                ("action_revision", True), ("knowledge_cutoff_sequence", 0.0),
                ("knowledge_cutoff_sequence", 1), ("effective_at", "2026-11-22T12:01:00Z"),
                ("evaluator_version", "other-evaluator"),
            )
            for field, other in variants:
                with self.subTest(ref=ref.id, field=field, kind=type(other).__name__):
                    original = self.records[ref.id]
                    self.records[ref.id] = original | {field: other}
                    try:
                        self.assert_integrity_abstention()
                    finally:
                        self.records[ref.id] = original

    def test_missing_coordinates_do_not_match_each_other(self):
        self.records[self.root.id].pop("evaluation_operation")
        for record in self.records.values():
            record.pop("effective_at")
        self.assert_integrity_abstention()

    def test_missing_dependency_keeps_missing_diagnostic_and_no_witness(self):
        self.outgoing[self.check.id] = ()
        self.records.pop(self.prerequisite.id)
        result = self.read()
        self.assertFalse(result.complete)
        self.assertIn("MISSING_DEPENDENCY", result.limitations)
        self.assertIn("EVIDENCE_MISSING", result.limitations)
        self.assertEqual(result.mismatched_refs, (self.prerequisite,))
        self.assertEqual(result.validated_paths, ())

    def test_duplicate_dependency_remains_an_integrity_error(self):
        self.outgoing[self.check.id] *= 2
        self.assert_integrity_abstention()

    def include_revision_routes(self):
        decision = self.root
        coords = self.records[decision.id]
        action = Ref("Action", coords["action_id"])
        revision = Ref("ActionRevision", coords["revision_id"])
        canonical = '{"publication":"neutral"}'
        digest = sha256(canonical.encode()).hexdigest()
        for record in self.records.values():
            record["payload_hash"] = digest
        self.records[action.id] = dict(coords)
        self.records[revision.id] = {
            key: coords[key] for key in ("workspace_id", "session_id", "scope_id", "revision_id", "payload_hash")
        } | {"canonical_payload": canonical, "revision": 1}
        self.labels.update({action.id: "Action", revision.id: "ActionRevision"})
        self.outgoing.update({action.id: (revision, decision), decision.id: (self.check, revision),
                              self.check.id: (self.prerequisite, revision)})
        self.relations.update({(action.id, revision.id): "EXECUTES", (action.id, decision.id): "VERIFIED_BY"})
        self.expected += (
            RouteEdge(action, "EXECUTES", revision), RouteEdge(action, "VERIFIED_BY", decision),
            RouteEdge(decision, "DEPENDS_ON", revision), RouteEdge(self.check, "DEPENDS_ON", revision),
        )
        self.root, self.decision_id = action, decision.id
        return decision, revision

    def test_native_revision_coordinates_keep_same_verify_paths(self):
        self.include_revision_routes()
        result = self.read()
        self.assertTrue(result.complete)
        self.assertEqual({edge for path in result.validated_paths for edge in path}, set(self.expected))

    def test_revision_mismatch_on_any_observed_edge_prevents_certification(self):
        decision, revision = self.include_revision_routes()
        for source, target, field in (
            (self.root, decision, "action_revision"),
            (self.root, revision, "revision"),
            (decision, revision, "revision"),
            (self.check, revision, "revision"),
        ):
            key = (source.id, target.id)
            for revision_number in (2, True, 1.0, None):
                with self.subTest(source=source, target=target, revision_number=revision_number):
                    self.observed_records[key] = self.records[target.id] | {field: revision_number}
                    self.assert_integrity_abstention()
            self.observed_records.pop(key)
