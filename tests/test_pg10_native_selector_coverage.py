"""Corroborate selector causality through the existing native VERIFY graph."""

from hashlib import sha256
import json
import unittest
from unittest.mock import patch

import relate

from proofgate_evaluation import pack_decisions
from proofgate_graph.schema_v2 import read_graph
from proofgate_graph.validation import utc_time

import test_pg11_native_selector_chain as chain
import test_pg13_native_selector_history as history


def _source_ref(source):
    return {"label": "SourceVersion", "id": source.source_version_id}


def _selector_record(check, depth, child, parent, field):
    return {
        "check": {"label": "CheckResult", "id": check},
        "input_slot": "observed",
        "depth": depth,
        "child_type": child.kind.lower(),
        "parent_type": parent.kind.lower(),
        "selector_field": field,
        "child": _source_ref(child),
        "parent": _source_ref(parent),
        "child_sha256": child.content_hash,
        "parent_sha256": parent.content_hash,
    }


class NativeSelectorCoverageTests(unittest.TestCase):
    def _native(self, case, action, saved):
        info = case.info
        path = info.store_path
        digest = sha256(path.read_bytes()).digest()
        parameters = {
            "workspace": info.workspace_id, "session": info.session_id, "scope": action.scope_id,
            "action": action.action_id, "decision": saved.decision_id, "rule": "exact_document_review",
        }
        with relate.connect(str(path), read_only=True) as connection:
            (row,) = connection.execute(
                "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action})"
                "-[:VERIFIED_BY]->(d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope,"
                "decision_id:$decision})-[:DEPENDS_ON]->(c:CheckResult {rule_id:$rule}) "
                "RETURN a.current_decision_id AS current, properties(d) AS decision, properties(c) AS check",
                parameters,
            ).data()
            check = row["check"]
            sources = connection.execute(
                "MATCH (c:CheckResult {workspace_id:$workspace,session_id:$session,scope_id:$scope,check_id:$check})"
                "-[:DEPENDS_ON]->(s:SourceVersion) RETURN s.source_version_id AS id, s.workspace_id AS workspace, "
                "s.session_id AS session, s.scope_id AS scope, s.content_hash AS sha256 ORDER BY id",
                {"workspace": info.workspace_id, "session": info.session_id, "scope": action.scope_id,
                 "check": check["check_id"]},
            ).data()
            graph = read_graph(connection.execute, info.session_id, info.workspace_id, preview=True)
            ledger = graph.ledger()
            self.assertEqual((ledger["receipts"], ledger["effects"], ledger["idempotency_keys"]), (0, 0, 0))
            self.assertEqual(connection.execute(
                "MATCH (:SourceVersion)-[e:DEPENDS_ON]->(:SourceVersion) RETURN count(e) AS total",
            ).data(), [{"total": 0}])
        self.assertEqual(sha256(path.read_bytes()).digest(), digest)

        self.assertEqual(row["current"], saved.decision_id)
        decision = row["decision"]
        self.assertEqual(decision["evaluation_operation"], "VERIFY")
        self.assertEqual(
            (check["workspace_id"], check["session_id"], check["scope_id"], check["decision_id"],
             check["action_id"], check["revision_id"], check["payload_hash"], check["effective_at"],
             check["knowledge_cutoff_sequence"]),
            (info.workspace_id, info.session_id, action.scope_id, saved.decision_id,
             action.action_id, action.revision_id, action.payload_hash, saved.effective_at,
             saved.knowledge_cutoff_sequence),
        )
        raw = decision["evaluation_contract_json"]
        self.assertEqual(sha256(raw.encode()).hexdigest(), decision["evaluation_contract_sha256"])
        return json.loads(raw), check, sources

    def _assert_causal_sources(self, case, action, saved, *, index_end=chain.INDEX_END):
        self.assertEqual(saved.status, "VALIDATED")
        self.assertTrue(saved.coverage.complete)
        proof, check, observed = self._native(case, action, saved)
        self.assertEqual((proof["version"], proof["coverage_contract_version"]), (1, 2))
        review, registry, index = chain.selector_chain_sources(index_end=index_end)
        self.assertEqual(proof["selector_dependencies"], [
            _selector_record(check["check_id"], 0, review, registry, "review_source_id"),
            _selector_record(check["check_id"], 1, registry, index, "registry_source_id"),
        ])
        expected = [{
            "id": source.source_version_id, "workspace": None,
            "session": case.info.session_id, "scope": action.scope_id, "sha256": source.content_hash,
        } for source in sorted((review, registry, index), key=lambda item: item.source_version_id)]
        self.assertEqual(observed, expected)

        for source in (review, registry, index):
            dependency = ["CheckResult", check["check_id"], "DEPENDS_ON", "SourceVersion", source.source_version_id]
            self.assertIn(dependency, proof["expected_at_plan"])
            self.assertIn(dependency, proof["observed"])
            self.assertIn([
                ["Action", action.action_id, "VERIFIED_BY", "Decision", saved.decision_id],
                ["Decision", saved.decision_id, "DEPENDS_ON", "CheckResult", check["check_id"]],
                dependency,
            ], proof["paths"])
        operator_refs = json.loads(check["check_result_json"])["input_refs"]
        self.assertEqual(operator_refs, [_source_ref(review)])
        return proof

    def test_native_verify_covers_resolved_selector_ancestors_and_reopens(self):
        case, action, saved = chain.run_selector_chain_verify(self)
        self._assert_causal_sources(case, action, saved)
        (prior,) = history._read_prior(self, case, action, (utc_time(chain.INDEX_END),))
        self.assertEqual((prior.status, prior.decision_id, prior.selector_chain_status),
                         ("MATCHED_INCOMPLETE", saved.decision_id, "MATCHED"))

    def test_resolved_ancestor_is_a_dependency_even_without_a_finite_bound(self):
        case, action, saved = chain.run_selector_chain_verify(self, index_end=None)
        proof = self._assert_causal_sources(case, action, saved, index_end=None)
        diagnostic = proof["verify_selector_chain_diagnostics"]
        self.assertTrue(diagnostic["chains"])
        self.assertTrue(all(item["status"] == "INCOMPLETE" for item in diagnostic["chains"]))

    def test_missing_selector_root_cannot_claim_complete_coverage_or_route(self):
        case, action, saved = chain.run_selector_chain_verify(self, include_index=False)
        self.assertEqual(saved.status, "REVIEW_REQUIRED")
        self.assertFalse(saved.coverage.complete)
        proof, check, sources = self._native(case, action, saved)
        self.assertEqual((proof["version"], proof["coverage_contract_version"]), (1, 2))
        self.assertEqual(proof["selector_dependencies"], [])
        self.assertEqual(proof["plan_limitations"], [{
            "code": "SELECTOR_DEPENDENCY_UNPROVEN", "rule_id": "exact_document_review",
            "rule_version": 1, "input_slot": "observed",
        }])
        self.assertEqual((check["outcome"], sources), ("UNKNOWN", []))

    def test_legacy_verify_proof_reopens_without_backfilling_ancestor_edges(self):
        build = pack_decisions.build_pack_coverage_plan

        def legacy_plan(*args, **kwargs):
            kwargs.update(selector_links=(), evidence_requests=())
            return build(*args, **kwargs)

        with patch.object(pack_decisions, "build_pack_coverage_plan", side_effect=legacy_plan):
            case, action, saved = chain.run_selector_chain_verify(self)
        self.assertEqual(saved.status, "VALIDATED")
        proof, _, sources = self._native(case, action, saved)
        self.assertEqual(proof["version"], 1)
        self.assertNotIn("coverage_contract_version", proof)
        self.assertNotIn("selector_dependencies", proof)
        self.assertEqual([item["id"] for item in sources], [chain.REVIEW_ID])

        (prior,) = history._read_prior(self, case, action, (utc_time(chain.INDEX_END),))
        self.assertEqual((prior.status, prior.decision_id, prior.selector_chain_status),
                         ("MATCHED_INCOMPLETE", saved.decision_id, "MATCHED"))
        self.assertEqual(self._native(case, action, saved)[0], proof)
