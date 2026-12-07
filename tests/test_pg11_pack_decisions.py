"""Verify native persistence at one owner cut with no effects."""

from dataclasses import replace
import unittest
from unittest.mock import patch

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import pack_check_ids, persist_pack_evaluation, read_current_pack_verify
from proofgate_evaluation.pack_preparation import BoundEvidenceSource, prepare_pack_evaluation
from proofgate_proposals.pack_actions import read_action
from proofgate_provenance.pack_contract import EvidenceCut, build_pack_coverage_plan
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

import test_pg11_pack_preparation as fixture


DECISION = "pg11-writer-fixture-decision"
AUTHORITY = "pg11-writer-verify-v1"


class PackDecisionWriterTests(unittest.TestCase):
    def setUp(self):
        case = fixture.PreparePackEvaluationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.publish(fixture.source("pg11-writer-verify", AUTHORITY, "AUTHORITY", {
            "actor_id": fixture.ACTOR, "operations": ["VERIFY"],
        }))
        self.case = case

    def prepare_action(self, *, report=True):
        if report:
            self.case.report(fixture._DEP102_BINDING)
        self.action, self.plan = self.case.action_and_plan(
            "devops", "deploy_application", fixture._DEP102, approvals=True,
        )

    def write(self, *, principal=fixture.ACTOR, max_edges=6000, alter_contract=lambda contract: contract):
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._transaction():
                cut = owner_cut(EvidenceReader(store), lambda: fixture.T0)
                action = read_action(catalog, self.action.action_id, fixture.SCOPE)
                prepared = prepare_pack_evaluation(
                    catalog, action, self.plan, cut, self.case.anchors,
                    sources=(BoundEvidenceSource("test_report", "pg11-ci"),),
                    required_binding=fixture._DEP102_BINDING,
                )
                evidence_cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id,
                                           self.plan.effective_at, cut.recorded_sequence)
                contract = build_pack_coverage_plan(
                    action, self.plan, DECISION, pack_check_ids(self.plan, DECISION),
                    evidence=dict(prepared.evidence), evidence_cut=evidence_cut, approvals=prepared.approval_snapshot,
                    approval_grants=dict(prepared.approval_grants), required_binding=fixture._DEP102_BINDING,
                )
                return persist_pack_evaluation(catalog, prepared, alter_contract(contract),
                                               principal_id=principal, authority_ids=(AUTHORITY,), max_edges=max_edges)

    def rows(self):
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._read_transaction():
                return catalog._execute(
                    "MATCH (a:Action {action_id:$action}) "
                    "OPTIONAL MATCH (a)-[:VERIFIED_BY]->(d:Decision) "
                    "OPTIONAL MATCH (d)-[:DEPENDS_ON]->(c:CheckResult) "
                    "RETURN properties(a) AS action, properties(d) AS decision, properties(c) AS check "
                    "ORDER BY c.check_id",
                    action=self.action.action_id,
                )

    def test_native_complete_result_reopens_and_retry_is_exact(self):
        self.prepare_action()
        result = self.write()
        self.assertEqual(result.status, "VALIDATED")
        self.assertTrue(result.coverage.complete)
        self.assertFalse(result.replayed)
        original = self.rows()
        self.assertEqual(len(original), 4)
        self.assertEqual({row["action"]["current_decision_id"] for row in original}, {DECISION})
        self.assertEqual({row["decision"]["revision_id"] for row in original}, {self.action.revision_id})
        self.assertEqual({row["decision"]["payload_hash"] for row in original}, {self.action.payload_hash})
        self.assertTrue(original[0]["decision"]["evaluation_contract_sha256"])
        self.assertEqual({row["check"]["outcome"] for row in original}, {"PASS"})
        retry = self.write()
        self.assertTrue(retry.replayed)
        self.assertEqual(retry.status, result.status)
        self.assertEqual(retry.decision_id, result.decision_id)
        self.assertEqual(self.rows(), original)
        self.assertEqual(fixture.native_audit(self.case.info.store_path)["counts"]["SimulatedExecution"], 0)

    def test_incomplete_expected_or_observed_routes_do_not_validate(self):
        for report, max_edges in ((False, 6000), (True, 1)):
            with self.subTest(report=report, max_edges=max_edges):
                # Each variant uses a clean fixture.
                if report:
                    self.setUp()
                self.prepare_action(report=report)
                result = self.write(max_edges=max_edges)
                self.assertFalse(result.coverage.complete)
                self.assertEqual(result.status, "REVIEW_REQUIRED")
                self.assertEqual(self.rows()[0]["decision"]["status"], "REVIEW_REQUIRED")

    def test_write_conflict_and_tampered_stored_check_do_not_grant(self):
        self.prepare_action()
        self.assertEqual(self.write().status, "VALIDATED")
        with self.assertRaisesRegex(CommandRejected, "VERSION_CONFLICT"):
            self.write(principal="fixture-different-operator")
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._transaction():
                catalog._execute(
                    "MATCH (c:CheckResult {check_id:$id}) SET c.outcome='FAIL' RETURN c.check_id AS id",
                    id=pack_check_ids(self.plan, DECISION)["coverage_min", 1],
                )
        with self.assertRaisesRegex(CommandRejected, "EVIDENCE_INTEGRITY"):
            self.write()
        self.assertEqual(len(self.rows()), 4)
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._read_transaction():
                cut = owner_cut(EvidenceReader(store), lambda: fixture.T0)
                with self.assertRaisesRegex(CommandRejected, "EVIDENCE_INTEGRITY"):
                    read_current_pack_verify(catalog, self.action.action_id, fixture.SCOPE, cut)

    def test_compare_exception_rolls_back_native_checks_decision_and_pointer(self):
        self.prepare_action()
        with patch("proofgate_evaluation.pack_decisions.compare_pack_routes",
                   side_effect=RuntimeError("fixture interrupted after staging")):
            with self.assertRaisesRegex(RuntimeError, "fixture interrupted"):
                self.write()
        observed = self.rows()
        self.assertEqual(len(observed), 1)
        self.assertIsNone(observed[0]["decision"])
        self.assertIsNone(observed[0]["check"])
        self.assertIsNone(observed[0]["action"].get("current_decision_id"))
        self.assertEqual(observed[0]["action"]["state"], "PROPOSED")
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._read_transaction():
                self.assertEqual(catalog._execute("MATCH (c:CheckResult) RETURN count(c) AS total"),
                                 [{"total": 0}])

    def test_foreign_cut_rejected_before_write(self):
        self.prepare_action()
        with self.assertRaisesRegex(CommandRejected, "EVALUATION_CONTRACT_MISMATCH"):
            self.write(alter_contract=lambda contract: replace(
                contract, cut=replace(contract.cut, knowledge_cutoff_sequence=0),
            ))
        self.assertIsNone(self.rows()[0]["decision"])
