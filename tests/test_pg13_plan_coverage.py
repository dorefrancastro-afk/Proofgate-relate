"""Compare durable documentary VERIFY evidence with an unpersisted current plan."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest
from uuid import uuid4

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, ResultStatus
from proofgate.coordinator import _SessionRuntime
from proofgate_approvals.pack_ledger import RevokePackApproval
from proofgate_execution.changes import PublishChange
from proofgate_execution.coordinator import ExecutionCoordinator
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactRequest
from proofgate_packs.catalog import CatalogCoordinator
from proofgate_revalidation.pack_shadow import compare_pack_revalidation, prepare_pack_revalidation_shadow
from proofgate_resolution.work_unit import WorkCut

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as document
import test_pg11_rule_coverage as fixture


class ShadowPlanCoverageTests(unittest.TestCase):
    def setUp(self):
        helper = fixture.RuleCoverageDigestsTests()
        self.addCleanup(helper.doCleanups)
        helper.setUp()
        self.helper, self.case = helper, helper.case
        self.actor = "publisher"
        self.grant = "fixture-coverage-source-publisher"
        self.case._write_inputs(document.authority(
            self.grant, self.grant + "-v1", self.actor, document.SCOPE, ["PUBLISH_SOURCE"],
        ), stamp=document.START)

    def _baseline(self, *, approval_changes=False):
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            self.helper._activate(owner, self.helper.pack)
            action = self.helper._propose(owner, document._draft(0))
            approval = self.case._approve(owner, action)
            original = self.case._verify(owner, action)
            self.assertEqual(original.status, "VALIDATED", original)
            self.case.instant = document.T1
            if approval_changes:
                self.case.submit(owner, RevokePackApproval(approval["approval_id"], document.SCOPE),
                                 "REVOKE_APPROVAL", document.REVIEWER)
                self.case._approve(owner, action)
        finally:
            owner.shutdown()
        return original

    def _publish(self, *, replaces_review=False):
        source = self.case.evidence(1)
        if not replaces_review:
            source = replace(source, source_id="unrelated-document",
                             source_version_id="unrelated-document-v1", supersedes=None)
        with SessionCatalog(self.case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            runtime.open()
            try:
                runtime.store.publish_source_version(source)
            finally:
                runtime.close()
        owner = ExecutionCoordinator.start_fixture(
            self.case.settings.config, clock=lambda: self.case.instant, anchors=self.case.settings.anchors,
            authority_sources=((self.actor, self.grant),), store_factory=VersionedStore,
        )
        try:
            reply = owner.submit(CommandEnvelope(
                uuid4().hex, owner.session.session_id, PublishChange(source.source_version_id),
            ), CommandContext(self.actor)).result(timeout=15)
            self.assertEqual(reply.status, ResultStatus.SUCCEEDED, reply.code)
            return reply.value
        finally:
            owner.shutdown()

    def _reference(self, event, *, compare_arms=False):
        case = self.case
        before = audit.native_audit(case.info.store_path)
        with SessionCatalog(case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                context = TrustedContext(info.workspace_id, info.session_id, document.AUTHOR,
                                         frozenset({document.SCOPE}), "ASSESS_IMPACT")
                request = PackImpactRequest(
                    event["event_id"], document.SCOPE, document.PACK,
                    WorkCut(case.instant, event["recorded_sequence"]), change_kind="SOURCE_PUBLICATION",
                )
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._read_transaction():
                    evaluate = compare_pack_revalidation if compare_arms else prepare_pack_revalidation_shadow
                    result = evaluate(
                        catalog, request, context, anchors=case.settings.anchors, clock=lambda: case.instant,
                        verify_sources=case.settings.authority_sources,
                    )
                    if compare_arms:
                        self.assertEqual((result.status, result.discrepancies), ("MATCH", ()))
                        self.assertFalse(result.selective.reused_check_ids)
                        result = result.exhaustive
            finally:
                runtime.close()
        self.assertEqual(audit.native_audit(case.info.store_path), before)
        self.assertEqual(result.reused_check_ids, ())
        return result

    def _comparison(self, result):
        (reference,) = result.reference
        self.assertEqual(reference.prepared.cut.effective_at, document.T1)
        self.assertEqual(len(result.recomputed_check_ids), 3)
        return {row.rule_id: row for row in reference.coverage_comparison}

    def test_stable_expected_plan_does_not_reuse(self):
        original = self._baseline()
        result = self._reference(self._publish(), compare_arms=True)
        self.assertEqual(result.mode, "FULL_FALLBACK_REFERENCE_PREPARED", result.limitations)
        self.assertEqual(result.reference[0].prior_verify.decision_id, original.decision_id)
        compared = self._comparison(result)
        self.assertEqual({row.status for row in compared.values()}, {"STABLE"})
        for row in compared.values():
            self.assertIsNotNone(row.historical_sha256)
            self.assertEqual(row.historical_sha256, row.expected_current_sha256)

    def test_replacement_approval_changes_its_coverage_and_that_of_its_dependent(self):
        self._baseline(approval_changes=True)
        result = self._reference(self._publish(), compare_arms=True)
        self.assertEqual(result.mode, "FULL_FALLBACK_REFERENCE_PREPARED", result.limitations)
        compared = self._comparison(result)
        self.assertEqual({key: row.status for key, row in compared.items()},
                         {fixture.EXACT: "STABLE", fixture.APPROVAL: "CHANGED", fixture.DEPENDENT: "CHANGED"})
        for key in (fixture.APPROVAL, fixture.DEPENDENT):
            self.assertIsNotNone(compared[key].expected_current_sha256)
            self.assertNotEqual(compared[key].expected_current_sha256, compared[key].historical_sha256)

    def test_superseded_document_selection_reports_incomplete(self):
        self._baseline()
        result = self._reference(self._publish(replaces_review=True))
        self.assertTrue(result.impact.complete, result.impact.limitations)
        self.assertEqual(result.mode, "FULL_REFERENCE_INCOMPLETE", result.limitations)
        compared = self._comparison(result)
        self.assertTrue(all(row.status == "INCOMPLETE" and row.expected_current_sha256 is None
                            and row.reason == "CURRENT_PLAN_COVERAGE_UNPROVEN"
                            for row in compared.values()))
        self.assertIsNotNone(compared[fixture.EXACT].historical_sha256)

    def _replace_historical_coverage(self, original, replacement):
        with SessionCatalog(self.case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                store = runtime.store
                view = store.versioned_catalog(info.workspace_id)
                with store._transaction():
                    (saved,) = view._execute(
                        "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,decision_id:$decision}) "
                        "RETURN d.evaluation_contract_json AS proof",
                        decision=original.decision_id,
                    )
                    proof = json.loads(saved["proof"])
                    section = proof.pop("verify_rule_coverage")
                    if replacement == "wrong-digest":
                        section["rules"][0]["coverage_sha256"] = "0" * 64
                        proof["verify_rule_coverage"] = section
                    else:
                        proof.pop("verify_temporal_evidence", None)
                    raw = document.canonical(proof)
                    view._execute(
                        "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,decision_id:$decision}) "
                        "SET d.evaluation_contract_json=$proof, d.evaluation_contract_sha256=$digest RETURN 1 AS saved",
                        decision=original.decision_id, proof=raw.decode(), digest=sha256(raw).hexdigest(),
                    )
            finally:
                runtime.close()

    def test_legacy_verify_without_coverage_section_recomputes(self):
        original = self._baseline()
        self._replace_historical_coverage(original, "absent")
        result = self._reference(self._publish())
        self.assertEqual(result.mode, "FULL_FALLBACK_REFERENCE_PREPARED", result.limitations)
        self.assertTrue(all(row.status == "INCOMPLETE" and row.historical_sha256 is None
                            and row.expected_current_sha256 is not None
                            and row.reason == "HISTORICAL_COVERAGE_UNPROVEN"
                            for row in self._comparison(result).values()))

    def test_discordant_durable_coverage_stops_reference(self):
        original = self._baseline()
        self._replace_historical_coverage(original, "wrong-digest")
        result = self._reference(self._publish())
        self.assertEqual((result.mode, result.reference, result.recomputed_check_ids), ("REVIEW_REQUIRED", (), ()))
        self.assertIn("PRIOR_VERIFY_COVERAGE_INTEGRITY", result.limitations)
