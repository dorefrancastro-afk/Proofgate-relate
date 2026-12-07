"""Focused PG-13 observation and fresh rule schedule on a disposable ledger."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate.storage import StoreUnavailable
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_actions import read_action
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_revalidation.pack_original_verify import _inspect_prior_verify
from proofgate_revalidation.pack_shadow import prepare_pack_revalidation_shadow
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as document
import test_pg12_pack_impact as fixtures


class NativeVerifyAnchorTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.NativeDocumentImpactTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case = fixture.case
        # A known future version fixes a finite recheck boundary for the
        # original pinned document without replacing it at the read cut.
        future = replace(self.case.evidence(0), source_version_id="fixture-future-document",
                         valid_from=document.T1.isoformat().replace("+00:00", "Z"))
        self.case._write_inputs(future, stamp=document.START)
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            self.case.submit(owner, ActivatePack(fixture.pack, document.SCOPE, None),
                             "PUBLISH_PACK", document.PUBLISHER)
            draft = ProposePackAction(document.PACK, document.SCOPE, document.ACTION, document._draft(0))
            self.action = self.case.submit(owner, draft, "PROPOSE")
            self.case._approve(owner, self.action)
            self.publication = self.case.submit(
                owner, ActivatePack(fixture._added_rule(), document.SCOPE, 1, document.T1),
                "PUBLISH_PACK", document.PUBLISHER,
            )
            self.assertEqual(self.case._verify(owner, self.action).status, "VALIDATED")
        finally:
            owner.shutdown()
        self.case.instant = document.T1
        self.new_rule = fixture.typed_rule

    def _reference(self, *, cut=None, foreign_session=False, grant=True):
        case = self.case
        with SessionCatalog(case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                context = TrustedContext(info.workspace_id, "foreign-session" if foreign_session else info.session_id,
                                         document.AUTHOR, frozenset({document.SCOPE}), "ASSESS_IMPACT")
                expected = cut or WorkCut(case.instant, EvidenceReader(runtime.store).cutoff())
                request = PackImpactRequest(
                    self.publication["event_id"], document.SCOPE, document.PACK, expected,
                )
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._read_transaction():
                    return prepare_pack_revalidation_shadow(
                        catalog, request, context, anchors=case.settings.anchors, clock=lambda: case.instant,
                        verify_sources=case.settings.authority_sources if grant else {},
                    )
            finally:
                runtime.close()

    def _original(self):
        with relate.connect(str(self.case.info.store_path), read_only=True) as native:
            (row,) = native.execute(
                "MATCH (d:Decision) RETURN properties(d) AS saved",
            ).data()
        return row["saved"]

    def _prior_at(self, instant):
        case = self.case
        with SessionCatalog(case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                reader = EvidenceReader(runtime.store)
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._read_transaction():
                    action = read_action(catalog, self.action.action_id, self.action.scope_id)
                    return _inspect_prior_verify(catalog, reader, action, WorkCut(instant, reader.cutoff()),
                                                 case.settings.anchors, PackImpactLimits())
            finally:
                runtime.close()

    def _alter_fixture_observation(self, field):
        original = self._original()
        proof = json.loads(original["evaluation_contract_json"])
        observation = proof["verify_check_observation"]
        if field == "legacy":
            del proof["verify_check_observation"]
            proof.pop("verify_rule_coverage", None)
            proof.pop("verify_temporal_evidence", None)
        elif field == "unproven":
            observation.update(reason="ORIGINAL_VERIFY_UNPROVEN", checks=[], verify_authority=[])
            if "verify_rule_coverage" in proof:
                proof["verify_rule_coverage"].update(cut=None, rules=[], reason="ORIGINAL_VERIFY_UNPROVEN")
            proof.pop("verify_temporal_evidence", None)
        elif field == "missing-temporal":
            del proof["verify_temporal_evidence"]
        elif field == "legacy-temporal":
            proof["verify_temporal_evidence"] = {"version": 1, "reuse_evidence": "INCOMPLETE"}
        elif field == "boundary":
            temporal = proof["verify_temporal_evidence"]
            exact = next(item for item in temporal["rules"] if item["rule_id"] == "exact_document_review")
            self.assertIsNotNone(exact["recheck_at"])
            exact["recheck_at"] = (document.T1 + timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
        elif field == "decision-temporal":
            proof["verify_temporal_evidence"]["decision"]["id"] = "different-native-decision"
        elif field == "authority":
            observation["verify_authority"][0]["sha256"] = "0" * 64
        else:
            observation["checks"][0]["anchor"]["row_sha256"] = "1" * 64
        raw = document.canonical(proof)
        # Seed a mismatched record only inside this disposable test store.
        with SessionCatalog(self.case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                store = runtime.store
                view = store.versioned_catalog(info.workspace_id)
                with store._transaction():
                    view._execute(
                        "MATCH (d:Decision {workspace_id:$workspace,session_id:$session,decision_id:$decision}) "
                        "SET d.evaluation_contract_json=$proof, d.evaluation_contract_sha256=$digest RETURN 1 AS saved",
                        decision=original["decision_id"], proof=raw.decode(), digest=sha256(raw).hexdigest(),
                    )
            finally:
                runtime.close()

    def test_exact_original_cut_keeps_all_current_checks_fresh(self):
        original = self._original()
        before = audit.native_audit(self.case.info.store_path)
        result = self._reference()
        self.assertEqual(result.mode, "FULL_REFERENCE_PREPARED", result.limitations)
        self.assertEqual(self._original(), original)
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)
        self.assertEqual(result.reused_check_ids, ())
        (reference,) = result.reference
        prior = reference.prior_verify
        self.assertEqual((prior.status, prior.decision_id), ("MATCHED_INCOMPLETE", original["decision_id"]))
        self.assertEqual((prior.cut.effective_at, prior.cut.recorded_sequence),
                         (document.T0, original["knowledge_cutoff_sequence"]))
        self.assertEqual(reference.prepared.cut.effective_at, self.case.instant)
        self.assertEqual(set(prior.check_ids), {row["check"] for row in before["checks"]})
        self.assertEqual({step.rule: step.status for step in reference.rule_schedule.steps},
                         {(rule, 1): "RECOMPUTE" for rule in
                          ("exact_document_review", "reviewer_intent", self.new_rule)})
        by_rule = {item.rule_id: item.check.outcome for item in reference.prepared.evaluation.checks}
        self.assertEqual(by_rule, {"exact_document_review": "PASS", "reviewer_intent": "PASS",
                                   self.new_rule: "FAIL"})
        self.assertEqual(len(result.recomputed_check_ids), 3)

    def test_temporal_bound_expires_at_exact_instant(self):
        original = self._original()
        before = self._prior_at(document.T1 - timedelta(microseconds=1))
        reached = self._prior_at(document.T1)
        for item, status in ((before, "BEFORE_OBSERVED_BOUND"), (reached, "RECHECK_DUE")):
            self.assertEqual((item.temporal_status, item.decision_id), ("MATCHED", original["decision_id"]))
            by_rule = {row.rule_id: row for row in item.temporal_rules}
            exact = by_rule["exact_document_review"]
            self.assertEqual((exact.status, exact.recheck_at),
                             (status, document.T1.isoformat().replace("+00:00", "Z")))
            self.assertEqual(by_rule["reviewer_intent"].status, "INCOMPLETE")
        shadow = self._reference()
        self.assertIn("RECHECK_DUE", {item.status for item in shadow.reference[0].prior_verify.temporal_rules})
        self.assertEqual((len(shadow.recomputed_check_ids), shadow.reused_check_ids), (3, ()))
        self.assertEqual(self._original(), original)

    def test_missing_temporal_capture_recomputes(self):
        self._alter_fixture_observation("missing-temporal")
        result = self._reference()
        self.assertEqual(result.mode, "FULL_REFERENCE_PREPARED", result.limitations)
        self.assertEqual(result.reference[0].prior_verify.temporal_status, "MISSING")
        self.assertEqual((len(result.recomputed_check_ids), result.reused_check_ids), (3, ()))

    def test_legacy_temporal_capture_recomputes(self):
        self._alter_fixture_observation("legacy-temporal")
        result = self._reference()
        self.assertEqual(result.mode, "FULL_REFERENCE_PREPARED", result.limitations)
        self.assertEqual(result.reference[0].prior_verify.temporal_status, "LEGACY")
        self.assertEqual((len(result.recomputed_check_ids), result.reused_check_ids), (3, ()))

    def test_rehashed_longer_boundary_abstains(self):
        self._assert_integrity_rejection("boundary", "PRIOR_VERIFY_TEMPORAL_INTEGRITY")

    def test_rehashed_wrong_decision_abstains(self):
        self._assert_integrity_rejection("decision-temporal", "PRIOR_VERIFY_TEMPORAL_INTEGRITY")

    def test_native_read_error_abstains_even_if_observer_catches_it(self):
        before = self._original()
        execute = VersionedStore._execute

        failed = False

        def fail_catalog_observation(store, statement, parameters=None):
            nonlocal failed
            if "p.version_id AS target_id, p.version AS target_version" in statement:
                failed = True
                raise StoreUnavailable("fixture historical catalog read")
            return execute(store, statement, parameters)

        with patch.object(VersionedStore, "_execute", fail_catalog_observation):
            result = self._reference()
        self.assertTrue(failed)
        self.assertEqual((result.mode, result.reference, result.recomputed_check_ids, result.reused_check_ids),
                         ("REVIEW_REQUIRED", (), (), ()))
        self.assertIn("REVALIDATION_SHADOW_READ_ERROR", result.limitations)
        self.assertEqual(self._original(), before)

    def test_missing_legacy_anchor_recomputes(self):
        self._alter_fixture_observation("legacy")
        result = self._reference()
        self.assertEqual(result.mode, "FULL_REFERENCE_PREPARED", result.limitations)
        self.assertEqual(result.reference[0].prior_verify.status, "ANCHOR_MISSING")
        self.assertEqual((len(result.recomputed_check_ids), result.reused_check_ids), (3, ()))

    def test_unproven_capture_recomputes(self):
        self._alter_fixture_observation("unproven")
        result = self._reference()
        self.assertEqual(result.mode, "FULL_REFERENCE_PREPARED", result.limitations)
        prior = result.reference[0].prior_verify
        self.assertEqual((prior.status, prior.cut, prior.check_ids), ("ANCHOR_UNPROVEN", None, ()))
        self.assertEqual((len(result.recomputed_check_ids), result.reused_check_ids), (3, ()))

    def test_mismatched_check_anchor_abstains(self):
        self._assert_integrity_rejection("check")

    def test_mismatched_authority_anchor_abstains(self):
        self._assert_integrity_rejection("authority")

    def _assert_integrity_rejection(self, field, code="PRIOR_VERIFY_INTEGRITY"):
        self._alter_fixture_observation(field)
        before = self._original()
        result = self._reference()
        self.assertTrue(result.impact.complete, result.impact.limitations)
        self.assertEqual((result.mode, result.reference, result.recomputed_check_ids, result.reused_check_ids),
                         ("REVIEW_REQUIRED", (), (), ()))
        self.assertIn(code, result.limitations)
        self.assertEqual(self._original(), before)

    def test_current_cut_scope_and_authority_remain_independent(self):
        original = self._original()
        stale = self._reference(cut=WorkCut(document.T0, original["knowledge_cutoff_sequence"]))
        self.assertEqual((stale.mode, stale.reference), ("REVIEW_REQUIRED", ()))
        self.assertIn("STALE_CATALOG_CUT", stale.limitations)
        with self.assertRaisesRegex(CommandRejected, "SESSION_MISMATCH"):
            self._reference(foreign_session=True)
        denied = self._reference(grant=False)
        self.assertEqual((denied.mode, denied.reference), ("REVIEW_REQUIRED", ()))
        self.assertIn("VERIFY_AUTHORITY_MISSING", denied.limitations)
