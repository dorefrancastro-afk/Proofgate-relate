"""Exercise the private native reference across an original valid_at boundary."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate_evaluation.coordinator import _grant
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactRequest
from proofgate_revalidation.pack_original_verify import _inspect_prior_verify
from proofgate_revalidation.pack_shadow import prepare_pack_revalidation_shadow
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_document_core as document
import test_pg11_original_validity as validity
import test_pg13_plan_coverage as publication


class NativeValidityExpiryTests(unittest.TestCase):
    def setUp(self):
        baseline = validity.OriginalValidityTests()
        self.addCleanup(baseline.doCleanups)
        baseline.setUp()
        self.baseline, self.case = baseline, baseline.case
        publisher = publication.ShadowPlanCoverageTests()
        publisher.case = self.case
        publisher.actor = "publisher"
        publisher.grant = "fixture-validity-source-publisher"
        self.impact_grant = "fixture-validity-impact-grant"
        self.case._write_inputs(
            document.authority(publisher.grant, publisher.grant + "-v1", publisher.actor,
                               document.SCOPE, ["PUBLISH_SOURCE"]),
            document.authority(self.impact_grant, self.impact_grant + "-v1", document.AUTHOR,
                               document.SCOPE, ["ASSESS_IMPACT"]),
            stamp=document.START,
        )
        self.saved = self.baseline._verify()
        self.event = publisher._publish()
        self.original = self.baseline._native(self.saved.decision_id)
        self.original_digest = sha256(self.case.info.store_path.read_bytes()).hexdigest()
        self.addCleanup(self._check_original)

    def _check_original(self):
        self.assertEqual(self.baseline._native(self.saved.decision_id), self.original)
        self.assertEqual(sha256(self.case.info.store_path.read_bytes()).hexdigest(), self.original_digest)

    def _observe(self, instant, *, expected_sequence=None):
        with TemporaryDirectory(dir=self.case.root.parent, prefix="validity-shadow-") as temporary:
            root = Path(temporary) / "workspace"
            copytree(self.case.root, root)
            with SessionCatalog(root) as lease:
                runtime = _SessionRuntime(lease, VersionedStore)
                info = runtime.open()
                try:
                    catalog = runtime.store.versioned_catalog(info.workspace_id)
                    with runtime.store._read_transaction():
                        reader = EvidenceReader(runtime.store)
                        self.assertEqual(reader.cutoff(), self.event["recorded_sequence"])
                        _grant(reader, self.impact_grant, document.AUTHOR, "ASSESS_IMPACT", document.SCOPE,
                               instant, reader.cutoff(), self.case.settings.anchors)
                        context = TrustedContext(info.workspace_id, info.session_id, document.AUTHOR,
                                                 frozenset({document.SCOPE}), "ASSESS_IMPACT")
                        sequence = self.event["recorded_sequence"] if expected_sequence is None else expected_sequence
                        request = PackImpactRequest(
                            self.event["event_id"], document.SCOPE, document.PACK, WorkCut(instant, sequence),
                            change_kind="SOURCE_PUBLICATION",
                        )
                        return prepare_pack_revalidation_shadow(
                            catalog, request, context, anchors=self.case.settings.anchors, clock=lambda: instant,
                            verify_sources=self.case.settings.authority_sources,
                        )
                finally:
                    runtime.close()

    def _rule(self, shadow, expected_outcome):
        self.assertEqual(shadow.mode, "FULL_FALLBACK_REFERENCE_PREPARED", shadow.limitations)
        self.assertEqual(shadow.reused_check_ids, ())
        self.assertEqual(len(shadow.recomputed_check_ids), 3)
        (result,) = shadow.reference
        self.assertEqual(result.prior_verify.decision_id, self.saved.decision_id)
        self.assertEqual(result.prior_verify.cut.recorded_sequence, self.saved.knowledge_cutoff_sequence)
        self.assertEqual(result.prepared.cut.recorded_sequence, self.event["recorded_sequence"])
        self.assertGreater(self.event["recorded_sequence"], self.saved.knowledge_cutoff_sequence)
        self.assertTrue(all(step.status == "RECOMPUTE" for step in result.rule_schedule.steps))
        (check,) = tuple(row for row in result.prepared.evaluation.checks if row.rule_id == validity._RULE)
        self.assertEqual(check.check.outcome, expected_outcome)
        (step,) = tuple(row for row in result.rule_schedule.steps if row.rule == (validity._RULE, 1))
        (review,) = result.validity_reviews
        return step, review

    def test_exact_exclusive_end_explains_recalculation_without_a_new_event(self):
        for instant, outcome, status, reason in (
            (document.T1 - timedelta(microseconds=1), "PASS", "BEFORE_OBSERVED_BOUND", "PROOF_MISSING"),
            (document.T1, "FAIL", "RECHECK_DUE", "ORIGINAL_VALID_AT_EXPIRED"),
            (document.T1 + timedelta(microseconds=1), "FAIL", "RECHECK_DUE", "ORIGINAL_VALID_AT_EXPIRED"),
        ):
            with self.subTest(instant=instant):
                step, review = self._rule(self._observe(instant), outcome)
                self.assertEqual((step.reason, review.status), (reason, status))
                self.assertEqual(review.original.valid_until, validity._END)
                self.assertEqual(review.original.anchor.decision.id, self.saved.decision_id)
        self.assertEqual(self.saved.status, "VALIDATED")

    def test_missing_and_incoherent_observations_remain_incomplete(self):
        def modified(change):
            def read(*args):
                actual = _inspect_prior_verify(*args)
                (bound,) = actual.validity_bounds
                return replace(actual, validity_bounds=change(bound))
            return read

        mutations = {
            "absent": lambda bound: (),
            "duplicate": lambda bound: (bound, bound),
            "wrong rule digest": lambda bound: (replace(bound, rule_sha256="a" * 64),),
            "wrong original cutoff": lambda bound: (replace(bound, anchor=replace(
                bound.anchor, cut=replace(bound.anchor.cut, knowledge_cutoff_sequence=self.event["recorded_sequence"]),
            )),),
            "wrong check": lambda bound: (replace(bound, anchor=replace(
                bound.anchor, check=replace(bound.anchor.check, id="another-native-check"),
            )),),
            "invalid source fingerprint": lambda bound: (replace(bound, source=replace(bound.source, sha256="bad")),),
            "impossible end": lambda bound: (replace(bound, valid_until=document.START),),
        }
        for label, change in mutations.items():
            with self.subTest(label=label):
                with patch("proofgate_revalidation.pack_shadow._inspect_prior_verify", side_effect=modified(change)):
                    step, review = self._rule(self._observe(document.T1), "FAIL")
                self.assertEqual((step.reason, review.status, review.original), ("PROOF_MISSING", "INCOMPLETE", None))

    def test_stale_request_has_no_reference_plan(self):
        result = self._observe(document.T1, expected_sequence=self.event["recorded_sequence"] - 1)
        self.assertEqual((result.mode, result.reference, result.reused_check_ids), ("REVIEW_REQUIRED", (), ()))
