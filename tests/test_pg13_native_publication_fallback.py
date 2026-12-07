"""Focused checks of the private PG-13 reference on a disposable Relate ledger."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from proofgate.api_protocol import TrustedContext
from proofgate.api_v2_revalidation_reference import project_v2_revalidation_reference
from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate.commands import CommandRejected
from proofgate_evidence.integrity import EvidenceError, sha256
from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactReport, PackImpactRequest
from proofgate_impact.publication_index import (
    _prepare_publication_index_reference, _verify_publication_index_reference,
)
from proofgate_impact.publication_record import prepare_publication_record, publication_index_bytes
from proofgate_proposals.pack_actions import read_action
from proofgate_provenance.routes import RouteEdge
from proofgate_revalidation.pack_original_verify import PriorVerifyObservation
from proofgate_revalidation.pack_shadow import _complete_reference_ids, prepare_pack_revalidation_shadow
from proofgate_resolution.work_unit import WorkCut
import test_pg11_canonical_purchases as audit
import test_pg11_document_core as document
import test_pg12_pack_impact as publication_fixture


class PublicationFallbackTests(unittest.TestCase):
    def setUp(self):
        fixture = publication_fixture.NativeDocumentImpactTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case = fixture.case
        # Establish the whole census before the publication takes its cut.
        draft = document._draft(1).replace(document.VERSIONS[1].encode(), b"other-review-version")
        self.old, self.new, self.other, self.publication = fixture._publish_document_revision(extra_draft=draft)

    def _reference(self, *, grant=True, limits=PackImpactLimits(), watermark=None, with_projection=False,
                   inspect=None):
        case = self.case
        with SessionCatalog(case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                context = TrustedContext(info.workspace_id, info.session_id, document.AUTHOR,
                                         frozenset({document.SCOPE}), "ASSESS_IMPACT")
                request = PackImpactRequest(
                    self.publication["event_id"], document.SCOPE, document.PACK,
                    WorkCut(case.instant, self.publication["recorded_sequence"]),
                    expected_watermark=watermark, change_kind="SOURCE_PUBLICATION",
                )
                catalog = runtime.store.versioned_catalog(info.workspace_id)
                with runtime.store._read_transaction():
                    result = prepare_pack_revalidation_shadow(
                        catalog, request, context,
                        anchors=case.settings.anchors, clock=lambda: case.instant,
                        verify_sources=case.settings.authority_sources if grant else {}, limits=limits,
                    )
                    if inspect is not None:
                        return inspect(catalog, request, result.impact, anchors=case.settings.anchors,
                                       clock=lambda: case.instant, limits=limits)
                    if with_projection:
                        stripped = replace(result, publication_record_sha256=None)
                        return (result, project_v2_revalidation_reference(result, request, context),
                                project_v2_revalidation_reference(stripped, request, context))
                    return result
            finally:
                runtime.close()

    def test_full_reference_reviews_pending_actions_without_persisting(self):
        # The unmatched action must still reach the same-cut reference.
        case = self.case
        before = audit.native_audit(case.info.store_path)
        result, projection, stripped_projection = self._reference(with_projection=True)
        after = audit.native_audit(case.info.store_path)

        self.assertEqual(before, after)
        self.assertFalse(result.impact.complete)
        self.assertEqual(result.publication_record_sha256, prepare_publication_record(result.impact).sha256)
        self.assertEqual(len(result.impact.publication_census), 3)
        self.assertEqual(projection.reference_action_count, 3)
        self.assertIsNone(stripped_projection)
        self.assertEqual(set(result.impact.publication_candidate_hints), {self.old.action_id, self.new.action_id})
        self.assertEqual(set(result.fallback_review_ids), {self.old.action_id, self.new.action_id, self.other.action_id})
        self.assertEqual(result.mode, "FULL_FALLBACK_REFERENCE_INCOMPLETE")
        self.assertEqual((result.candidate_ids, result.independent_to_compare_ids, result.reused_check_ids),
                         ((), (), ()))
        self.assertIn("REFERENCE_EVIDENCE_INCOMPLETE", result.limitations)
        for item in result.reference:
            self.assertEqual(item.prepared.cut.recorded_sequence, self.publication["recorded_sequence"])
            self.assertEqual(item.prepared.cut.effective_at, case.instant)
        self.assertTrue(result.recomputed_check_ids)

    def test_index_keeps_current_requirements_for_actions_without_a_decision(self):
        before = audit.native_audit(self.case.info.store_path)
        reference = self._reference(inspect=_prepare_publication_index_reference)
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)
        self.assertEqual({row.action_id for row in reference.requirements},
                         {self.old.action_id, self.new.action_id, self.other.action_id})
        for row in reference.requirements:
            self.assertEqual((row.decision_status, row.reason), ("NO_DECISION", None))
            self.assertTrue(row.rules)
            self.assertEqual(row.historical_edges, ())
        self.assertTrue(all(entry.decision_id is None for entry in reference.index.entries))
        repeated = self._reference(inspect=_prepare_publication_index_reference)
        self.assertEqual(sha256(publication_index_bytes(repeated.index)),
                         sha256(publication_index_bytes(reference.index)))

    def test_index_with_unproven_native_evidence_cannot_verify_even_with_matching_bytes(self):
        def check(catalog, request, report, **options):
            expected = _prepare_publication_index_reference(catalog, request, report, **options)
            self.assertTrue(expected.requirements)
            self.assertTrue(all(row.decision_status == "INCOMPLETE" and not row.historical_edges
                                for row in expected.requirements))
            pin = sha256(publication_index_bytes(expected.index))
            with self.assertRaisesRegex(EvidenceError, "PUBLICATION_INDEX_REQUIREMENTS_INCOMPLETE"):
                _verify_publication_index_reference(catalog, request, report, expected.index, pin, **options)

        with patch("proofgate_impact.publication_index._decision_reference",
                   side_effect=CommandRejected("STORED_COVERAGE_INCOMPLETE")):
            self._reference(inspect=check)

    def test_unbound_owner_census_never_starts_reference_evaluation(self):
        observed = self._reference().impact
        before = audit.native_audit(self.case.info.store_path)
        original = observed.publication_target_path[0]
        cases = (
            (replace(observed, workspace_id="unrelated-workspace"), None),
            (replace(observed, session_id="previous-session"), None),
            (replace(observed, cutoff=float(observed.cutoff)), None),
            (replace(observed, universe_digest="unconfirmed-inventory"), None),
            (replace(observed, action_count=float(observed.action_count)), None),
            (replace(observed, publication_census=None), None),
            (replace(observed, publication_census=observed.publication_census[::-1]), None),
            (replace(observed, publication_target_path=(
                RouteEdge(Ref("ChangeEvent", "unrelated-change"), original.relation, original.target),
            )), None),
            (observed, "8" * 64),
        )
        for impact, watermark in cases:
            with self.subTest(impact=impact, watermark=watermark), patch(
                "proofgate_revalidation.pack_shadow.assess_pack_impact", return_value=impact,
            ), patch("proofgate_revalidation.pack_shadow._reference") as evaluate:
                evaluate.side_effect = AssertionError("Unbound census reached evaluation")
                result = self._reference(watermark=watermark)
                self.assertEqual((result.mode, result.reference, result.recomputed_check_ids, result.reused_check_ids),
                                 ("REVIEW_REQUIRED", (), (), ()))
                self.assertEqual(result.fallback_review_ids, ())
                evaluate.assert_not_called()
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)

    def test_publication_census_binds_action_and_decision_before_predicates(self):
        before = audit.native_audit(self.case.info.store_path)
        cases = (
            {"action_id": "other-action"},
            {"revision_id": "other-revision"},
            {"action_revision": 2},
            {"payload_hash": "a" * 64},
            {"state": "REJECTED"},
        )
        for fields in cases:
            def reread(catalog, identity, scope):
                return replace(read_action(catalog, identity, scope), **fields)

            with self.subTest(fields=fields), patch(
                "proofgate_revalidation.pack_shadow.read_action", side_effect=reread,
            ), patch("proofgate_revalidation.pack_shadow.prepare_pack_evaluation") as evaluate:
                self._assert_census_mismatch(self._reference())
                evaluate.assert_not_called()

        with patch("proofgate_revalidation.pack_shadow._inspect_prior_verify",
                   return_value=PriorVerifyObservation("ANCHOR_MISSING", "foreign-decision")), patch(
            "proofgate_revalidation.pack_shadow.prepare_pack_evaluation",
        ) as evaluate:
            self._assert_census_mismatch(self._reference())
            evaluate.assert_not_called()
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)

    def _assert_census_mismatch(self, result):
        self.assertEqual(result.mode, "REVIEW_REQUIRED")
        self.assertEqual(result.limitations, ("PUBLICATION_CENSUS_MISMATCH",))
        self.assertEqual(result.reference, ())
        self.assertEqual(result.recomputed_check_ids, ())
        self.assertEqual(result.reused_check_ids, ())

    def test_query_budget_does_not_promote_partial_reference(self):
        before = audit.native_audit(self.case.info.store_path)
        full = self._reference()
        self.assertEqual(full.mode, "FULL_FALLBACK_REFERENCE_INCOMPLETE")
        self.assertGreater(full.native_queries, full.impact.native_queries)
        for allowance, diagnostic in (
            (0, "REVALIDATION_BUDGET_EXHAUSTED"),
            (1, "QUERY_BUDGET_EXHAUSTED"),
        ):
            ceiling = full.impact.native_queries + allowance
            with self.subTest(allowance=allowance):
                clipped = self._reference(limits=replace(PackImpactLimits(), max_queries=ceiling))
                self.assertEqual(clipped.mode, "REVIEW_REQUIRED")
                self.assertEqual(clipped.native_queries, ceiling)
                self.assertIn(diagnostic, clipped.limitations)
                self.assertEqual(clipped.fallback_review_ids, ())
                self.assertEqual(clipped.reference, ())
                self.assertEqual(clipped.recomputed_check_ids, ())
                self.assertEqual(clipped.reused_check_ids, ())
                self.assertIsNone(clipped.predicate_calls)
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)

    def test_missing_authority_stale_watermark_or_truncation_withholds_reference(self):
        for params, reason in (
            ({"grant": False}, "VERIFY_AUTHORITY_MISSING"),
            ({"watermark": "8" * 64}, "STALE_UNIVERSE_WATERMARK"),
            ({"limits": replace(PackImpactLimits(), max_actions=1)}, "ACTION_SCAN_TRUNCATED"),
        ):
            with self.subTest(reason=reason):
                result = self._reference(**params)
                self.assertEqual(result.mode, "REVIEW_REQUIRED")
                self.assertEqual((result.fallback_review_ids, result.reference, result.reused_check_ids), ((), (), ()))
                self.assertIn(reason, result.limitations)

class CompleteCensusBindingTests(unittest.TestCase):
    def test_complete_census_requires_an_exact_partition_in_the_requested_family(self):
        request = PackImpactRequest("publication", "DOCUMENTS", "fixture_document", WorkCut(document.T1, 12),
                                    expected_watermark="a" * 64)
        impact = PackImpactReport(
            request.change_id, "workspace", "session", (request.scope_id,),
            complete=True, coverage_status="COMPLETE", action_count=4, universe_digest="a" * 64,
            catalog_candidates=("affected",), full_candidates=("affected",),
            independent_ids=("independent",), terminal_ids=("closed", "finished"),
        )
        self.assertEqual(_complete_reference_ids(impact, request), (("affected",), ("independent",)))
        self.assertEqual(_complete_reference_ids(
            replace(impact, catalog_candidates=(), native_source_candidates=("affected",)),
            replace(request, change_kind="SOURCE_REVOCATION"),
        ), (("affected",), ("independent",)))
        for modified in (
            replace(impact, terminal_ids=("closed", "closed")),
            replace(impact, independent_ids=("affected",)),
            replace(impact, catalog_candidates=("affected", "affected")),
            replace(impact, full_candidates=("affected", "affected")),
            replace(impact, uncertain_ids=("possible",)),
            replace(impact, limitations=("ACTION_SCAN_TRUNCATED",)),
            replace(impact, universe_digest="b" * 64),
        ):
            with self.subTest(impact=modified):
                self.assertIsNone(_complete_reference_ids(modified, request))
