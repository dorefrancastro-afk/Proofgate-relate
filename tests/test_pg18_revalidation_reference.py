"""Exercise the private projection with an actual bounded owner reference."""
from dataclasses import replace
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.api_v2_revalidation_reference import project_v2_revalidation_reference
from proofgate_impact.pack_impact import PackImpactRequest
from proofgate_resolution.work_unit import WorkCut
import test_pg11_document_core as document
import test_pg13_native_publication_fallback as former


class V2RevalidationReferenceTests(unittest.TestCase):
    def setUp(self):
        fixture = former.PublicationFallbackTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.request = PackImpactRequest(
            fixture.publication["event_id"], document.SCOPE, document.PACK,
            WorkCut(fixture.case.instant, fixture.publication["recorded_sequence"]),
            change_kind="SOURCE_PUBLICATION",
        )
        info = fixture.case.info
        self.context = TrustedContext(info.workspace_id, info.session_id, document.AUTHOR,
                                      frozenset({document.SCOPE}), "ASSESS_IMPACT")

    def test_projects_counts_and_exact_cut_without_emitting_decision_or_effect(self):
        shadow = self.fixture._reference()
        result = project_v2_revalidation_reference(shadow, self.request, self.context)
        self.assertIsNotNone(result)
        self.assertEqual(result.model_dump(), {
            "kind": "REVALIDATION_REFERENCE", "change_id": self.request.change_id,
            "session_id": self.context.session_id, "scope_id": document.SCOPE,
            "pack_id": document.PACK, "effective_at": shadow.impact.effective_at,
            "knowledge_cutoff_sequence": str(self.request.expected_cut.recorded_sequence),
            "status": "FULL_FALLBACK_REFERENCE_INCOMPLETE", "impact_coverage": "INCOMPLETE",
            "reference_action_count": 3, "reference_check_count": len(shadow.recomputed_check_ids),
            "reference_predicate_calls": shadow.predicate_calls,
        })

    def test_abstention_and_binding(self):
        abstention = self.fixture._reference(grant=False)
        row = project_v2_revalidation_reference(abstention, self.request, self.context)
        self.assertIsNotNone(row)
        self.assertEqual((row.status, row.reference_action_count, row.reference_check_count),
                         ("REVIEW_REQUIRED", 0, 0))
        cases = (
            (abstention, self.request, replace(self.context, session_id="other")),
            (abstention, self.request, replace(self.context, workspace_id="other")),
            (abstention, self.request, replace(self.context, scopes=frozenset({"other"}))),
            (abstention, replace(self.request, pack_id="other"), self.context),
            (abstention, replace(self.request, expected_cut=replace(self.request.expected_cut,
                                 recorded_sequence=0)), self.context),
            (replace(abstention, reused_check_ids=("old",)), self.request, self.context),
            (replace(abstention, mode="FULL_FALLBACK_REFERENCE_PREPARED"), self.request, self.context),
        )
        for value, request, context in cases:
            with self.subTest(request=request, context=context, mode=value.mode):
                self.assertIsNone(project_v2_revalidation_reference(value, request, context))
