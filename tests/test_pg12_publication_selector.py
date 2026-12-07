"""Exercise the unmounted publication hint against a neutral catalog in memory."""

from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import patch

from proofgate.demo_v2 import _canonical, prepare_document_scenario
from proofgate_evaluation.declarative import compile_plan
from proofgate_evidence.integrity import EvidenceError, decode_json, sha256
from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_impact.source_publication import (
    SourcePublicationSnapshot, prepare_publication_impact_provenance, verify_publication_impact_provenance,
)
from proofgate_impact.source_publication_selector import compare_source_publication_selector
from proofgate_proposals.pack_actions import PackAction, _action_identity
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_resolution.model import EvidenceEvent, ReviewedEvent
from proofgate_resolution.work_unit import WorkCut


class PublicationSelectorTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("relate.connect", side_effect=AssertionError("Draft hint must not open Relate")))
        self.scenario = prepare_document_scenario()
        self.pack = self.scenario.pack
        self.workspace, self.session = "b" * 32, "document-session"
        self.scope, self.action_type = "DOCUMENTS", "verify_publication"
        at = datetime(2026, 11, 22, 12, 0, 1, tzinfo=timezone.utc)
        cut = WorkCut(at, 5)
        current, previous = (SourceVersionRecord(**asdict(self.scenario.review(number)), session_id=self.session)
                             for number in (2, 1))
        authority = "fixture-authority"
        event = EvidenceEvent(
            "publish-document-v2", "PUBLISH_SOURCE", Ref("SourceVersion", current.source_version_id),
            "fixture-publisher", at, at, 5, {"authority_version_id": authority,
                                            "supersedes_version_id": previous.source_version_id}, self.scope,
        )
        self.snapshot = SourcePublicationSnapshot(
            self.workspace, self.session, self.scope, event.event_id, cut,
            ReviewedEvent(event, "AUTHORIZED", "AUTHORIZED_FIXTURE", authority), current, previous,
        )
        # Independent oracle: this fixture declares exactly these two active rules.
        self.plan = compile_plan(self.pack, {
            "status": "RESOLVED", "workspace_id": self.workspace, "session_id": self.session,
            "scope_id": self.scope, "scope_revision": "document-scope-v1", "effective_at": "2026-11-22T12:00:01Z",
            "knowledge_cutoff_sequence": 5, "pack_id": self.pack.pack_id, "pack_version": self.pack.version,
            "pack_digest": self.pack.digest, "applicable_rule_versions": [
                {"rule_id": "exact_document_review", "version": 1}, {"rule_id": "reviewer_intent", "version": 1},
            ], "rejected_selectors": [],
        }, action_type=self.action_type)

    def action(self, number, selector=None):
        fields = self.scenario.revisions[number - 1].fields()
        if selector is not None:
            fields["review_version_id"] = selector
        payload = canonicalize_pack_payload(self.pack, action_type=self.action_type, scope_id=self.scope,
                                            payload=_canonical(fields))
        revision, identity = _action_identity(self.workspace, self.session, "fixture-proposal", number, payload)
        prior = self.action(1).action_id if number == 2 else None
        return PackAction(**asdict(payload), workspace_id=self.workspace, session_id=self.session,
                          action_id=identity, logical_proposal_id="fixture-proposal", revision_id=revision,
                          action_revision=number, state="PROPOSED", previous_action_id=prior)

    def test_publication_provenance_serializes_only_the_bound_owner_inputs(self):
        proof = prepare_publication_impact_provenance(self.snapshot)
        self.assertEqual(proof, prepare_publication_impact_provenance(self.snapshot))
        self.assertEqual(proof.sha256, sha256(proof.canonical_bytes))
        data = decode_json(proof.canonical_bytes)
        self.assertEqual(data["schema_version"], "proofgate.impact.v2.publication-provenance.1")
        self.assertEqual(data["context"], {
            "workspace_id": self.workspace, "session_id": self.session, "scope_id": self.scope,
        })
        self.assertEqual(data["cut"], {"effective_at": "2026-11-22T12:00:01Z", "recorded_sequence": 5})
        self.assertEqual(data["change"]["target"], {
            "label": "SourceVersion", "id": self.snapshot.version.source_version_id,
        })
        self.assertEqual(data["source"]["published"]["content_sha256"], self.snapshot.version.content_hash)
        self.assertEqual(data["source"]["predecessor"]["content_sha256"], self.snapshot.predecessor.content_hash)
        self.assertNotIn("coverage", data)
        self.assertNotIn("raw_content", data["source"])
        self.assertNotIn("report_id", data)
        self.assertEqual(verify_publication_impact_provenance(
            proof.canonical_bytes, expected_sha256=proof.sha256, snapshot=self.snapshot,
        ), proof)

    def test_provenance_requires_both_the_pin_and_the_exact_owner_cut(self):
        proof = prepare_publication_impact_provenance(self.snapshot)
        other_cut = replace(self.snapshot.cut, effective_at=self.snapshot.cut.effective_at + timedelta(seconds=1))
        for raw, pin, snapshot in (
            (proof.canonical_bytes, "0" * 64, self.snapshot),
            (proof.canonical_bytes, proof.sha256, replace(self.snapshot, cut=other_cut)),
            (proof.canonical_bytes, proof.sha256, replace(self.snapshot, session_id="previous-session")),
            (proof.canonical_bytes + b" ", sha256(proof.canonical_bytes + b" "), self.snapshot),
        ):
            with self.subTest(snapshot=snapshot, pin=pin), self.assertRaises(EvidenceError):
                verify_publication_impact_provenance(raw, expected_sha256=pin, snapshot=snapshot)

    def test_a_plan_missing_an_applicable_rule_is_indeterminate(self):
        partial = replace(self.plan, rules=self.plan.rules[:1])
        result = compare_source_publication_selector(self.snapshot, self.action(2), partial, self.pack)
        self.assertEqual(result.status, "UNKNOWN")
        self.assertIsNone(result.observation)
        self.assertEqual(result.reason, "PUBLICATION_SELECTOR_PLAN_UNPROVEN")


    def test_canonical_selection_distinguishes_publication_predecessor_and_no_match(self):
        for number, expected_role, version in (
            (2, "PUBLISHED", self.snapshot.version.source_version_id),
            (1, "PREDECESSOR", self.snapshot.predecessor.source_version_id),
        ):
            with self.subTest(role=expected_role):
                result = compare_source_publication_selector(self.snapshot, self.action(number), self.plan, self.pack)
                self.assertEqual(result.status, "MATCH")
                self.assertEqual(result.observation.version_role, expected_role)
                self.assertEqual(result.observation.observed_version.version_id, version)
                self.assertEqual(result.observation.cut, self.snapshot.cut)
        no_match = compare_source_publication_selector(
            self.snapshot, self.action(2, "unrelated-document-version"), self.plan, self.pack,
        )
        self.assertEqual(no_match.status, "NO_MATCH")
        self.assertIsNone(no_match.observation.observed_version)

    def test_changed_rule_bytes_and_reordered_selection_withhold_hints(self):
        first, second = self.plan.rules
        for plan in (
            replace(self.plan, rules=(replace(first, rule_sha256="0" * 64), second)),
            replace(self.plan, rules=(second, first)),
        ):
            with self.subTest(plan=plan.rules):
                result = compare_source_publication_selector(self.snapshot, self.action(2), plan, self.pack)
                self.assertEqual((result.status, result.reason, result.observation),
                                 ("UNKNOWN", "PUBLICATION_SELECTOR_PLAN_UNPROVEN", None))

    def test_missing_predecessor_or_discordant_cut_withholds_hints(self):
        for snapshot, plan, reason in (
            (replace(self.snapshot, predecessor=None), self.plan, "PUBLICATION_PREDECESSOR_MISSING"),
            (self.snapshot, replace(self.plan, knowledge_cutoff_sequence=4), "PUBLICATION_SELECTOR_CUT_MISMATCH"),
        ):
            with self.subTest(reason=reason):
                result = compare_source_publication_selector(snapshot, self.action(2), plan, self.pack)
                self.assertEqual((result.status, result.reason, result.observation), ("UNKNOWN", reason, None))
