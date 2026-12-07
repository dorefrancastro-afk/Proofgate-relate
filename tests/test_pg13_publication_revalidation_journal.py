"""The durable revalidation writer runs only in a disposable native fixture."""

from dataclasses import replace
from datetime import timedelta
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.request import Request, urlopen

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate_graph.history import History, Link, Ref
from proofgate_impact.pack_impact import PackImpactLimits
from proofgate_impact.publication_journal import prepare_publication_journal, stage_publication_journal
from proofgate_packs.catalog import CatalogCoordinator
from proofgate_revalidation.pack_selective import corroborated_checks
from proofgate_revalidation.publication_batch import PublicationRevalidation, stage_publication_revalidation
from proofgate_resolution.storage import EvidenceReader

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as doc
import test_pg12_publication_journal as impact_http
import test_pg13_native_dynamic_batch as dynamic


class DurablePublicationBatchTests(unittest.TestCase):
    def setUp(self):
        fixture = dynamic.NativeDynamicBatchTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp(revalidation=True)
        self.case, self.action = fixture.case, fixture.action
        self.request = fixture.publish()
        self.clock = lambda: self.case.instant
        self.anchors = self.case.settings.anchors
        self.sources = self.case.settings.authority_sources
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            ctx = TrustedContext(info.workspace_id, info.session_id, doc.AUTHOR, frozenset({doc.SCOPE}),
                                 "ASSESS_IMPACT")
            with store._read_transaction():
                observation = prepare_publication_journal(catalog, self.request, ctx, anchors=self.anchors,
                                                          clock=self.clock)
            with store._transaction():
                report = stage_publication_journal(catalog, observation, ctx, clock=self.clock)
        self.context = replace(ctx, operation="REVALIDATE_IMPACT")
        self.command = PublicationRevalidation(
            self.request.change_id, doc.SCOPE, "fixture-batch-key", report.position.report_id,
            report.position.analyzed_report_sha256, observation.report.effective_at,
            report.position.recorded_sequence, observation.report.universe_digest,
        )
        self.source = observation.report.source_version_id

    def stage(self, catalog, command=None, context=None, **kwargs):
        options = dict(clock=self.clock, anchors=self.anchors, authority_sources=self.sources) | kwargs
        return stage_publication_revalidation(catalog, command or self.command, context or self.context, **options)

    def write(self, command=None, context=None, **options):
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._transaction():
                return self.stage(catalog, command, context, **options)

    def sequence(self):
        with audit.fixture_store(self.case.root) as (store, _), store._read_transaction():
            return EvidenceReader(store).cutoff()

    def test_n_to_n_plus_two_is_durable_and_recoverable_without_a_new_decision(self):
        before = audit.native_audit(self.case.info.store_path)
        recorded = self.write()
        self.assertEqual(self.sequence(), self.request.expected_cut.recorded_sequence + 2)
        self.assertEqual(self.write(), recorded)
        data = json.loads(recorded.canonical)
        self.assertEqual(data["status"], "ENGINEERING_MATCH")
        self.assertEqual(data["analysis_cut"], self.request.expected_cut.recorded_sequence)
        self.assertEqual(data["binding"]["request"]["report_id"], self.command.report_id)
        self.assertEqual(data["binding"]["request"]["report_sha256"], self.command.report_sha256)
        self.assertLessEqual(data["comparison"]["exhaustive_queries"], PackImpactLimits().max_queries)
        self.assertLessEqual(data["comparison"]["selective_queries"], PackImpactLimits().max_queries)
        (action,) = data["actions"]
        self.assertEqual((action["action_id"], action["revision_id"], action["outcome"]),
                         (self.action.action_id, self.action.revision_id, "FAIL"))
        self.assertEqual(action["coverage"]["cut"]["knowledge_cutoff_sequence"], self.command.knowledge_cutoff)
        actual = {check["rule_id"]: check for check in action["checks"]}
        self.assertEqual(actual[dynamic.DOCUMENTARY]["disposition"], "RECOMPUTED")
        self.assertEqual(actual[dynamic.UNCHANGED]["disposition"], "REUSED")
        self.assertTrue(actual[dynamic.UNCHANGED]["prior_check_id"])
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)
        with audit.fixture_store(self.case.root) as (store, _), store._read_transaction():
            history = History(store)
            self.assertIsNone(history.get(Ref("Decision", action["evaluated_decision_id"])))
            self.assertIsNotNone(history.get(Ref("Decision", action["prior_decision_id"])))
            self.assertEqual(history.links(Ref("ChangeEvent", recorded.event_id)),
                             (Link("TARGETS", Ref("SourceVersion", self.source)),))
        if name := os.environ.get("PROOFGATE_DURABLE_BATCH"):
            Path(name).write_text(json.dumps(dict(event_id=recorded.event_id, body=data), indent=2) + "\n",
                                  encoding="utf-8")

    def test_abort_leaves_no_partial_event_and_retry_reopens(self):
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with self.assertRaisesRegex(RuntimeError, "abort"), store._transaction():
                aborted = self.stage(catalog)
                raise RuntimeError("abort")
        self.assertEqual(self.sequence(), self.command.knowledge_cutoff)
        self.assertEqual(self.write(), aborted)
        self.assertEqual(self.write(), aborted)

    def test_budget_and_divergence_leave_no_partial_event(self):
        with self.assertRaisesRegex(CommandRejected, "QUERY_BUDGET_EXHAUSTED"):
            self.write(limits=PackImpactLimits(max_queries=20))
        self.assertEqual(self.sequence(), self.command.knowledge_cutoff)

        def different(*args):
            return {identity: replace(check, observed_value="deliberate divergence")
                    for identity, check in corroborated_checks(*args).items()}

        with patch("proofgate_revalidation.pack_shadow.corroborated_checks", side_effect=different):
            with self.assertRaisesRegex(CommandRejected, "REVALIDATION_DIVERGENCE"):
                self.write()
        self.assertEqual(self.sequence(), self.command.knowledge_cutoff)
        self.assertTrue(self.write().event_id)

    def test_admission_scope_report_cut_and_idempotency_conflict(self):
        for context, reason in (
            (replace(self.context, operation="VERIFY"), "UNAUTHORIZED"),
            (replace(self.context, session_id="foreign-session"), "SESSION_MISMATCH"),
            (replace(self.context, scopes=frozenset({"OTHER"})), "UNAUTHORIZED"),
        ):
            with self.subTest(context=context), self.assertRaisesRegex(CommandRejected, reason):
                self.write(context=context)
        with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"):
            self.write(authority_sources={})
        with self.assertRaisesRegex(CommandRejected, "REVALIDATION_REPORT_MISMATCH"):
            self.write(replace(self.command, report_sha256="b" * 64))
        with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
            self.write(replace(self.command, change_id="foreign-event"))
        later = (self.case.instant + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
        with self.assertRaisesRegex(CommandRejected, "REVALIDATION_TRANSITION_STALE"):
            self.write(replace(self.command, effective_at=later))
        self.assertEqual(self.sequence(), self.command.knowledge_cutoff)
        original = self.write()
        with self.assertRaisesRegex(CommandRejected, "VERSION_CONFLICT"):
            self.write(replace(self.command, universe_digest="b" * 64))
        with self.assertRaisesRegex(CommandRejected, "REVALIDATION_TRANSITION_STALE"):
            self.write(replace(self.command, operation_key="other-valid-key"))
        self.assertEqual(self.write(), original)

    def test_new_evidence_between_impact_and_request_makes_the_transition_stale(self):
        stamp = self.command.effective_at
        self.case._write_inputs(replace(self.case.evidence(0), source_id="new-fixture-source",
                                        source_version_id="new-fixture-version"), stamp=stamp)
        with self.assertRaisesRegex(CommandRejected, "REVALIDATION_TRANSITION_STALE"):
            self.write()

    def test_intervening_verify_changes_the_census_even_without_advancing_the_cut(self):
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            result = self.case._verify(owner, self.action)
            self.assertEqual(result.status, "BLOCKED")
        finally:
            owner.shutdown()
        self.assertEqual(self.sequence(), self.command.knowledge_cutoff)
        with self.assertRaisesRegex(CommandRejected, "IMPACT_REPORT_INTEGRITY"):
            self.write()

    def test_submit_to_the_catalog_stays_unadmitted(self):
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            result = owner.submit(CommandEnvelope("fixture-batch", self.context.session_id, self.command),
                                  self.context).result(timeout=15)
        finally:
            owner.shutdown()
        self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
        self.assertEqual(self.sequence(), self.command.knowledge_cutoff)

    def test_decision_center_keeps_corroborated_impact_pending_after_engineering_commit(self):
        durable = self.write()
        with impact_http.NativeImpactJournalTests.api(self) as (route, headers):
            url = route + f"?scope_id={doc.SCOPE}"
            status, body = impact_http.http_fixture.CatalogHttpTests.request(url, headers)
            self.assertEqual(status, 200, body)
            self.assertEqual(body["report_id"], self.command.report_id)
            self.assertEqual(body["report_sha256"], self.command.report_sha256)
            self.assertEqual(body["affected_ids"], [self.action.action_id])
            self.assertEqual(body["target_path"]["source_version_id"], self.source)
            self.assertTrue(body["affected_paths"])
            with urlopen(Request(url, headers={**headers, "Accept": "text/html"}), timeout=5) as response:
                page = response.read().decode()
            self.assertIn(self.source, page)
            self.assertIn("Operational revalidation pending.", page)
            self.assertNotIn(durable.event_id, page)
            self.assertNotIn("ENGINEERING_MATCH", page)
            self.assertEqual(impact_http.http_fixture.CatalogHttpTests.request(
                route.removesuffix("/impact") + "/revalidate", headers, method="POST",
            )[0], 404)

    def test_altered_batch_payload_cannot_be_recovered(self):
        durable = self.write()
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._transaction():
                catalog._execute("MATCH (e:ChangeEvent {event_id:$id}) SET e.details=$body", id=durable.event_id,
                                 body=durable.canonical.replace("ENGINEERING_MATCH", "ALTERED_RESULT"))
        with self.assertRaisesRegex(CommandRejected, "REVALIDATION_JOURNAL_INTEGRITY"):
            self.write()
