"""Same-cut comparison from sealed native VERIFY history in disposable stores."""

from dataclasses import replace
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.request import Request, urlopen

from proofgate.api_protocol import TrustedContext
from proofgate_evaluation.pack_decisions import pack_check_ids
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest
from proofgate_impact.publication_journal import prepare_publication_journal, stage_publication_journal
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_packs.manifest import validate_pack
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_revalidation.pack_shadow import compare_pack_revalidation
from proofgate_revalidation.pack_selective import corroborated_checks
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as doc
import test_pg12_pack_impact as publication_fixture
import test_pg12_publication_journal as journal_fixture


ENGINEERING_LIMITS = PackImpactLimits(max_queries=1500)


class NativePublicationSelectiveTests(unittest.TestCase):
    def setUp(self):
        fixture = publication_fixture.NativeDocumentImpactTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case = case = fixture.case
        # A two-check dependency is needed to prove multi-hop inverse paths
        # and to observe prerequisite PASS propagation in the selective arm.
        pack = fixture._added_rule()
        files = dict(pack.files)
        path = "rules/approved-publication-digest.json"
        rule = json.loads(files[path])
        rule["requires"] = [{"id": "exact_document_review", "version": 1}]
        rule["params"]["allowed"] = list(doc.DIGESTS)
        files[path] = doc.canonical(rule)
        manifest = pack.manifest | {"version": 1}
        manifest["files"][path] = doc.sha256(files[path]).hexdigest()
        self.pack = validate_pack(doc.seal_manifest(manifest), files)
        other = replace(case.evidence(0), source_id="other-project-review", source_version_id="other-project-review-v1")
        case._write_inputs(other, stamp=doc.START)
        case.instant = doc.T1
        owner = CatalogCoordinator.start(case.settings)
        try:
            case.submit(owner, ActivatePack(self.pack, doc.SCOPE, None), "PUBLISH_PACK", doc.PUBLISHER)
            self.old = self.propose(owner, doc._draft(0))
            self.independent = self.propose(owner, doc._draft(0).replace(doc.VERSIONS[0].encode(),
                                                                        other.source_version_id.encode()))
            for action in (self.old, self.independent):
                case._approve(owner, action)
                result = case._verify(owner, action)
                self.assertEqual(result.status, "VALIDATED")
                self.assertTrue(result.coverage.complete)
        finally:
            owner.shutdown()
        stamp = case.instant.isoformat().replace("+00:00", "Z")
        with audit.fixture_store(case.root) as (store, info):
            store.publish_source_version(case.evidence(1))
            sequence = EvidenceReader(store).cutoff() + 1
            event = ChangeEvent("native-publication-selective", "PUBLISH_SOURCE",
                                Ref("SourceVersion", doc.VERSIONS[1]), doc.ANCHOR_ACTOR, stamp, stamp, sequence,
                                doc.canonical({"authority_version_id": doc.ANCHOR_ID,
                                               "supersedes_version_id": doc.VERSIONS[0]}).decode())
            _record_event(History(store), event)
        self.request = PackImpactRequest(event.event_id, doc.SCOPE, doc.PACK, WorkCut(case.instant, sequence),
                                         change_kind="SOURCE_PUBLICATION")
        self.context = TrustedContext(info.workspace_id, info.session_id, doc.AUTHOR, frozenset({doc.SCOPE}),
                                      "ASSESS_IMPACT")
        self.anchors = case.settings.anchors
        self.clock = lambda: case.instant

    def propose(self, owner, payload):
        return self.case.submit(owner, ProposePackAction(doc.PACK, doc.SCOPE, doc.ACTION, payload), "PROPOSE")

    def compare(self, **options):
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                return compare_pack_revalidation(catalog, self.request, self.context, anchors=self.anchors,
                                                 clock=self.clock, **options)

    def test_native_inverse_and_selective_equal_oracle_after_reopen(self):
        before = audit.native_audit(self.case.info.store_path)
        verify_sources = self.case.settings.authority_sources
        result = self.compare(verify_sources=verify_sources)
        engineering = self.compare(verify_sources=verify_sources, limits=ENGINEERING_LIMITS)
        full, selective = result.exhaustive, result.selective
        self.assertEqual((result.exhaustive, result.selective), (engineering.exhaustive, engineering.selective))
        self.assertEqual((engineering.status, engineering.discrepancies), ("MATCH", ()))
        for arm in (full, selective):
            phases = dict(arm.queries_by_phase)
            self.assertEqual(sum(phases.values()), arm.native_queries)
            self.assertLessEqual(arm.native_queries, PackImpactLimits().max_queries)
            self.assertGreater(arm.reused_event_projections, 0)
            self.assertTrue(all(phases[name] > 0 for name in (
                "census", "resolution", "inverse_routes", "historical", "coverage_comparison",
            )))
        impact = full.impact
        self.assertTrue(impact.complete, impact.limitations)
        self.assertEqual(impact.native_source_candidates, (self.old.action_id,))
        self.assertEqual(impact.independent_ids, (self.independent.action_id,))
        self.assertFalse(impact.uncertain_ids)
        self.assertTrue(any(len(path) == 4 for _, path in impact.native_source_paths))
        self.assertTrue(all(path[-1].target.id == doc.VERSIONS[0] for _, path in impact.native_source_paths))
        self.assertEqual((result.status, result.discrepancies), ("MATCH", ()))
        self.assertEqual(len(full.recomputed_check_ids), 6)
        self.assertEqual(len(selective.reused_check_ids), 2)
        self.assertEqual(len(selective.recomputed_check_ids), 4)
        self.assertEqual(full.predicate_calls - selective.predicate_calls, 2)
        by_action = {item.prepared.action.action_id: item.prepared for item in selective.reference}
        self.assertEqual(by_action[self.old.action_id].evaluation.outcome, "UNKNOWN")
        self.assertEqual(by_action[self.old.action_id].reused_rules, ())
        retained = by_action[self.independent.action_id]
        self.assertEqual(retained.evaluation.outcome, "PASS")
        self.assertEqual(retained.reused_rules, (("exact_document_review", 1), ("approved_publication_digest", 1)))
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)
        if name := os.environ.get("PROOFGATE_NATIVE_COMPARISON"):
            def measures(arm, ms):
                checks = []
                for item in arm.reference:
                    prepared = item.prepared
                    ids = pack_check_ids(prepared.plan, item.expected_coverage.decision.id)
                    for result in prepared.evaluation.checks:
                        key = result.rule_id, result.version
                        checks.append(dict(action=prepared.action.action_id, rule=key, check_id=ids[key],
                                           outcome=result.check.outcome, reused=key in prepared.reused_rules))
                return dict(mode=arm.mode, queries=arm.native_queries, ms=round(ms, 3), checks=checks,
                            phases=dict(arm.queries_by_phase), reused_event_projections=arm.reused_event_projections,
                            checks_executed=arm.recomputed_check_ids, checks_reused=arm.reused_check_ids,
                            predicates=arm.predicate_calls, limitations=arm.limitations)

            artifact = dict(status=result.status, discrepancies=result.discrepancies,
                            cut=impact.cutoff, effective_at=impact.effective_at, coverage=impact.coverage_status,
                            query_limit=PackImpactLimits().max_queries,
                            affected=impact.native_source_candidates, independent=impact.independent_ids,
                            exhaustive=measures(full, result.exhaustive_ms),
                            selective=measures(selective, result.selective_ms),
                            engineering=dict(query_limit=ENGINEERING_LIMITS.max_queries, status=engineering.status,
                                             exhaustive=measures(engineering.exhaustive, engineering.exhaustive_ms),
                                             selective=measures(engineering.selective, engineering.selective_ms)))
            Path(name).write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")

    def test_partial_or_divergent_graph_and_missing_grant_fail_closed(self):
        for limits in (PackImpactLimits(max_actions=1), PackImpactLimits(max_queries=4)):
            result = self.compare(verify_sources=self.case.settings.authority_sources, limits=limits)
            self.assertEqual(result.status, "REVIEW_REQUIRED")
            self.assertFalse(result.exhaustive.impact.complete)
            self.assertFalse(result.selective.impact.independent_ids or result.selective.reused_check_ids)
        result = self.compare(verify_sources={})
        self.assertEqual(result.status, "REVIEW_REQUIRED")
        self.assertIn("VERIFY_AUTHORITY_MISSING", result.selective.limitations)
        with patch("proofgate_impact.source_publication_impact._reverse", return_value=()):
            divergent = self.compare(verify_sources=self.case.settings.authority_sources)
        self.assertEqual(divergent.status, "REVIEW_REQUIRED")
        self.assertIn("SOURCE_PATH_SHADOW_DIVERGENCE", divergent.exhaustive.impact.limitations)
        self.assertFalse(divergent.exhaustive.impact.independent_ids or divergent.selective.reused_check_ids)
        capped = self.compare(verify_sources=self.case.settings.authority_sources,
                              limits=PackImpactLimits(max_queries=500))
        self.assertEqual(capped.status, "REVIEW_REQUIRED")
        self.assertIn("QUERY_BUDGET_EXHAUSTED", capped.selective.limitations)
        self.assertEqual(capped.selective.native_queries, 500)
        self.assertEqual(sum(dict(capped.selective.queries_by_phase).values()), 500)
        self.assertFalse(capped.selective.reused_check_ids)

    def test_comparison_rejects_a_different_selective_result(self):
        def different(*args):
            return {identity: replace(check, observed_value="deliberate discrepancy")
                    for identity, check in corroborated_checks(*args).items()}

        with patch("proofgate_revalidation.pack_shadow.corroborated_checks", side_effect=different):
            result = self.compare(verify_sources=self.case.settings.authority_sources)
        self.assertEqual((result.status, result.discrepancies), ("DIVERGENCE", (self.independent.action_id,)))

    def test_real_http_returns_correlated_paths_from_the_reopened_journal(self):
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                saved = prepare_publication_journal(catalog, self.request, self.context, anchors=self.anchors, clock=self.clock)
            with store._transaction():
                first = stage_publication_journal(catalog, saved, self.context, clock=self.clock)
            with store._transaction():
                self.assertEqual(stage_publication_journal(catalog, saved, self.context, clock=self.clock), first)
        with journal_fixture.NativeImpactJournalTests.api(self) as (route, headers):
            request = journal_fixture.http_fixture.CatalogHttpTests.request
            url = route + f"?scope_id={doc.SCOPE}"
            self.assertEqual(request(url)[0], 401)
            self.assertEqual(request(url, {**headers, "X-ProofGate-Session": "stale"})[0], 404)
            self.assertEqual(request(route + "?scope_id=OTHER", headers)[0], 404)
            revalidate = route.removesuffix("/impact") + f"/revalidate?scope_id={doc.SCOPE}"
            self.assertEqual(request(revalidate, headers, method="POST")[0], 404)
            status, body = request(url, headers)
            self.assertEqual(status, 200, body)
            self.assertEqual(body["coverage"], "COMPLETE")
            self.assertEqual(body["affected_ids"], [self.old.action_id])
            self.assertEqual(body["independent_ids"], [self.independent.action_id])
            self.assertTrue(any(len(path["edges"]) == 4 for path in body["affected_paths"]))
            with urlopen(Request(url, headers={**headers, "Accept": "text/html"}), timeout=5) as response:
                self.assertEqual(response.headers.get_content_type(), "text/html")
                self.assertEqual(response.headers["Vary"], "Accept")
                page = response.read().decode("utf-8")
            for phrase in ("Coverage COMPLETE", "Operational revalidation pending", self.old.action_id,
                           self.independent.action_id, "Corroborated dependency paths"):
                self.assertIn(phrase, page)
