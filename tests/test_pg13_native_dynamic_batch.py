"""Compare independent arms with native dynamic and transitive evidence."""

from dataclasses import replace
from datetime import timedelta
import json
import os
from pathlib import Path
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest
from proofgate_impact.publication_journal import (
    _observe, prepare_publication_journal, read_publication_journal, stage_publication_journal,
)
from proofgate_packs import validate_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_impact.pack_impact import _SnapshotEvidenceReader
from proofgate_revalidation.pack_shadow import _ShadowReadBudget, compare_pack_revalidation
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as doc
import test_pg11_native_selector_chain as chain


UNCHANGED = "document_identity_present"
DOCUMENTARY = "exact_document_review"


def dynamic_pack(*, changed=False):
    pack = chain.selector_chain_pack()
    manifest, files = pack.manifest, dict(pack.files)
    path = "rules/document-identity.json"
    rule = {
        "rule_id": UNCHANGED, "version": 1, "requires": [],
        "operator": {"id": "exists", "version": 1}, "params": {},
        "inputs": {"value": {"source": "action", "field": "document_id"}},
        "selector": {"action_type": doc.ACTION, "scopes": [doc.SCOPE]},
    }
    if changed:
        manifest["version"] = rule["version"] = 2
        rule.update(operator={"id": "state_in", "version": 1}, params={"allowed": ["other-document"]},
                    inputs={"observed": {"source": "action", "field": "document_id"}})
    files[path] = doc.canonical(rule)
    manifest["rules"].append(path)
    manifest["files"][path] = doc.sha256(files[path]).hexdigest()
    return validate_pack(doc.seal_manifest(manifest), files)


class NativeDynamicBatchTests(unittest.TestCase):
    def setUp(self, *, revalidation=False):
        operations = ("PROPOSE", "VERIFY", "REVALIDATE") if revalidation else ("PROPOSE", "VERIFY")
        self.case, self.action, original = chain.run_selector_chain_verify(self, pack=dynamic_pack(),
                                                                           operations=operations)
        self.assertEqual(original.status, "VALIDATED")
        self.review, self.registry, self.index = chain.selector_chain_sources()

    def publish(self, *sources, revoke=False):
        case = self.case
        stamp = case.instant.isoformat().replace("+00:00", "Z")
        revoker, grant = "fixture-review-revoker", "fixture-review-revoker-v1"
        if revoke:
            case._write_inputs(doc.authority(revoker, grant, revoker, None, ["REVOKE_SOURCE"]), stamp=stamp)
        updated = replace(case.evidence(0), source_id=chain.REVIEW_SOURCE, source_version_id=chain.REVIEW_SOURCE + "-v2",
                          supersedes=self.review.source_version_id, valid_to=self.review.valid_to)
        with audit.fixture_store(case.root) as (store, info):
            history = History(store)
            if revoke:
                details = doc.canonical({"authority_version_id": grant}).decode()
                _record_event(history, ChangeEvent("fixture-revoke-dynamic-review", "REVOKE_SOURCE",
                              Ref("Source", chain.REVIEW_SOURCE), revoker, stamp, stamp,
                              EvidenceReader(store).cutoff() + 1, details))
            for version in (*sources, updated):
                store.publish_source_version(version)
                detail = {"authority_version_id": doc.ANCHOR_ID, "supersedes_version_id": version.supersedes}
                event = ChangeEvent("fixture-publish-" + version.source_version_id, "PUBLISH_SOURCE",
                                    Ref("SourceVersion", version.source_version_id), doc.ANCHOR_ACTOR,
                                    stamp, stamp, EvidenceReader(store).cutoff() + 1, doc.canonical(detail).decode())
                _record_event(history, event)
        return PackImpactRequest(event.event_id, doc.SCOPE, doc.PACK,
                                 WorkCut(case.instant, event.recorded_sequence), change_kind="SOURCE_PUBLICATION")

    def compare(self, request, *, when=None):
        before = audit.native_audit(self.case.info.store_path)
        with audit.fixture_store(self.case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            context = TrustedContext(info.workspace_id, info.session_id, doc.AUTHOR, frozenset({doc.SCOPE}),
                                      "ASSESS_IMPACT")
            with store._read_transaction():
                result = compare_pack_revalidation(
                    catalog, request, context, anchors=self.case.settings.anchors,
                    clock=lambda: when if when is not None else request.expected_cut.effective_at,
                    verify_sources=self.case.settings.authority_sources,
                )
        self.assertEqual(audit.native_audit(self.case.info.store_path), before)
        for arm in (result.exhaustive, result.selective):
            self.assertLessEqual(arm.native_queries, PackImpactLimits().max_queries)
            self.assertEqual(sum(dict(arm.queries_by_phase).values()), arm.native_queries)
        return result

    def assert_match(self, result, *, reused=(), outcome="FAIL"):
        self.assertEqual((result.status, result.discrepancies), ("MATCH", ()),
                         (result.exhaustive.limitations, result.selective.limitations))
        self.assertEqual(result.exhaustive.impact.native_source_candidates, (self.action.action_id,))
        self.assertFalse(result.exhaustive.impact.independent_ids)
        (reference,) = result.selective.reference
        self.assertEqual(reference.prepared.reused_rules, reused)
        self.assertEqual(reference.prepared.evaluation.outcome, outcome)
        return reference

    def test_dynamic_dependencies_follow_two_publications_and_reuse_only_the_unchanged_rule(self):
        registry = replace(self.registry, source_version_id=chain.REGISTRY_SOURCE + "-v2", supersedes=chain.REGISTRY_ID)
        request = self.publish(registry)
        result = self.compare(request)
        reference = self.assert_match(result, reused=((UNCHANGED, 1),))
        compared = {row.rule_id: row.status for row in reference.coverage_comparison}
        self.assertEqual(compared, {DOCUMENTARY: "CHANGED", UNCHANGED: "STABLE"})
        self.assertEqual(tuple(item.parent.id for item in reference.expected_coverage.selector_dependencies),
                         (registry.source_version_id, chain.INDEX_ID))
        self.assertTrue(any(path[-1].target.id == chain.REVIEW_ID
                            for _, path in result.exhaustive.impact.native_source_paths))
        if name := os.environ.get("PROOFGATE_DYNAMIC_COMPARISON"):
            def measured(arm, ms):
                return dict(mode=arm.mode, queries=arm.native_queries, phases=dict(arm.queries_by_phase),
                            recomputed=arm.recomputed_check_ids, reused=arm.reused_check_ids,
                            predicates=arm.predicate_calls, ms=round(ms, 3))

            report = dict(status=result.status, discrepancies=result.discrepancies,
                          cut=request.expected_cut.recorded_sequence, effective_at=reference.prepared.plan.effective_at,
                          changed_coverage=compared, exhaustive=measured(result.exhaustive, result.exhaustive_ms),
                          selective=measured(result.selective, result.selective_ms))
            Path(name).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    def test_effective_time_change_recomputes_and_an_older_knowledge_cut_abstains(self):
        request = self.publish()
        cut = request.expected_cut
        later = replace(cut, effective_at=cut.effective_at + timedelta(seconds=1))
        self.assert_match(self.compare(replace(request, expected_cut=later)))
        stale = replace(cut, recorded_sequence=cut.recorded_sequence - 1)
        result = self.compare(replace(request, expected_cut=stale))
        self.assertEqual(result.status, "REVIEW_REQUIRED")
        self.assertIn("STALE_SOURCE_CUT", result.selective.limitations)
        self.assertFalse(result.selective.reused_check_ids)

    def test_retargeted_selector_to_missing_evidence_recomputes_without_reusing(self):
        index = chain._source(chain.INDEX_SOURCE, chain.INDEX_SOURCE + "-v2", "DOCUMENT_INDEX",
                              "registry_source_id", "missing-registry", chain.INDEX_END)
        request = self.publish(replace(index, supersedes=chain.INDEX_ID))
        reference = self.assert_match(self.compare(request), outcome="UNKNOWN")
        self.assertFalse(reference.expected_coverage.complete)

    def test_changed_authority_version_recomputes_even_when_action_fact_is_stable(self):
        grant = doc.authority(doc.AUTHOR_GRANT, doc.AUTHOR_GRANT + "-v2", doc.AUTHOR, doc.SCOPE,
                              ["PROPOSE", "VERIFY"])
        request = self.publish(replace(grant, supersedes=doc.AUTHOR_GRANT + "-v1"))
        reference = self.assert_match(self.compare(request))
        self.assertEqual({row.status for row in reference.coverage_comparison}, {"CHANGED"})

    def test_new_catalog_revision_requires_native_verification(self):
        self.case.instant += timedelta(seconds=1)
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            self.case.submit(owner, ActivatePack(dynamic_pack(changed=True), doc.SCOPE, 1), "PUBLISH_PACK",
                             doc.PUBLISHER)
        finally:
            owner.shutdown()
        result = self.compare(self.publish())
        self.assertEqual(result.status, "REVIEW_REQUIRED")
        self.assertIn("PUBLICATION_SELECTOR_PACK_MISMATCH", result.selective.limitations)
        self.assertFalse(result.selective.reused_check_ids)
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            decision = self.case._verify(owner, self.action)
        finally:
            owner.shutdown()
        self.assertEqual(decision.status, "BLOCKED")
        checks = audit.native_audit(self.case.info.store_path)["checks"]
        (changed,) = [row for row in checks if row["decision"] == decision.decision_id and row["rule"] == UNCHANGED]
        self.assertEqual((changed["version"], json.loads(changed["result"])["outcome"]), (2, "FAIL"))

    def test_revoked_dynamic_evidence_cannot_reuse_a_check(self):
        reference = self.assert_match(self.compare(self.publish(revoke=True)), outcome="UNKNOWN")
        self.assertEqual(dict(reference.prepared.evidence)["document_review"].resolution.status, "REVOKED")

    def test_conflicting_native_registry_versions_do_not_reuse(self):
        parallel = replace(self.registry, source_version_id=chain.REGISTRY_SOURCE + "-parallel")
        reference = self.assert_match(self.compare(self.publish(parallel)), outcome="UNKNOWN")
        self.assertEqual(dict(reference.prepared.evidence)["document_registry"].resolution.status, "CONFLICT")

    def test_event_projection_is_copied_and_bound_to_cut_and_transaction(self):
        request = self.publish()
        cut = request.expected_cut
        with audit.fixture_store(self.case.root) as (store, _):
            with store._read_transaction():
                reader = _SnapshotEvidenceReader(_ShadowReadBudget(store, PackImpactLimits()), cut)
                old = reader.events(cut.recorded_sequence - 1)
                current = reader.events(cut.recorded_sequence)
                self.assertNotIn(request.change_id, {row.event_id for row in old})
                current[-1].details.clear()
                self.assertIn("authority_version_id", reader.events(cut.recorded_sequence)[-1].details)
                with self.assertRaisesRegex(CommandRejected, "REVALIDATION_SNAPSHOT_MISMATCH"):
                    reader.events(cut.recorded_sequence + 1)
            with store._read_transaction(), self.assertRaisesRegex(CommandRejected, "REVALIDATION_SNAPSHOT_MISMATCH"):
                reader.events(cut.recorded_sequence)

    def check_journal(self, *, legacy):
        request = self.publish()
        case = self.case
        clock = lambda: case.instant
        anchors = case.settings.anchors
        with audit.fixture_store(case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            ctx = TrustedContext(info.workspace_id, info.session_id, doc.AUTHOR, frozenset({doc.SCOPE}), "ASSESS_IMPACT")
            with store._read_transaction():
                if legacy:
                    observed = replace(_observe(catalog, request, anchors=anchors, affirmative_dynamic=False),
                                       prepared_by=ctx.principal_id)
                else:
                    observed = prepare_publication_journal(catalog, request, ctx, anchors=anchors, clock=clock)
            with store._transaction():
                staged = stage_publication_journal(catalog, observed, ctx, clock=clock)
        with audit.fixture_store(case.root) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                cut = WorkCut(clock(), EvidenceReader(store).cutoff())
                reopened = read_publication_journal(catalog, request.change_id, doc.SCOPE, cut, anchors=anchors)
                self.assertEqual(reopened, staged)
        self.assertEqual(observed.report.complete, not legacy)
        self.assertEqual(observed.report.publication_dynamic_coverage, not legacy)

    def test_dynamic_journal_reopens_with_affirmative_selector_proof(self):
        self.check_journal(legacy=False)

    def test_previous_dynamic_coverage_is_still_readable_after_reopen(self):
        self.check_journal(legacy=True)
