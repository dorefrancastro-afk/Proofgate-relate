"""Compare a published policy against real purchase decisions on one Relate cut."""
from dataclasses import asdict, replace
import json
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate_execution.changes import PublishChange
from proofgate_graph.history import History, Link, Ref
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest, _ReadBudget, _SnapshotEvidenceReader
from proofgate_impact.publication_journal import prepare_publication_journal, stage_publication_journal
from proofgate_packs.catalog import CatalogCoordinator
from proofgate_revalidation.pack_shadow import compare_pack_revalidation
from proofgate_revalidation.publication_batch import (
    PublicationRevalidation, _arm_record, read_publication_across_engineering_marker, stage_publication_revalidation,
)
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_canonical_purchases as fixture


class NativePurchasePublicationTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.NativePurchaseOracleTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()

    def policy_change(self, *, conflicting=False, revalidation=False):
        case = self.case
        grants = ()
        if revalidation:
            grant = case.source_rows["authority-operator-v1"]
            data = dict(grant["data"], operations=[*grant["data"]["operations"], "REVALIDATE"])
            grants = (fixture.source_draft(grant | {"data": data, "source_id": "policy-batch-operator",
                                                   "source_version_id": "policy-batch-operator-v1"}),)
        scenario = case.seed("policy-change", extra=grants, v2_draft=True)
        if revalidation:
            case.settings = replace(case.settings, authority_sources=case.settings.authority_sources | {
                (fixture.OPERATOR, fixture.OPERATIONS): "policy-batch-operator",
                (fixture.OPERATOR, fixture.SERVICES): "policy-batch-operator",
            })
        actions, payloads = case.baseline(scenario)
        self.assertEqual([payloads[order]["amount_cents"] for order in ("OC101", "OC102")], [45000, 25000])
        case.set_clock("t1")
        with case.worker() as owner:
            baseline = case.verify_all(owner, actions, "policy-shadow-v1")
        case.assert_statuses(baseline, case.bundle.oracle["observations"]["baseline"]["statuses"])
        if conflicting:
            row = case.source_rows[fixture.V2]
            sibling = {**row, "source_version_id": "policy-operations-disputed",
                       "data": {**row["data"], "second_approval_above_cents": 47000}}
            with fixture.fixture_store(case.directory) as (store, _):
                store.publish_source_version(fixture.source_draft(sibling, supersedes=fixture.V1[fixture.OPERATIONS]))
            case.source_change(PublishChange(sibling["source_version_id"]), "policy-shadow-conflict", "PUBLISH_SOURCE")
        event, = scenario["events"]
        published = case.source_change(PublishChange(event["source_version_id"]), "policy-shadow-v2", "PUBLISH_SOURCE")
        self.aliases = {action.action_id: name for name, action in actions.items()}
        self.request = PackImpactRequest(
            published["event_id"], fixture.OPERATIONS, "compras",
            WorkCut(case.now, published["recorded_sequence"]), change_kind="SOURCE_PUBLICATION",
        )
        return actions, baseline

    def compare(self, **options):
        case = self.case
        with fixture.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            context = TrustedContext(info.workspace_id, info.session_id, fixture.OPERATOR,
                                     frozenset({fixture.OPERATIONS}), "ASSESS_IMPACT")
            with store._read_transaction():
                return compare_pack_revalidation(
                    catalog, self.request, context, anchors=case.anchors, clock=lambda: case.now,
                    verify_sources=case.settings.authority_sources, **options,
                )

    def test_same_cut_selective_and_exhaustive_agree_after_v2_publication(self):
        actions, baseline = self.policy_change()
        case = self.case
        before = fixture.native_audit(case.info.store_path)
        result = self.compare()
        self.assertEqual(fixture.native_audit(case.info.store_path), before)
        self.assertEqual((result.status, result.discrepancies), ("MATCH", ()),
                         (result.exhaustive.limitations, result.selective.limitations))
        expected = case.bundle.oracle["observations"]["v2-pending"]["impacted_order_ids"]
        for arm in (result.exhaustive, result.selective):
            self.assertTrue(arm.impact.complete, arm.impact.limitations)
            self.assertEqual(sorted(self.aliases[item] for item in arm.candidate_ids), sorted(expected))
            self.assertEqual(arm.impact.uncertain_ids, ())
            self.assertTrue(all(path[-1].target.id == fixture.V1[fixture.OPERATIONS]
                                for _, path in arm.impact.native_source_paths))
            self.assertLessEqual(arm.native_queries, PackImpactLimits().max_queries)
            self.assertTrue(all(row.expected_coverage.complete for row in arm.reference))
            decisions = {self.aliases[row.prepared.action.action_id]: row.prepared.evaluation.outcome
                         for row in arm.reference}
            self.assertEqual(decisions, {"OC101": "FAIL", "OC102": "PASS", "OC104": "PASS"})
        self.assertTrue(result.selective.reused_check_ids)
        self.assertFalse(result.exhaustive.reused_check_ids)

        with case.worker() as owner:
            verified = case.verify_all(owner, {name: actions[name] for name in expected}, "policy-shadow-current")
        case.assert_statuses(verified, {"OC101": "BLOCKED", "OC102": "VALIDATED", "OC104": "VALIDATED"})
        self.assertEqual(verified["OC101"].obligations[0]["code"], "APPROVAL_REQUIRED")
        reopened = case.reopened()
        services = case.native_row(reopened, baseline["OC103"], actions["OC103"], 2)
        self.assertEqual(services["current"], baseline["OC103"].decision_id)
        fixture.record("purchase-policy-selective", {
            "status": result.status, "discrepancies": result.discrepancies, "cut": asdict(self.request.expected_cut)
            | {"effective_at": self.request.expected_cut.effective_at.isoformat()},
            "affected": expected, "other_scope_decision_preserved": services["current"],
            "current": {name: item.status for name, item in verified.items()},
            "native_counts_after_reopen": reopened["counts"], "arms": [
                {"mode": arm.mode, "queries": arm.native_queries, "phases": dict(arm.queries_by_phase),
                 "recomputed": len(arm.recomputed_check_ids), "reused": len(arm.reused_check_ids),
                 "predicates": arm.predicate_calls, "ms": round(ms, 3)}
                for arm, ms in ((result.exhaustive, result.exhaustive_ms), (result.selective, result.selective_ms))
            ],
        })

    def test_durable_policy_batch_reopens_and_rejects_stale_or_unauthorized_requests(self):
        actions, baseline = self.policy_change(revalidation=True)
        case = self.case
        cut = self.request.expected_cut
        limits = PackImpactLimits()
        before = fixture.native_audit(case.info.store_path)
        with fixture.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            context = TrustedContext(info.workspace_id, info.session_id, fixture.OPERATOR,
                                     frozenset({fixture.OPERATIONS}), "ASSESS_IMPACT")
            with store._read_transaction():
                prepared = prepare_publication_journal(catalog, self.request, context, anchors=case.anchors,
                                                       clock=case.settings.clock)
            self.assertTrue(prepared.report.complete, prepared.report.limitations)
            with store._transaction():
                position = stage_publication_journal(catalog, prepared, context, clock=case.settings.clock).position
        self.assertEqual(position.recorded_sequence, cut.recorded_sequence + 1)

        command = PublicationRevalidation(
            self.request.change_id, fixture.OPERATIONS, "policy-v2-batch-key", position.report_id,
            position.analyzed_report_sha256, prepared.report.effective_at, position.recorded_sequence,
            prepared.report.universe_digest,
        )
        context = replace(context, operation="REVALIDATE_IMPACT")
        options = dict(clock=case.settings.clock, anchors=case.anchors, authority_sources=case.settings.authority_sources)
        owner = CatalogCoordinator.start(case.settings)
        try:
            reply = owner.submit(CommandEnvelope("prepare-policy-batch", context.session_id, command),
                                 context).result(timeout=10)
            self.assertEqual((reply.status, reply.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
        finally:
            owner.shutdown()

        with fixture.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"), store._transaction():
                stage_publication_revalidation(catalog, command, replace(context, scopes=frozenset({fixture.SERVICES})),
                                               **options)
            with self.assertRaisesRegex(CommandRejected, "QUERY_BUDGET_EXHAUSTED"), store._transaction():
                stage_publication_revalidation(catalog, command, context, limits=PackImpactLimits(max_queries=25),
                                               **options)
            with self.assertRaisesRegex(RuntimeError, "deliberate rollback"), store._transaction():
                staged = stage_publication_revalidation(catalog, command, context, limits=limits, **options)
                raise RuntimeError("deliberate rollback")
            with store._read_transaction():
                self.assertEqual(EvidenceReader(store).cutoff(), cut.recorded_sequence + 1)
                self.assertIsNone(History(store).get(Ref("ChangeEvent", staged.event_id)))
            with store._transaction():
                committed = stage_publication_revalidation(catalog, command, context, limits=limits, **options)
            self.assertEqual(committed, staged)

        with fixture.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with self.assertRaisesRegex(CommandRejected, "VERSION_CONFLICT"), store._transaction():
                stage_publication_revalidation(catalog, replace(command, universe_digest="b" * 64), context, **options)
            with self.assertRaisesRegex(CommandRejected, "REVALIDATION_TRANSITION_STALE"), store._transaction():
                stage_publication_revalidation(catalog, replace(command, operation_key="new-key"), context, **options)
            with store._transaction():
                self.assertEqual(stage_publication_revalidation(catalog, command, context, limits=limits, **options),
                                 committed)
            with store._read_transaction():
                current = WorkCut(cut.effective_at, EvidenceReader(store).cutoff())
                self.assertEqual(current.recorded_sequence, cut.recorded_sequence + 2)
                restored = read_publication_across_engineering_marker(
                    catalog, command.change_id, command.scope_id, current, anchors=case.anchors,
                )
                self.assertEqual(restored.position, position)
                history = History(store)
                self.assertEqual(history.links(Ref("ChangeEvent", committed.event_id)),
                                 (Link("TARGETS", Ref("SourceVersion", fixture.V2)),))
                body = json.loads(committed.canonical)
                for observed in body["actions"]:
                    self.assertIsNone(history.get(Ref("Decision", observed["evaluated_decision_id"])))
                    self.assertIsNotNone(history.get(Ref("Decision", observed["prior_decision_id"])))
        self.assertEqual(fixture.native_audit(case.info.store_path), before)
        observed = {self.aliases[row["action_id"]]: row["outcome"] for row in body["actions"]}
        self.assertEqual(observed, {"OC101": "FAIL", "OC102": "PASS", "OC104": "PASS"})
        self.assertNotIn(actions["OC103"].action_id, {row["action_id"] for row in body["actions"]})
        self.assertEqual(case.native_row(case.reopened(), baseline["OC103"], actions["OC103"], 2)["current"],
                         baseline["OC103"].decision_id)
        self.assertEqual(body["status"], "ENGINEERING_MATCH")
        self.assertLessEqual(body["comparison"]["exhaustive_queries"], limits.max_queries)
        self.assertLessEqual(body["comparison"]["selective_queries"], limits.max_queries)
        fixture.record("purchase-policy-durable", {
            "status": body["status"], "analysis_cut": body["analysis_cut"], "report_sequence": position.recorded_sequence,
            "journal_sequence": current.recorded_sequence, "outcomes": observed,
            "comparison": body["comparison"], "marker_id": committed.event_id,
            "recovered": True, "rolled_back": True, "runtime_registered": False,
            "affected": sorted(observed), "other_scope_decision_preserved": baseline["OC103"].decision_id,
        })

    def test_prewrite_projection_rejects_an_out_of_band_native_mutation(self):
        actions, _ = self.policy_change()
        before = fixture.native_audit(self.case.info.store_path)
        with fixture.fixture_store(self.case.directory) as (store, _):
            budget = _ReadBudget(store, PackImpactLimits(), prewrite=True)
            with self.assertRaisesRegex(RuntimeError, "rollback fixture mutation"), store._transaction():
                budget.reuse_snapshot_reads()
                reader = _SnapshotEvidenceReader(budget, self.request.expected_cut, writable=True)
                cutoff = self.request.expected_cut.recorded_sequence
                self.assertTrue(reader.events(cutoff))
                rows = store._execute(
                    "MATCH (a:Action {action_id:$id}) SET a.state='PROPOSED' RETURN a.state AS state",
                    {"id": actions["OC101"].action_id},
                ).data()
                self.assertEqual(rows, [{"state": "PROPOSED"}])
                with self.assertRaisesRegex(CommandRejected, "PREWRITE_SNAPSHOT_STALE"):
                    reader.events(cutoff)
                with self.assertRaisesRegex(CommandRejected, "PREWRITE_SNAPSHOT_STALE"):
                    budget._execute("RETURN 2 AS expected")
                raise RuntimeError("rollback fixture mutation")
        self.assertEqual(fixture.native_audit(self.case.info.store_path), before)

    def test_low_budget_abstains_and_retains_no_independence(self):
        self.policy_change()
        result = self.compare(limits=PackImpactLimits(max_queries=25))
        self.assertEqual(result.status, "REVIEW_REQUIRED")
        for arm in (result.exhaustive, result.selective):
            self.assertFalse(arm.impact.complete)
            self.assertEqual((arm.impact.independent_ids, arm.reference, arm.reused_check_ids), ((), (), ()))

    def test_snapshot_reads_are_isolated_from_callers_and_other_transactions(self):
        self.policy_change()
        with fixture.fixture_store(self.case.directory) as (store, info):
            budget = _ReadBudget(store, PackImpactLimits(max_queries=1))
            statement = "MATCH (a:Action {session_id:$session}) RETURN count(a) AS total"
            params = {"session": info.session_id}
            with store._read_transaction():
                budget.reuse_snapshot_reads()
                budget._execute(statement, params).data()[0]["total"] = -1
                self.assertEqual(budget._execute(statement, params).data(), [{"total": 4}])
                self.assertEqual(budget.dispatched, 1)
            with store._read_transaction(), self.assertRaisesRegex(CommandRejected, "READ_SNAPSHOT_REQUIRED"):
                budget._execute(statement, params)

    def test_competing_policy_abstains_without_reusing_approval_threshold(self):
        actions, _ = self.policy_change(conflicting=True)
        result = self.compare()
        self.assertEqual((result.exhaustive.mode, result.selective.mode),
                         ("FULL_REFERENCE_INCOMPLETE", "SELECTIVE_SHADOW_INCOMPLETE"))
        for arm in (result.exhaustive, result.selective):
            self.assertEqual(len(arm.reference), 3)
            self.assertTrue(all(row.prepared.evaluation.outcome == "UNKNOWN"
                                and not row.expected_coverage.complete for row in arm.reference))
            self.assertFalse(arm.reused_check_ids)
        with self.assertRaisesRegex(CommandRejected, "REVALIDATION_EVIDENCE_INCOMPLETE"):
            _arm_record(result)
        with self.case.worker() as owner:
            decision = self.case.verify(owner, actions["OC102"], "policy-shadow-conflict-current")
        self.assertEqual(decision.status, "REVIEW_REQUIRED")
        self.assertFalse(decision.coverage.complete)
        self.case.reopened()


if __name__ == "__main__":
    unittest.main()
