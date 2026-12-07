"""Rehearse the purchase gateway on native fixtures while release is held."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
from threading import Barrier
import unittest

from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate_execution.changes import RevokeSource
from proofgate_execution.pack_admission import ReviewedExecutionRules, assess_execution_evidence
from proofgate_execution.pack_writer import ExecutePackAction, execute_action
from proofgate_graph.history import Ref
from proofgate_packs.catalog import CatalogCoordinator

import test_pg11_canonical_purchases as purchases
import test_pg14_execution_applicability as applicability


class DemoGovernanceTests(unittest.TestCase):
    def setUp(self):
        fixture = applicability.PurchaseExecutionApplicabilityTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case = fixture.case
        self.actions = fixture.actions
        with purchases.fixture_store(self.case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                self.rule = applicability._rule(catalog, self.actions["OC102"], self.case.settings, ())
        self.rules = ReviewedExecutionRules(((self.rule, self.rule.digest()),))

    def assess(self, name, **overrides):
        settings = self.case.settings
        options = dict(
            operator_sources=settings.authority_sources,
            anchors=settings.anchors,
            clock=settings.clock,
            reviewed_rules=self.rules,
        ) | overrides
        action = self.actions[name]
        target, context = applicability._request(action, purchases.OPERATOR)
        with purchases.fixture_store(self.case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                return assess_execution_evidence(catalog, target, context, **options)

    def test_owner_rules_have_one_exact_match_and_cannot_be_overridden(self):
        rule = self.rule
        policy = (rule, rule.digest())
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            ReviewedExecutionRules((policy, policy))
        with self.assertRaisesRegex(ValueError, "reviewed pin"):
            ReviewedExecutionRules(((rule, "0" * 64),))
        mutable = replace(rule, pg35_required=[])
        with self.assertRaisesRegex(ValueError, "Malformed"):
            ReviewedExecutionRules(((mutable, mutable.digest()),))
        for update in (
            {"scope_id": purchases.SERVICES},
            {"scope_revision": "previous-scope-revision"},
            {"pack_version": rule.pack_version + 1},
            {"pack_sha256": "a" * 64},
            {"environment": "another-environment"},
            {"action_type": "other-action"},
        ):
            with self.subTest(update=update):
                different = replace(rule, **update)
                unavailable = ReviewedExecutionRules(((different, different.digest()),))
                outcome = self.assess("OC102", reviewed_rules=unavailable)
                self.assertEqual((outcome.status, outcome.reason),
                                 ("REVIEW_REQUIRED", "EXECUTION_APPLICABILITY_UNREVIEWED"))

        with self.assertRaisesRegex(CommandRejected, "EXECUTION_APPLICABILITY_CONFLICT"):
            self.assess("OC102", rule=rule, reviewed_rule_sha256=rule.digest())
        self.assertEqual(self.assess("OC102").status, "EVIDENCE_SATISFIED")
        self.assertEqual(self.assess("OC101").status, "BLOCKED")

    def test_normal_gateway_stays_closed_for_both_orders_under_concurrent_retries(self):
        before = purchases.native_audit(self.case.info.store_path)
        submitted = []
        for reopen in range(2):
            owner = CatalogCoordinator.start(self.case.settings)
            try:
                barrier = Barrier(2)

                def submit(name):
                    action = self.actions[name]
                    target, context = applicability._request(action, purchases.OPERATOR)
                    command = ExecutePackAction(
                        target.action_id, target.action_revision, target.payload_hash, target.scope_id,
                        f"demo-purchase-{name}",
                    )
                    envelope = CommandEnvelope(f"demo-execute-{name}", action.session_id, command)
                    barrier.wait(timeout=10)
                    result = owner.submit(envelope, context).result(timeout=10)
                    return name, result.status, result.code

                with ThreadPoolExecutor(max_workers=2) as pool:
                    submitted.extend((reopen, name, status, code)
                                     for name, status, code in pool.map(submit, ("OC101", "OC102")))
            finally:
                owner.shutdown()

        self.assertTrue(all((status, code) == (ResultStatus.REJECTED, "UNAUTHORIZED")
                            for _, _, status, code in submitted))
        after = purchases.native_audit(self.case.info.store_path)
        self.assertEqual(before, after)
        ledger = {label: after["counts"][label] for label in purchases.LEDGER_LABELS}
        self.assertEqual(ledger, dict.fromkeys(purchases.LEDGER_LABELS, 0))

        destination = os.environ.get("PROOFGATE_PG14_DEMO_REPORT")
        if destination:
            with Path(destination).open("x", encoding="utf-8") as output:
                json.dump({
                    "mode": "GATEWAY_CLOSED_REHEARSAL", "positive": "NOT_RUN",
                    "venue": "NATIVE_RELATE_FICTIONAL_STORE",
                    "test_applicability": asdict(self.rule),
                    "test_applicability_sha256": self.rule.digest(),
                    "attempts": [
                        {"reopen": reopen, "order": name, "status": status, "code": code}
                        for reopen, name, status, code in submitted
                    ],
                    "evidence_assessments": {order: self.assess(order).status for order in ("OC101", "OC102")},
                    "ledger_counts_after_reopen": ledger,
                }, output, sort_keys=True, indent=2)
                output.write("\n")

    def test_writer_uses_same_owner_pin_and_rolls_back_review_only_decision(self):
        before = purchases.native_audit(self.case.info.store_path)
        target, context = applicability._request(self.actions["OC102"], purchases.OPERATOR)
        request = ExecutePackAction(target.action_id, target.action_revision, target.payload_hash,
                                    target.scope_id, "demo-rollback-key")
        settings = self.case.settings
        with purchases.fixture_store(self.case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with self.assertRaisesRegex(RuntimeError, "stop before commit"), store._transaction():
                outcome = execute_action(
                    catalog, request, context, operator_sources=settings.authority_sources,
                    anchors=settings.anchors, clock=settings.clock, request_id="demo-rollback",
                    reviewed_rules=self.rules,
                )
                self.assertEqual((outcome.effect_outcome, outcome.status, outcome.error), (
                    "UNKNOWN", "REVIEW_REQUIRED", "PG35_PROVENANCE_ADMISSION_UNAVAILABLE",
                ))
                self.assertIsNotNone(outcome.decision_id)
                self.assertIsNone(outcome.receipt_id)
                raise RuntimeError("stop before commit")
        self.assertEqual(purchases.native_audit(self.case.info.store_path), before)

    def test_current_cut_cannot_reuse_a_verdict_after_quote_revocation(self):
        eligible = self.assess("OC102")
        self.assertEqual(eligible.status, "EVIDENCE_SATISFIED")
        quote = dict(eligible.evidence)["quote"]
        self.case.source_change(RevokeSource(Ref("SourceVersion", quote)), "demo-quote-revocation", "REVOKE_SOURCE")
        before = purchases.native_audit(self.case.info.store_path)
        result = self.assess("OC102")
        self.assertIn(result.status, ("BLOCKED", "REVIEW_REQUIRED"))
        self.assertNotIn("quote", dict(result.evidence))
        self.assertGreater(result.subject.knowledge_cutoff_sequence, eligible.subject.knowledge_cutoff_sequence)
        self.assertEqual(purchases.native_audit(self.case.info.store_path), before)
