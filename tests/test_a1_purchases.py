"""Acceptance through the shared CLI/HTTP purchase service and a closed Relate store."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import relate

from proofgate.a1_purchases import ALFA_REPLACEMENT, Purchases
from proofgate_evaluation import VerifyAction
from proofgate_graph import GraphCoordinator
from proofgate.replay_seed import _source
from proofgate.commands import CommandContext, CommandEnvelope, ResultStatus
from proofgate.replay import _target
from proofgate.replay_runtime import ReplayFailure, ReplayRuntime
from proofgate.storage import CommitOutcomeUnknown
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, ExecutionStore, PublishChange, RecoverExecution
from proofgate.replay_seed import load_fixture


ALFA = "certificate-supplier-a-v1"
BETA = "certificate-supplier-b-v1"
POLICY = "policy-operations-v2"


class PurchasesTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())) / "sessions"
        self.room = Purchases(root)
        self.baseline = self.room.start()
        self.session = self.baseline["session_id"]

    def test_source_lookup_is_read_only_and_reopens(self):
        self.assertEqual(
            {row["order_id"]: row["state"] for row in self.baseline["orders"]},
            load_fixture().oracle["observations"]["baseline"]["statuses"],
        )
        for source, expected in [(ALFA, ["OC101", "OC104"]), (BETA, ["OC102"]),
                                 (POLICY, ["OC101", "OC102", "OC104"])]:
            with self.subTest(source=source):
                result = self.room.impact(self.session, source)
                self.assertEqual([row["order_id"] for row in result["candidates"]], expected)
                self.assertEqual(result["coverage_status"], "COMPLETE", result)
                self.assertEqual(self.room.impact(self.session, source), result)
        self.assertEqual(self.room.state(self.session), self.baseline)

    def test_change_retries_and_keeps_independent_decisions(self):
        for source, held, reason in [
            (ALFA, {"OC101", "OC104"}, "CERTIFICATE_REVOKED"),
            (BETA, {"OC102"}, "CERTIFICATE_REVOKED"),
            (POLICY, {"OC101"}, "APPROVAL_REQUIRED"),
        ]:
            with self.subTest(source=source):
                session = self.room.start()["session_id"]
                impact = self.room.impact(session, source)
                after = self.room.change(session, source)
                self.assertEqual(after, self.room.change(session, source))
                self.assertEqual(impact["candidates"], self.room.impact(session, source)["candidates"])
                self.assertEqual(after["change"]["source_version_id"], source)
                self.assertEqual({row["order_id"] for row in after["orders"] if row["state"] == "BLOCKED"}, held)
                for row in after["orders"]:
                    if row["order_id"] in held:
                        self.assertIn(reason, row["reason_codes"])
                    if row["order_id"] in impact["independent_order_ids"]:
                        self.assertEqual(row["initial_decision_id"], row["current_decision_id"])

    def test_missing_route_certifies_no_independence(self):
        self.room.change(self.session, ALFA)
        preview = self.room.impact(self.session, ALFA)
        target = preview["candidates"][0]["paths"][0][-1]
        self.assertEqual(target["target"]["id"], ALFA)
        path = self.room.root / self.baseline["store_path"]
        with relate.connect(str(path)) as connection:
            rows = connection.execute(
                "MATCH (c:CheckResult {session_id:$session,check_id:$check})-[r:DEPENDS_ON]->"
                "(v:SourceVersion {session_id:$session,source_version_id:$version}) "
                "DELETE r RETURN 1 AS removed",
                {"session": self.session, "check": target["source"]["id"], "version": ALFA},
            ).data()
            self.assertEqual(rows, [{"removed": 1}])
        preview = self.room.impact(self.session, ALFA)
        self.assertEqual(preview["coverage_status"], "INCOMPLETE")
        self.assertEqual(preview["independent_order_ids"], [])
        self.assertIn("PRIOR_COVERAGE_INCOMPLETE", preview["limitations"])
        with self.assertRaisesRegex(ReplayFailure, "Complete evidence coverage"):
            self.room.replace_certificate(self.session)
        self.assertIsNone(self.room.state(self.session)["replacement"])

    def test_replacement_resumes_and_reopens_with_both_certificate_paths(self):
        with self.assertRaisesRegex(ReplayFailure, "Alfa revocation"):
            self.room.replace_certificate(self.session)
        held = self.room.change(self.session, ALFA)
        old = {row["order_id"]: row for row in held["orders"]}
        target = old["OC104"]["action_id"]
        send = ReplayRuntime.send

        def pause_before_verify(runtime, worker, payload, *args, **kwargs):
            if isinstance(payload, VerifyAction):
                raise ReplayFailure("TEST_INTERRUPTION", "Interrupted after publishing replacement")
            return send(runtime, worker, payload, *args, **kwargs)

        with patch.object(ReplayRuntime, "send", pause_before_verify):
            with self.assertRaisesRegex(ReplayFailure, "Interrupted"):
                self.room.replace_certificate(self.session)
        interrupted = self.room.state(self.session)
        self.assertEqual(interrupted["replacement"]["source_version_id"], ALFA_REPLACEMENT)
        reopened = Purchases(self.room.root)
        final = reopened.replace_certificate(self.session)
        self.assertEqual(final["replacement"], interrupted["replacement"])
        self.assertEqual(reopened.replace_certificate(self.session), final)
        new = {row["order_id"]: row for row in final["orders"]}
        self.assertEqual((old["OC104"]["state"], new["OC104"]["state"]), ("BLOCKED", "VALIDATED"))
        self.assertEqual(new["OC104"]["amount_cents"], 38000)
        self.assertEqual((final["receipt_count"], final["simulated_effect_count"]), (0, 0))
        for name in ("OC101", "OC102", "OC103"):
            self.assertEqual(old[name]["current_decision_id"], new[name]["current_decision_id"])
        archived = Purchases(self.room.root, frozen=True)
        detail = archived.order(self.session, target)
        prior, current = detail["decisions"][-2:]
        self.assertIn("CERTIFICATE_REVOKED", prior["decision"]["reason_codes"])
        self.assertTrue(current["coverage"]["complete"])
        self.assertEqual({check["rule_id"] for check in current["checks"]},
                         {check["rule_id"] for check in detail["decisions"][0]["checks"]})
        self.assertTrue(all(check["outcome"] == "PASS" for check in current["checks"]))
        routes = {row["decision_id"]: row["version_id"] for row in detail["certificate_routes"]}
        self.assertEqual(routes[old["OC104"]["current_decision_id"]], ALFA)
        self.assertEqual(routes[new["OC104"]["current_decision_id"]], ALFA_REPLACEMENT)
        with self.assertRaisesRegex(ReplayFailure, "read only"):
            archived.replace_certificate(self.session)

    def test_conflicting_certificate_replacements_abstain_without_effect(self):
        self.room.change(self.session, ALFA)
        send = ReplayRuntime.send
        bundle = self.room.bundle
        alpha = next(row for row in bundle.base["sources"] if row["source_version_id"] == ALFA)
        competing = "certificate-supplier-a-conflicting"

        # Inject the publication at the phase boundary without holding the verifier lease.
        def pause(runtime, worker, payload, *args, **kwargs):
            if isinstance(payload, VerifyAction):
                raise ReplayFailure("TEST_INTERRUPTION", "Pause before revalidation")
            return send(runtime, worker, payload, *args, **kwargs)

        with patch.object(ReplayRuntime, "send", pause):
            with self.assertRaisesRegex(ReplayFailure, "Pause"):
                self.room.replace_certificate(self.session)
        runtime = ReplayRuntime(self.room.root, self.session, bundle)
        runtime.set_time("2026-11-22T12:03:00Z")
        draft = alpha | {"source_version_id": competing}
        with runtime.worker(GraphCoordinator) as graph:
            runtime.send(graph, _source(draft, bundle.version, supersedes=ALFA), actor="publisher", setup=True)
        with runtime.worker(ExecutionCoordinator) as authority:
            runtime.send(authority, PublishChange(competing), actor="publisher")
        report = self.room.replace_certificate(self.session)
        oc104 = next(row for row in report["orders"] if row["order_id"] == "OC104")
        self.assertEqual(oc104["state"], "REVIEW_REQUIRED")
        self.assertIn("SOURCE_CONFLICT", oc104["reason_codes"])
        self.assertEqual((report["simulated_effect_count"], report["receipt_count"]), (0, 0))

    def test_lost_commit_then_concurrent_retries_and_key_conflict(self):
        after = self.room.change(self.session, ALFA)
        actions = {row["order_id"]: self.room.order(self.session, row["action_id"]) for row in after["orders"]}
        runtime = ReplayRuntime(self.room.root, self.session, self.room.bundle)
        runtime.set_time(self.room.bundle.base["clock"]["t2"])
        key = "shared-fictional-key"
        request = (*_target(actions["OC102"]), key)
        original_commit = ExecutionStore._commit

        def lose_commit_confirmation(store):
            original_commit(store)
            raise CommitOutcomeUnknown("injected loss after fictional fixture commit")

        with runtime.worker(ExecutionCoordinator) as owner:
            with patch.object(ExecutionStore, "_commit", lose_commit_confirmation):
                envelope = CommandEnvelope("lost", self.session, ExecuteActionCommand(*request))
                result = owner.submit(envelope, CommandContext("operator")).result(timeout=15)
        self.assertEqual(result.status, ResultStatus.OUTCOME_UNKNOWN)
        self.assertEqual(self.room.state(self.session)["receipt_count"], 1)

        with runtime.worker(ExecutionCoordinator) as reopened:
            recovered = runtime.send(reopened, RecoverExecution(*request))
            def repeat(_):
                return runtime.send(reopened, ExecuteActionCommand(*request))

            with ThreadPoolExecutor(max_workers=2) as pool:
                retried = list(pool.map(repeat, range(2)))
            self.assertEqual([item.effect_outcome for item in retried], ["EXISTING", "EXISTING"])
            self.assertEqual([item.receipt for item in retried], [recovered.receipt] * 2)
            with self.assertRaises(ReplayFailure) as conflict:
                runtime.send(reopened, ExecuteActionCommand(*_target(actions["OC101"]), key))
            self.assertEqual(conflict.exception.code, "DUPLICATE_KEY_CONFLICT")
        closed = self.room.state(self.session)
        self.assertEqual((closed["receipt_count"], closed["simulated_effect_count"]), (1, 1))
