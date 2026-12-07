"""Critical purchasing paths through the same service used by CLI and HTTP."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate.a1_purchases import ALFA, ALFA_REPLACEMENT, BETA, POLICY, Purchases
from proofgate.commands import CommandRejected
from proofgate.replay import _target
from proofgate.replay_runtime import ReplayFailure, ReplayRuntime
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution
from proofgate_revalidation import coordinator


class AccumulatedPurchasesTests(unittest.TestCase):
    def test_renewal_rechecks_alfa_without_clearing_the_approval_obligation(self):
        with TemporaryDirectory() as root:
            room = Purchases(Path(root) / "purchases")
            state = room.start()
            session = state["session_id"]
            independent = next(row["current_decision_id"] for row in state["orders"]
                               if row["order_id"] == "OC103")
            room.change(session, ALFA)
            combined = room.change(session, POLICY)
            orders = {row["order_id"]: row for row in combined["orders"]}
            self.assertEqual(set(orders["OC101"]["reason_codes"]),
                             {"APPROVAL_REQUIRED", "CERTIFICATE_REVOKED"})
            self.assertEqual(orders["OC104"]["state"], "BLOCKED")
            room.replace_certificate(session, scope="shared")
            reopened = Purchases(room.root).state(session)
            orders = {row["order_id"]: row for row in reopened["orders"]}
            self.assertEqual(orders["OC101"]["reason_codes"], ("APPROVAL_REQUIRED",))
            self.assertEqual(orders["OC104"]["state"], "VALIDATED")
            self.assertEqual(orders["OC103"]["current_decision_id"], independent)
            self.assertEqual((reopened["receipt_count"], reopened["simulated_effect_count"]), (0, 0))


    def test_interrupted_shared_revalidation_is_atomic_and_resumable(self):
        with TemporaryDirectory() as root:
            room = Purchases(Path(root) / "purchases")
            session = room.start()["session_id"]
            held = room.change(session, ALFA)
            calls = []
            fresh = coordinator._fresh_evaluation

            def interrupt_after_first(*args, **kwargs):
                calls.append(args[1]["action_id"])
                if len(calls) == 2:
                    raise CommandRejected("TEST_INTERRUPTION")
                return fresh(*args, **kwargs)

            with patch.object(coordinator, "_fresh_evaluation", interrupt_after_first):
                with self.assertRaisesRegex(ReplayFailure, "RevalidateImpact"):
                    room.replace_certificate(session, scope="shared")
            self.assertEqual(len(calls), 2)
            reopened = Purchases(room.root)
            paused = reopened.state(session)
            self.assertEqual(paused["pending_event"]["source_version_id"], ALFA_REPLACEMENT)
            self.assertEqual({row["state"] for row in paused["orders"]}, {"REVIEW_REQUIRED"})
            self.assertEqual([row["current_decision_id"] for row in paused["orders"]],
                             [row["current_decision_id"] for row in held["orders"]])
            with self.assertRaisesRegex(ReplayFailure, "Finish reviewing"):
                reopened.change(session, POLICY)
            final = reopened.replace_certificate(session, scope="shared")
            self.assertIsNone(final["pending_event"])
            self.assertEqual(final["replacement"], paused["replacement"])
            self.assertEqual(final, reopened.replace_certificate(session, scope="shared"))
            expected = [row["action_id"] for row in held["orders"] if row["order_id"] in {"OC101", "OC104"}]
            recorded = reopened.event(session, final["replacement"]["event_id"])
            self.assertEqual(set(recorded["impact_report"]["candidate_action_ids"]), set(expected))

    def test_shared_scope_and_historical_writes_are_guarded(self):
        with TemporaryDirectory() as root:
            room = Purchases(Path(root) / "purchases")
            session = room.start()["session_id"]
            room.change(session, BETA)
            with self.assertRaisesRegex(ReplayFailure, "new|fresh"):
                room.change(session, ALFA)
            with self.assertRaisesRegex(ReplayFailure, "Alfa revocation"):
                room.replace_certificate(session, scope="shared")
            room.start()
            with self.assertRaisesRegex(ReplayFailure, "historical"):
                room.change(session, BETA)

    def test_final_control_rechecks_approval_and_receipt_persists_in_new_process(self):
        with TemporaryDirectory() as root:
            room = Purchases(Path(root) / "purchases")
            session = room.start()["session_id"]
            room.change(session, ALFA)
            room.change(session, POLICY)
            renewed = room.replace_certificate(session, scope="shared")
            runtime = ReplayRuntime(room.root, session, room.bundle)
            runtime.set_time(renewed["replacement"]["effective_at"])
            orders = {row["order_id"]: room.order(session, row["action_id"]) for row in renewed["orders"]}
            denied = (*_target(orders["OC101"]), "r2-OC101-test")
            allowed = (*_target(orders["OC102"]), "r2-OC102-test")
            with runtime.worker(ExecutionCoordinator) as worker:
                blocked = runtime.send(worker, ExecuteActionCommand(*denied))
                self.assertEqual((blocked.action_state, blocked.effect_outcome, blocked.receipt),
                                 ("BLOCKED", "NONE", None))
                self.assertEqual(blocked.decision.decision.reason_codes, ("APPROVAL_REQUIRED",))
                created = runtime.send(worker, ExecuteActionCommand(*allowed))
                retry = runtime.send(worker, ExecuteActionCommand(*allowed))
            with runtime.worker(ExecutionCoordinator) as worker:
                reopened = runtime.send(worker, RecoverExecution(*allowed))
            self.assertEqual((created.effect_outcome, retry.effect_outcome, reopened.effect_outcome),
                             ("CREATED", "EXISTING", "EXISTING"))
            self.assertEqual(created.receipt, retry.receipt)
            self.assertEqual(created.receipt, reopened.receipt)
            native_read = subprocess.check_output(
                [sys.executable, "-B", "-m", "proofgate.a1_purchases_cli", "--data-dir", str(room.root),
                 "order", "--session-id", session, "--action-id", orders["OC102"]["action_id"]],
                text=True,
            )
            self.assertEqual(json.loads(native_read)["receipt"]["receipt_id"], created.receipt.receipt_id)
            state = room.state(session)
            self.assertEqual((state["simulated_effect_count"], state["receipt_count"]), (1, 1))
