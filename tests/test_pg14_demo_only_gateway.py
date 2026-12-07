"""Exercise the authorized profile through the normal Relate owner in the sandbox."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from proofgate.a1_demo_release import (
    _FictionalPurchases, _PurchaseFixture, _command, _submit, _verify_for_actor, run_demo,
)
from proofgate.a1_inspection import _change, _native, _owner, _source
from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate.storage import CommitOutcomeUnknown
from proofgate_execution import demo_release, pack_writer
from proofgate_execution.demo_release import OPERATOR, PACK, SCOPE
from proofgate_execution.pack_admission import ExecutionApplicabilityRule, assess_execution_evidence
from proofgate_execution.pack_inspection import InspectCurrentTarget
from proofgate_execution.pack_writer import ExecutePackAction, RecoverPackExecution
from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedStore


class DemoOnlyUnconditionallyClosedTests(unittest.TestCase):
    def test_altered_release_bytes_do_not_attest_authority(self):
        with patch.object(demo_release, "_RECORD", b'{"mode":"demo-only","identity":"different"}'):
            with self.assertRaisesRegex(CommandRejected, "DEMO_RELEASE_PIN_MISMATCH"):
                demo_release.release_record()

    def test_expiry_is_based_on_wall_clock(self):
        class DayAfterDemo(datetime):
            @classmethod
            def now(cls, tz=None):
                return cls(2026, 12, 18, 8, tzinfo=timezone.utc)

        with patch.object(demo_release, "datetime", DayAfterDemo):
            with self.assertRaisesRegex(CommandRejected, "DEMO_RELEASE_OUTSIDE_VALIDITY"):
                demo_release.release_record()

    def test_exact_start_and_earlier_instant(self):
        class Window(datetime):
            instant = datetime(2026, 12, 4, 1, 29, 59, tzinfo=timezone.utc)

            @classmethod
            def now(cls, tz=None):
                return cls.instant

        with patch.object(demo_release, "datetime", Window):
            with self.assertRaisesRegex(CommandRejected, "DEMO_RELEASE_OUTSIDE_VALIDITY"):
                demo_release.release_record()
            Window.instant = datetime(2026, 12, 4, 1, 30, tzinfo=timezone.utc)
            self.assertEqual(demo_release.release_record()["not_before"], "2026-12-04T01:30:00Z")

    def test_four_fixture_decisions_and_read_only_final_evidence(self):
        directory = self.enterContext(TemporaryDirectory(prefix="pg14-demo-fixture-"))
        fixture = _PurchaseFixture(Path(directory))
        self.assertEqual(fixture.impact()["orders"], ["OC101", "OC104"])
        fixture.revoke(Path(directory))
        with _owner(fixture.settings) as owner:
            observed = fixture.verify(owner, "test-after-alfa", fixture.actions)
        self.assertEqual({name: row.status for name, row in observed.items()}, {
            "OC101": "BLOCKED", "OC102": "VALIDATED", "OC103": "VALIDATED", "OC104": "BLOCKED",
        })
        release = json.loads(demo_release._RECORD)
        rule = ExecutionApplicabilityRule(*PACK, "purchase_order", SCOPE, fixture.activations[SCOPE], None, ())
        with _native(Path(directory)) as (info, store):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                pinned = demo_release._authorized_actions(catalog, release)
                self.assertEqual({name: action.payload_hash for name, action in pinned.items()},
                                 {name: action.payload_hash for name, action in fixture.actions.items()})
                wrong = release | {"read_verify_orders": release["read_verify_orders"] | {
                    "OC103": release["read_verify_orders"]["OC103"] | {"scope": SCOPE},
                }}
                with self.assertRaisesRegex(CommandRejected, "DEMO_RELEASE_SCOPE_MISMATCH"):
                    demo_release._authorized_actions(catalog, wrong)
                statuses = {}
                for name in release["execute_orders"]:
                    action = fixture.actions[name]
                    target = InspectCurrentTarget(action.action_id, action.action_revision,
                                                  action.payload_hash, action.scope_id)
                    context = TrustedContext(info.workspace_id, info.session_id, OPERATOR,
                                             frozenset({SCOPE}), "EXECUTE")
                    settings = fixture.settings
                    evidence = assess_execution_evidence(
                        catalog, target, context, operator_sources=settings.authority_sources,
                        anchors=settings.anchors, clock=settings.clock, rule=rule,
                        reviewed_rule_sha256=rule.digest(),
                    )
                    statuses[name] = evidence.status
                self.assertEqual(statuses, {"OC101": "BLOCKED", "OC102": "EVIDENCE_SATISFIED"})
                for label in ("ExecutionKey", "SimulatedExecution", "ExecutionReceipt"):
                    self.assertEqual(catalog._execute(f"MATCH (n:{label}) RETURN count(n) AS count"), [{"count": 0}])

    def test_missing_kernel_isolation_leaves_no_store(self):
        with TemporaryDirectory(prefix="pg14-demo-fence-") as directory:
            root = Path(directory) / "workspace"
            with patch.object(demo_release.socket, "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
                with self.assertRaisesRegex(CommandRejected, "DEMO_ISOLATION_REQUIRED"):
                    demo_release._reserve(root)
            self.assertFalse(root.exists())


class NativeDemoOnlyGatewayTests(unittest.TestCase):
    def setUp(self):
        try:
            demo_release.isolation()
        except CommandRejected as error:
            if error.code != "DEMO_ISOLATION_REQUIRED":
                raise
            self.skipTest("requires the actual private Bubblewrap demonstration environment")
        directory = self.enterContext(TemporaryDirectory(prefix="pg14-demo-native-"))
        self.root = Path(directory) / "fixture"

    def fixture(self):
        return _FictionalPurchases(self.root)

    def test_four_orders_use_normal_owner_and_recover_after_reopen(self):
        report = run_demo(self.root, {"source": "native_test"})
        self.assertEqual(report["impact"]["orders"], ["OC101", "OC104"])
        self.assertEqual(report["OC101"]["status"], "BLOCKED")
        self.assertIn("CERTIFICATE_REVOKED", report["OC101"]["reason_codes"])
        self.assertEqual(report["after_oc101_counts"],
                         dict.fromkeys(("ExecutionKey", "SimulatedExecution", "ExecutionReceipt"), 0))
        self.assertEqual(report["baseline"]["OC103"], report["after_revocation"]["OC103"])
        self.assertEqual(report["baseline"]["OC102"], report["after_revocation"]["OC102"])
        self.assertEqual(report["native_ledger"]["counts"],
                         {"ExecutionKey": 1, "SimulatedExecution": 1, "ExecutionReceipt": 1})
        self.assertEqual(report["OC102"]["receipt_id"], report["reopened"]["receipt_id"])

    def test_same_key_concurrency_and_collision_commit_only_one_effect(self):
        fixture = self.fixture()
        action = fixture.actions["OC102"]
        barrier = Barrier(2)
        with _owner(fixture.settings) as owner:
            def concurrent(request_id):
                barrier.wait(timeout=10)
                return _submit(owner, ExecutePackAction, action, "same-key", request_id)

            with ThreadPoolExecutor(max_workers=2) as worker:
                first, second = worker.map(concurrent, ("request-a", "request-b"))
            self.assertEqual({first.effect_outcome, second.effect_outcome}, {"CREATED", "EXISTING"})
            self.assertEqual((first.receipt_id, first.effect_id, first.decision_id),
                             (second.receipt_id, second.effect_id, second.decision_id))
            with self.assertRaisesRegex(CommandRejected, "DUPLICATE_KEY_CONFLICT"):
                _submit(owner, ExecutePackAction, fixture.actions["OC101"], "same-key", "collision")
        self.assertEqual(fixture.ledger()["counts"], dict.fromkeys(("ExecutionKey", "SimulatedExecution", "ExecutionReceipt"), 1))

    def test_failure_after_staging_rolls_back_then_retry_commits(self):
        fixture = self.fixture()
        action = fixture.actions["OC102"]
        before = fixture.ledger()
        append = pack_writer._append_simulation

        def fail_before_commit(*args, **kwargs):
            append(*args, **kwargs)
            raise OSError("injected precommit failure")

        with _owner(fixture.settings) as owner, patch.object(pack_writer, "_append_simulation", fail_before_commit):
            with self.assertRaises(CommandRejected):
                _submit(owner, ExecutePackAction, action, "rollback-key", "rollback")
        self.assertEqual(fixture.ledger(), before)
        with _owner(fixture.settings) as owner:
            retry = _submit(owner, ExecutePackAction, action, "rollback-key", "retry")
        self.assertEqual(retry.effect_outcome, "CREATED")
        self.assertEqual(fixture.ledger()["counts"]["ExecutionReceipt"], 1)

    def test_lost_commit_response_reconciles_after_new_owner_without_duplication(self):
        fixture = self.fixture()
        action = fixture.actions["OC102"]
        commit = VersionedStore._commit

        def lose_confirmation(store):
            commit(store)
            raise CommitOutcomeUnknown("injected loss after native commit")

        with _owner(fixture.settings) as owner, patch.object(VersionedStore, "_commit", lose_confirmation):
            session = owner.session
            request = _command(ExecutePackAction, action, "loss-key")
            context = TrustedContext(session.workspace_id, session.session_id, OPERATOR, frozenset({SCOPE}), "EXECUTE")
            unknown = owner.submit(CommandEnvelope("lost", session.session_id, request), context).result(10)
            self.assertEqual(unknown.status, ResultStatus.OUTCOME_UNKNOWN)
        persisted = fixture.ledger()
        self.assertEqual(persisted["counts"]["ExecutionReceipt"], 1)
        with _owner(fixture.settings) as owner:
            recovery = _submit(owner, RecoverPackExecution, action, "loss-key", "recovery")
            retry = _submit(owner, ExecutePackAction, action, "loss-key", "retry")
        self.assertEqual((recovery.effect_outcome, retry.effect_outcome), ("EXISTING", "EXISTING"))
        self.assertEqual(recovery.receipt_id, persisted["receipts"][0]["receipt_id"])
        self.assertEqual(recovery.receipt_id, retry.receipt_id)
        self.assertEqual(fixture.ledger(), persisted)

    def test_revocation_at_current_cut_prevents_effect_despite_prior_verify(self):
        fixture = self.fixture()
        action = fixture.actions["OC102"]
        with _owner(fixture.settings) as owner:
            self.assertEqual(_verify_for_actor(owner, "before-revocation", action).status, "VALIDATED")
        with _native(self.root) as (_, store):
            _change(store, fixture.issuer, "demo-quote-revoked", "REVOKE_SOURCE",
                    Ref("SourceVersion", "quote-OC102-base-v1"),
                    fixture.instant)
        with _owner(fixture.settings) as owner:
            denied = _submit(owner, ExecutePackAction, action, "revoked-key", "revoked")
        self.assertIn(denied.status, ("BLOCKED", "REVIEW_REQUIRED"))
        self.assertIsNone(denied.receipt_id)
        self.assertFalse(any(fixture.ledger()["counts"].values()))

    def test_stock_owner_wrong_actor_wrong_scope_and_stale_revision_are_denied(self):
        fixture = self.fixture()
        action = fixture.actions["OC102"]
        with _owner(replace(fixture.settings, demo_release=None)) as owner:
            with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"):
                _submit(owner, ExecutePackAction, action, "try-enterprise", "enterprise")
        with _owner(fixture.settings) as owner:
            session = owner.session
            valid = _command(ExecutePackAction, action, "deny-identity")
            for name, command, actor, scopes in (
                ("actor", valid, "unexpected-actor", frozenset({SCOPE})),
                ("scope", replace(valid, scope_id="SERVICIOS"), OPERATOR, frozenset({"SERVICIOS"})),
                ("stale", replace(valid, action_revision=2), OPERATOR, frozenset({SCOPE})),
            ):
                ctx = TrustedContext(session.workspace_id, session.session_id, actor, scopes, "EXECUTE")
                result = owner.submit(CommandEnvelope(name, session.session_id, command), ctx).result(10)
                self.assertEqual(result.status, ResultStatus.REJECTED)
        self.assertFalse(any(fixture.ledger()["counts"].values()))

    def test_other_orders_can_verify_and_have_no_execution_binding(self):
        fixture = self.fixture()
        permit = fixture.settings.demo_release
        self.assertEqual({entry[0] for entry in permit.actions},
                         {fixture.actions[name].action_id for name in ("OC101", "OC102")})
        with _owner(fixture.settings) as owner:
            for name in ("OC103", "OC104"):
                action = fixture.actions[name]
                checked = _verify_for_actor(owner, f"verify-{name}", action)
                self.assertEqual(checked.action_id, action.action_id)
        self.assertFalse(any(fixture.ledger()["counts"].values()))

    def test_store_with_changed_source_cannot_get_a_receipt(self):
        fixture = self.fixture()
        extra = _source("not-authorized-source", "not-authorized-source-v1", "POLICY",
                        {"scope_id": SCOPE, "second_approval_above_cents": 0}, SCOPE)
        with _native(self.root) as (_, store):
            store.publish_source_version(extra)
        with _owner(fixture.settings) as owner:
            with self.assertRaisesRegex(CommandRejected, "DEMO_RELEASE_SCOPE_MISMATCH"):
                _submit(owner, ExecutePackAction, fixture.actions["OC102"], "changed-source", "changed")
        self.assertFalse(any(fixture.ledger()["counts"].values()))

    def test_store_cannot_be_replaced_with_copy_and_stale_capability(self):
        fixture = self.fixture()
        path = fixture.info.store_path
        backup = path.with_suffix(".copy")
        path.rename(backup)
        path.write_bytes(backup.read_bytes())
        path.chmod(0o600)
        with self.assertRaisesRegex(CommandRejected, "DEMO_STORE_BINDING_MISMATCH"):
            with _owner(fixture.settings):
                self.fail("copied store was opened with owner authorization")
