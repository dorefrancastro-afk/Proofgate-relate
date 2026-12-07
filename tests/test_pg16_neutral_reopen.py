"""Check native decision history reopened by the existing neutral replay."""

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate import demo_v2_run as runner
from proofgate.__main__ import dispatch
from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected, ResetScenario, ResultStatus
from proofgate.coordinator import CoordinatorConfig, _SessionRuntime
from proofgate_execution.pack_inspection import InspectCurrentTarget
from proofgate_execution.pack_recovery import recover_pack_execution
from proofgate_graph.schema_v2 import read_graph
from proofgate_graph.versioned import VersionedStore
from proofgate_packs.catalog import CatalogCoordinator, CatalogSettings


def _read_historical_fixture(root, report):
    # Used only by the test child, after the reset owner stopped.
    identity, workspace = report["session_id"], report["workspace_id"]
    with SessionCatalog(root) as lease:
        active = lease.active_id()
        if lease.workspace_id() != workspace or active is None or active == identity:
            raise AssertionError("Expected a new active session in the fixture workspace")
        path = lease.store_path(identity, existing=True)
        before = sha256(path.read_bytes()).hexdigest()
        with VersionedStore._open(path, read_only=True) as native:
            VersionedStore.check_workspace(native, identity, workspace)
            decisions = runner._reopened_decisions(native, report)
            graph = read_graph(native.execute, identity, workspace, preview=True).summary()
        if sha256(path.read_bytes()).hexdigest() != before:
            raise AssertionError("Read-only observation changed the closed fixture")
        return {"process_id": os.getpid(), "active_session_id": active, "decisions": decisions, "graph": graph}


class NeutralReopenTests(unittest.TestCase):
    def run_fixture(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="pg16-neutral-"))) / "new replay"
        output = StringIO()
        with redirect_stdout(output):
            code = dispatch(["demo", "--pack", "fixture_document", "--mode", "replay", "--data-dir", str(root)])
        return code, json.loads(output.getvalue()), root

    def test_closed_owner_reopens_same_decisions_without_moving_pointers(self):
        code, report, root = self.run_fixture()
        self.assertEqual((code, report["status"], report["errors"]), (3, "BLOCKED", []))
        self.assertEqual(json.loads((root / report["report_path"]).read_bytes()), report)
        reopen = report["reopen"]
        self.assertEqual((reopen["status"], reopen["code"], reopen["reader_process"]),
                         ("READ_ONLY_REOPENED", "PG16_VERIFY_HISTORY_MATCHED", "SAME_PROCESS"))
        self.assertEqual((reopen["workspace_id"], reopen["session_id"]),
                         (report["workspace_id"], report["session_id"]))
        decisions = report["baseline"] | report["targeted_verification"]
        self.assertEqual({phase: item["decision_id"] for phase, item in reopen["decisions"].items()},
                         {phase: item["decision_id"] for phase, item in decisions.items()})
        self.assertEqual({phase for phase, item in reopen["decisions"].items() if item["current"]},
                         {"A1", "B1", "A2_with_support"})
        digest = sha256((root / report["store_ref"]["path"]).read_bytes()).hexdigest()
        self.assertEqual(reopen["store_sha256"], digest)
        self.assertIsNone(report["impact"]["observed"])
        self.assertEqual(report["impact"]["limitations"], ["ASSESS_IMPACT_NOT_ADMITTED",
                                                           "PG35_PROVENANCE_PENDING"])
        self.assertEqual(report["effect_outcome"], "UNKNOWN")
        self.assertIsNone(report["receipts"])
        self.assertEqual(reopen.get("receipt_observation"), {"status": "ABSENT_IN_FIXTURE_SNAPSHOT"})

    def test_reopen_rejects_a_different_expected_revision_hash(self):
        reopen = getattr(runner, "_reopen_verify_history", None)
        self.assertIsNotNone(reopen, "The closed-store reader must be invoked by the replay")

        def mismatch(root, session, report):
            report["targeted_verification"]["A2_with_support"]["payload_hash"] = "0" * 64
            return reopen(root, session, report)

        with patch.object(runner, "_reopen_verify_history", side_effect=mismatch):
            code, report, _ = self.run_fixture()
        self.assertEqual((code, report["status"]), (1, "ERROR"))
        self.assertIn({"code": "PG16_REOPEN_DECISION_MISMATCH"}, report["errors"])
        self.assertIsNone(report["reopen"]["observed"])

    def test_reopen_does_not_read_when_another_owner_holds_the_lease(self):
        reopen = getattr(runner, "_reopen_verify_history", None)
        self.assertIsNotNone(reopen, "The closed-store reader must be invoked by the replay")

        def held(root, session, report):
            with SessionCatalog(root):
                return reopen(root, session, report)

        with patch.object(runner, "_reopen_verify_history", side_effect=held):
            code, report, _ = self.run_fixture()
        self.assertEqual((code, report["status"]), (1, "ERROR"))
        self.assertIn({"code": "PG16_REOPEN_LEASE_UNAVAILABLE"}, report["errors"])
        self.assertIsNone(report["reopen"]["observed"])

    def test_reset_lifecycle_allocates_new_empty_session_and_keeps_document_history(self):
        code, report, root = self.run_fixture()
        self.assertEqual(code, 3)
        before = report["reopen"]
        with SessionCatalog(root) as lease:
            old_path = lease.store_path(report["session_id"], existing=True)
            with VersionedStore._open(old_path, read_only=True) as native:
                prior_graph = read_graph(native.execute, report["session_id"], report["workspace_id"],
                                         preview=True).summary()
            # Exercise the storage lifecycle itself on this test's new fixture.
            runtime = _SessionRuntime(lease, VersionedStore)
            try:
                original = runtime.open()
                self.assertEqual((original.workspace_id, original.session_id),
                                 (report["workspace_id"], report["session_id"]))
                new = runtime.reset(original)
                self.assertEqual((new.workspace_id, new.durability), (original.workspace_id, "full"))
                self.assertNotEqual(new.session_id, original.session_id)
                self.assertNotEqual(new.store_path, original.store_path)
                self.assertEqual(lease.active_id(), new.session_id)
            finally:
                runtime.close()

            with VersionedStore._open(new.store_path, read_only=True) as native:
                VersionedStore.check_workspace(native, new.session_id, new.workspace_id)
                empty = native.execute(
                    "MATCH (n) WHERE n:Action OR n:Decision OR n:Approval OR n:ExecutionReceipt "
                    "RETURN 1 AS found LIMIT 1",
                ).data()
                self.assertEqual(empty, [])
        reader = subprocess.run(
            [sys.executable, "-B", "-c",
             "import json, sys; from pathlib import Path; "
             "from test_pg16_neutral_reopen import _read_historical_fixture; "
             "print(json.dumps(_read_historical_fixture(Path(sys.argv[1]), json.load(sys.stdin))))",
             str(root)],
            input=json.dumps(report), text=True, capture_output=True, check=True, timeout=20,
        )
        history = json.loads(reader.stdout)
        self.assertNotEqual(history["process_id"], os.getpid())
        self.assertEqual(history["active_session_id"], new.session_id)
        self.assertEqual(history["graph"], prior_graph)
        self.assertEqual(history["decisions"], before["decisions"])
        self.assertEqual(set(root.glob("*.rl")), {original.store_path, new.store_path})
        with self.assertRaises(CommandRejected) as stale:
            runner._reopen_verify_history(root, original, report)
        self.assertEqual(stale.exception.code, "PG16_REOPEN_SESSION_MISMATCH")

    def test_catalog_rejects_unregistered_reset_and_leaves_fixture_unchanged(self):
        code, report, root = self.run_fixture()
        self.assertEqual(code, 3)
        settings = CatalogSettings(CoordinatorConfig(root), lambda: runner._CHANGED_TIME, {}, ())
        owner = CatalogCoordinator.start(settings)
        session = owner.session
        with runner._ready(owner, session):
            attempt = runner._catalog(owner, "reset", ResetScenario(), "RESET_SCENARIO")
            self.assertEqual((attempt.status, attempt.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
            self.assertIsNone(attempt.sequence)
            self.assertEqual(owner.session, session)
        self.assertEqual(set(root.glob("*.rl")), {session.store_path})
        observed = runner._reopen_verify_history(root, session, report)
        self.assertEqual(observed["decisions"], report["reopen"]["decisions"])
        self.assertEqual(observed["receipt_observation"], report["reopen"]["receipt_observation"])

    def test_verify_context_cannot_recover_a_receipt(self):
        code, report, root = self.run_fixture()
        self.assertEqual(code, 3)
        result = report["targeted_verification"]["A2_with_support"]
        request = InspectCurrentTarget(result["action_id"], result["action_revision"],
                                       result["payload_hash"], report["scope_id"])
        with SessionCatalog(root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            try:
                session = runtime.open()
                catalog = runtime.store.versioned_catalog(session.workspace_id)
                context = TrustedContext(
                    session.workspace_id, session.session_id, runner._AUTHOR,
                    frozenset({report["scope_id"]}), "VERIFY",
                )
                with runtime.store._read_transaction(), self.assertRaises(CommandRejected) as denial:
                    recover_pack_execution(catalog, request, context, "pg16-read-only", operator_sources={},
                                           anchors=(), clock=lambda: runner._CHANGED_TIME)
                self.assertEqual(denial.exception.code, "UNAUTHORIZED")
            finally:
                runtime.close()
        self.assertEqual(report["retry"]["code"], "PG15_RECOVERY_UNAVAILABLE")
        observed = runner._reopen_verify_history(root, session, report)
        self.assertEqual(observed["decisions"], report["reopen"]["decisions"])
        self.assertEqual(observed["receipt_observation"], report["reopen"]["receipt_observation"])
