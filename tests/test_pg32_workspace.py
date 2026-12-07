"""Native regression for the workspace's persistent store binding."""

from contextlib import nullcontext
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import copyfile
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, ResetScenario, ResultStatus
from proofgate.coordinator import Coordinator, CoordinatorConfig, Lifecycle, SessionInfo, _SessionRuntime
from proofgate import replay_inspect
from proofgate.replay_inspect import scenario_snapshot
from proofgate.replay_runtime import ReplayFailure, create_session, replay_directory
from proofgate.storage import StoreSessionMismatch
from proofgate_execution import ExecutionStore


SESSION = "1" * 32


def native_session(root):
    with SessionCatalog(root) as catalog:
        runtime = _SessionRuntime(catalog, ExecutionStore)
        try:
            return runtime._install(SESSION, existing=False).store_path
        finally:
            runtime.close()


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="pg32-workspace-"))).resolve()

    def test_incomplete_active_marker_is_reported_as_invalid_metadata(self):
        with SessionCatalog(self.root) as catalog:
            self.assertIsNone(catalog.active_id())
            marker = self.root / "active.json"
            marker.touch(mode=0o600)
            for content in ("", "null", '{"version":1}'):
                with self.subTest(content=content):
                    marker.write_text(content, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "Invalid active session marker"):
                        catalog.active_id()

    def test_owner_rejects_ambiguous_markers_before_opening_store(self):
        for filename, failure in (("active.json", "STORAGE_UNAVAILABLE"),
                                  (".proofgate-workspace.json", "WORKSPACE_MISMATCH")):
            with self.subTest(filename=filename):
                root = self.root / filename.removesuffix(".json")
                root.mkdir(mode=0o700)
                with SessionCatalog(root) as catalog:
                    catalog.bind_workspace()
                    catalog.activate(SESSION)
                # No Relate database is opened in this test. The retained file
                # only gives startup a harmless candidate to check.
                store = root / f"{SESSION}.rl"
                store.write_bytes(b"isolated marker-test bytes")
                marker = root / filename
                document = marker.read_text(encoding="utf-8")
                marker.write_text(document.replace('"version": 1', '"version": 1, "version": 1'),
                                  encoding="utf-8")
                before = {path.name: path.read_bytes() for path in root.iterdir()}
                factory = Mock()
                verify_binding = Mock()
                with patch.object(_SessionRuntime, "_verify_store_binding", verify_binding):
                    worker = Coordinator.start(CoordinatorConfig(root), store_factory=factory)
                    self.addCleanup(worker.shutdown)
                    self.assertEqual((worker.state, worker.startup_error), (Lifecycle.FAILED, failure))
                    self.assertIsNone(worker.session)
                verify_binding.assert_not_called()
                factory.assert_not_called()
                self.assertEqual({path.name: path.read_bytes() for path in root.iterdir()}, before)

    def test_owner_start_abstains_when_active_marker_is_missing(self):
        store = native_session(self.root)
        before = sha256(store.read_bytes()).hexdigest()
        (self.root / "active.json").unlink()
        worker = Coordinator.start(CoordinatorConfig(self.root), store_factory=ExecutionStore)
        try:
            self.assertEqual((worker.state, worker.startup_error), (Lifecycle.FAILED, "ACTIVE_SESSION_MISSING"))
            self.assertIsNone(worker.session)
        finally:
            worker.shutdown()
        self.assertFalse((self.root / "active.json").exists())
        self.assertEqual(list(self.root.glob("*.rl")), [store])
        report = scenario_snapshot(self.root, SESSION)
        self.assertEqual((report["session_id"], report["store_sha256"]), (SESSION, before))

    def test_read_lease_rejects_unverified_descriptor_before_native_read(self):
        catalog = SessionCatalog(self.root)
        lock = self.root / ".proofgate.lock"
        lock.touch(mode=0o600)
        info = lock.stat()
        baseline = dict(st_mode=info.st_mode, st_uid=info.st_uid, st_nlink=info.st_nlink,
                        st_dev=info.st_dev, st_ino=info.st_ino)
        for fields in ({"st_mode": 0o40600}, {"st_mode": 0o100640}, {"st_nlink": 2},
                       {"st_uid": os.geteuid() + 1}, {"st_ino": info.st_ino + 1}):
            with self.subTest(fields=fields), patch(
                "proofgate.catalog.os.fstat", return_value=SimpleNamespace(**(baseline | fields)),
            ), patch("proofgate.catalog.fcntl.flock") as acquire:
                with self.assertRaises(StoreSessionMismatch), catalog._read_existing_lease():
                    self.fail("The unverified lease allowed a read")
                acquire.assert_not_called()
        self.assertIsNone(catalog._lease)
        self.assertEqual(lock.stat(), info)

    def test_read_lease_rechecks_named_file_before_returning_a_result(self):
        catalog = SessionCatalog(self.root)
        lock = self.root / ".proofgate.lock"
        lock.touch(mode=0o600)
        info = lock.stat()
        changed = SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino + 1)
        with self.assertRaises(StoreSessionMismatch), catalog._read_existing_lease():
            self.enterContext(patch.object(Path, "stat", return_value=changed))
        self.assertIsNone(catalog._lease)
        self.assertFalse(catalog._lease_read_only)

    def test_inspect_requires_a_consistent_current_session_until_the_report_is_built(self):
        with SessionCatalog(self.root) as catalog:
            catalog.activate(SESSION)
            catalog.store_path(SESSION, existing=False).write_bytes(b"isolated read fixture")
        original = {path.name: path.read_bytes() for path in self.root.iterdir()}
        native = Mock()
        with (patch.object(ExecutionStore, "_open", return_value=nullcontext(native)) as open_store,
              patch.object(replay_inspect, "_inspect_layout"),
              patch.object(replay_inspect.RelateStore, "check_workspace"),
              patch.object(replay_inspect, "_mode_info", return_value={}),
              patch.object(SessionCatalog, "active_id", return_value=SESSION) as active,
              patch.object(replay_inspect, "_inspect") as read):
            def observe(*_):
                active.return_value = "2" * 32
                return {"order_id": "fixture"}

            read.side_effect = observe
            with self.assertRaises(StoreSessionMismatch):
                replay_inspect.inspect_action(self.root, "fictional-action")
            open_store.assert_called_once_with(self.root / f"{SESSION}.rl", read_only=True)
            native.rollback.assert_called_once()
        self.assertEqual({path.name: path.read_bytes() for path in self.root.iterdir()}, original)

    def test_reset_cli_abstains_when_active_marker_is_missing(self):
        command = [sys.executable, "-B", "-m", "proofgate", "reset-scenario", "--data-dir", str(self.root)]
        first = subprocess.run(command, capture_output=True, text=True, check=True, timeout=20)
        second = subprocess.run(command, capture_output=True, text=True, check=True, timeout=20)
        historical = json.loads(first.stdout)
        prior = json.loads(second.stdout)
        self.assertEqual(prior["previous_session_id"], historical["session_id"])
        self.assertNotEqual(prior["session_id"], historical["session_id"])

        (self.root / "active.json").unlink()
        before = {path.name: sha256(path.read_bytes()).hexdigest() for path in self.root.iterdir()}
        aborted = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(aborted.returncode, 1, aborted.stdout + aborted.stderr)
        report = json.loads(aborted.stdout)
        self.assertEqual(report["status"], "error")
        self.assertEqual(report["error"]["code"], "ACTIVE_SESSION_MISSING")
        self.assertNotIn(str(self.root), aborted.stdout + aborted.stderr)
        self.assertEqual({path.name: sha256(path.read_bytes()).hexdigest() for path in self.root.iterdir()}, before)
        for old in (historical, prior):
            report = scenario_snapshot(self.root, old["session_id"])
            self.assertEqual(report["store_sha256"], before[old["store_path"]])

    def test_bound_workspace_without_any_store_can_start(self):
        with SessionCatalog(self.root) as catalog:
            workspace = catalog.bind_workspace()
        self.assertFalse((self.root / "active.json").exists())

        worker = Coordinator.start(CoordinatorConfig(self.root), store_factory=ExecutionStore)
        try:
            self.assertEqual(worker.state, Lifecycle.READY)
            self.assertEqual(worker.session.workspace_id, workspace)
            self.assertTrue(worker.session.store_path.is_file())
        finally:
            worker.shutdown()

    def test_running_owner_cannot_rotate_after_its_marker_disappears(self):
        store = native_session(self.root)
        worker = Coordinator.start(CoordinatorConfig(self.root), store_factory=ExecutionStore)
        try:
            self.assertEqual(worker.state, Lifecycle.READY)
            (self.root / "active.json").unlink()
            command = CommandEnvelope("pg32-missing-marker", SESSION, ResetScenario())
            result = worker.submit(command, CommandContext("runtime")).result(timeout=10)
            self.assertEqual((result.status, result.code), (ResultStatus.FAILED, "STORAGE_UNAVAILABLE"))
        finally:
            worker.shutdown()
        self.assertFalse((self.root / "active.json").exists())
        self.assertEqual(list(self.root.glob("*.rl")), [store])
        self.assertEqual(scenario_snapshot(self.root, SESSION)["session_id"], SESSION)

    def test_reset_context_is_checked_before_rotating_storage(self):
        catalog = Mock(spec=SessionCatalog)
        workspace = "a" * 32
        catalog.bind_workspace.return_value = workspace
        runtime = _SessionRuntime(catalog, Mock())
        runtime._close_for_reset = Mock()
        runtime._install = Mock()
        for active, prior in (
            ("2" * 32, SessionInfo(SESSION, self.root / "prior.rl", "full", 0, workspace)),
            (SESSION, SessionInfo(SESSION, self.root / "prior.rl", "full", 0, "b" * 32)),
        ):
            with self.subTest(active=active, workspace=prior.workspace_id):
                catalog.active_id_for_write.return_value = active
                with self.assertRaises(StoreSessionMismatch):
                    runtime.reset(prior)
        runtime._close_for_reset.assert_not_called()
        catalog.fresh_id.assert_not_called()
        runtime._install.assert_not_called()

    def test_stale_reset_context_preserves_active_and_previous_native_stores(self):
        first_path = native_session(self.root)
        with SessionCatalog(self.root) as catalog:
            runtime = _SessionRuntime(catalog, ExecutionStore)
            try:
                initial = runtime.open()
                active = runtime.reset(initial)
                archived_bytes = first_path.read_bytes()
                current_store = runtime.store
                marker = (self.root / "active.json").read_bytes()
                with self.assertRaises(StoreSessionMismatch):
                    runtime.reset(initial)
                self.assertIs(runtime.store, current_store)
                self.assertEqual(catalog.active_id(), active.session_id)
                self.assertEqual((self.root / "active.json").read_bytes(), marker)
                self.assertEqual(set(self.root.glob("*.rl")), {first_path, active.store_path})
            finally:
                runtime.close()
        self.assertEqual(first_path.read_bytes(), archived_bytes)
        for session in (initial, active):
            self.assertEqual(scenario_snapshot(self.root, session.session_id)["receipt_count"], 0)

    def test_foreign_store_with_identical_session_is_rejected_before_write(self):
        a, b = self.root / "workspace-a", self.root / "workspace-b"
        a.mkdir(mode=0o700)
        b.mkdir(mode=0o700)
        original, target = native_session(a), native_session(b)
        copyfile(original, target)
        before = sha256(target.read_bytes()).digest()
        worker = Coordinator.start(CoordinatorConfig(b), store_factory=ExecutionStore)
        try:
            self.assertEqual((worker.state, worker.startup_error), (Lifecycle.FAILED, "WORKSPACE_MISMATCH"))
        finally:
            worker.shutdown()
        self.assertEqual(sha256(target.read_bytes()).digest(), before)

        pointer = (b / "active.json").read_bytes()
        with self.assertRaises(ReplayFailure) as rejected:
            create_session(b)
        self.assertEqual(rejected.exception.code, "WORKSPACE_MISMATCH")
        self.assertEqual((b / "active.json").read_bytes(), pointer)
        self.assertEqual(list(b.glob("*.rl")), [target])
        self.assertEqual(sha256(target.read_bytes()).digest(), before)

    def test_symlink_ancestor_is_rejected_before_creating_data(self):
        real = self.root / "real"
        real.mkdir(mode=0o700)
        alias = self.root / "alias"
        alias.symlink_to(real, target_is_directory=True)
        with self.assertRaises(ReplayFailure):
            with replay_directory(alias / "data", create=True):
                self.fail("A path through a symlink was accepted")
        self.assertEqual(list(real.iterdir()), [])

    def test_unbound_legacy_graph_stays_readable_and_is_not_adopted_for_writes(self):
        legacy = self.root / "legacy"
        legacy.mkdir(mode=0o700)
        with SessionCatalog(legacy) as catalog:
            path = catalog.store_path(SESSION, existing=False)
            ExecutionStore(path, SESSION).close()
            catalog.activate(SESSION)
        before = sha256(path.read_bytes()).hexdigest()
        report = scenario_snapshot(legacy, SESSION)
        self.assertEqual((report["session_id"], report["receipt_count"], report["store_sha256"]),
                         (SESSION, 0, before))
        worker = Coordinator.start(CoordinatorConfig(legacy), store_factory=ExecutionStore)
        try:
            self.assertEqual((worker.state, worker.startup_error), (Lifecycle.FAILED, "WORKSPACE_UNBOUND"))
        finally:
            worker.shutdown()
        self.assertFalse((legacy / ".proofgate-workspace.json").exists())
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), before)

    def test_writable_group_root_is_denied_before_opening_lease(self):
        shared = self.root / "shared"
        shared.mkdir(mode=0o700)
        shared.chmod(0o770)
        with self.assertRaises(ReplayFailure) as rejected:
            with replay_directory(shared, create=True):
                self.fail("A workspace with group write permission was accepted")
        self.assertEqual(rejected.exception.code, "INVALID_DATA_DIR")
        self.assertEqual(list(shared.iterdir()), [])
