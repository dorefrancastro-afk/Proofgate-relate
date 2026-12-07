"""Characterize PG-05 A1 ownership, transactions and evaluation snapshots on Relate."""

from contextlib import contextmanager
from dataclasses import replace
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, get_ident
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import relate

from proofgate.api_owner import ApiCoordinator
from proofgate.api_protocol import ApiRequest, ApiSettings
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandContext, CommandEnvelope, CommandRejected, ResultStatus
from proofgate.coordinator import Lifecycle
from proofgate.replay_runtime import ReplayRuntime, create_session
from proofgate.replay_seed import load_fixture, seed_replay, stage_change
from proofgate.storage import RelateStore
from proofgate_evidence import maintenance
from proofgate_evidence.maintenance import MaintenanceCoordinator
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, ExecutionStore, service
from proofgate_graph.history import History


WAIT = 12
SCENARIO = "policy-change"


def digest(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def request(worker, name, payload, actor="runtime"):
    envelope = CommandEnvelope(name, worker.session.session_id, payload)
    return worker.submit(envelope, CommandContext(actor))


NATIVE_READER = """
import json, os, sys
import relate

path, session, action = sys.argv[1:]
with relate.connect(path, read_only=True) as connection:
    params = {"session": session, "action": action}

    def rows(query):
        return connection.execute(query, params).data()

    versions = rows(
        "MATCH (s:Source {session_id:$session,source_id:'policy-operations'})-[:HAS_VERSION]->"
        "(v:SourceVersion) RETURN v.source_version_id AS version ORDER BY version"
    )
    chain = rows(
        "MATCH (v:SourceVersion {session_id:$session,source_version_id:'policy-operations-v2'})"
        "-[:SUPERSEDES]->(o:SourceVersion) RETURN o.source_version_id AS predecessor"
    )
    proposals = rows(
        "MATCH (a:Action {session_id:$session,action_id:$action})-[:EXECUTES]->(p:PurchaseProposal) "
        "RETURN a.state AS state, p.order_id AS order_id, p.payload_hash AS payload_hash"
    )
    decisions = rows(
        "MATCH (a:Action {session_id:$session,action_id:$action})-[:VERIFIED_BY]->"
        "(d:Decision {evaluation_operation:'EXECUTE'}) RETURN d.decision_id AS decision_id, "
        "d.status AS status, d.effective_at AS effective_at, d.knowledge_cutoff_sequence AS cutoff"
    )
    policy_paths = rows(
        "MATCH (a:Action {session_id:$session,action_id:$action})-[:VERIFIED_BY]->"
        "(:Decision {evaluation_operation:'EXECUTE'})-[:DEPENDS_ON]->"
        "(:CheckResult {rule_id:'policy'})-[:DEPENDS_ON]->"
        "(v:SourceVersion {source_id:'policy-operations'}) RETURN DISTINCT v.source_version_id AS version"
    )
    counts = {label: rows(
        f"MATCH (n:{label} {{session_id:$session}}) RETURN count(n) AS n"
    )[0]["n"] for label in ("ExecutionReceipt", "SimulatedExecution", "ExecutionKey")}
print(json.dumps({"pid":os.getpid(), "durability_requested":os.environ["RELATE_DURABILITY_MODE"],
                  "versions":versions, "chain":chain, "proposals":proposals, "decisions":decisions,
                  "policy_paths":policy_paths,
                  "counts":counts}))
"""


SECOND_WRITER = """
import json, os, sys
import relate
try:
    with relate.connect(sys.argv[1], read_only=False):
        raise AssertionError("A second native writer opened the live store")
except relate.OperationalError as error:
    assert "storage locked" in str(error), repr(error)
    print(json.dumps({"pid":os.getpid(), "type":type(error).__name__, "reason":"storage locked"}))
"""


NATIVE_READ_WHILE_WRITER = """
import json, os, sys
import relate
try:
    with relate.connect(sys.argv[1], read_only=True) as connection:
        status = {"opened": True, "health": connection.execute("RETURN 1 AS value").data()}
except relate.OperationalError as error:
    status = {"opened": False, "error": type(error).__name__, "reason": str(error)}
print(json.dumps({"pid": os.getpid(), **status}))
"""


PERSISTED_OUTER_RECORD = """
import json, os, sys
import relate
with relate.connect(sys.argv[1], read_only=True) as connection:
    rows = connection.execute("MATCH (n:Pg05OuterTransaction) RETURN n.identity AS identity").data()
print(json.dumps({"pid": os.getpid(), "rows": rows}))
"""


class NativeCommitGate:
    def __init__(self):
        self.armed = Event()
        self.entered = Event()
        self.resume = Event()

    def open_store(self, path, session_id):
        gate = self

        class Store(ExecutionStore):
            def _commit(self):
                if gate.armed.is_set() and not gate.entered.is_set():
                    gate.entered.set()
                    if not gate.resume.wait(WAIT):
                        raise TimeoutError("test-only precommit gate timed out")
                return super()._commit()

        return Store(path, session_id)


class Pg05RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="pg05-v2-"))).resolve()
        self.data = self.root / "operating"
        self.data.mkdir(mode=0o700)

    def seeded(self):
        bundle = load_fixture()
        _, session = create_session(self.data)
        runtime = ReplayRuntime(self.data, session.session_id, bundle)
        orders = seed_replay(runtime, bundle, SCENARIO)
        return bundle, session, runtime, orders

    def assembly(self, bundle, runtime, *, clock=None):
        universe = frozenset(row["scope_id"] for row in bundle.base["scope_registries"])
        settings = ApiSettings(bundle, bundle.anchors, dict(bundle.authority_sources),
                               clock or runtime.clock, {"max_nodes": 2000, "max_edges": 6000}, universe)
        return runtime.config, settings, None

    @contextmanager
    def start(self, coordinator, assembly, factory=ExecutionStore):
        worker = coordinator.start(assembly, store_factory=factory)
        try:
            self.assertEqual(worker.state, Lifecycle.READY, worker.startup_error)
            yield worker
        finally:
            worker.shutdown()

    def capture(self, worker, payload):
        outcome = request(worker, "pg05-runtime-snapshot", payload).result(WAIT)
        self.assertEqual(outcome.status, ResultStatus.SUCCEEDED, outcome.code)
        return outcome.value

    def copy_path(self):
        directory = self.root / "evaluation"
        directory.mkdir(mode=0o700)
        return directory / "store.rl"

    def test_snapshot_uses_internal_owner_boundary_and_read_only_reader(self):
        from proofgate.snapshot import EvaluationSnapshot, EvaluationSnapshotRequest

        bundle, session, runtime, orders = self.seeded()
        assembly = self.assembly(bundle, runtime)
        path = self.copy_path()
        payload = EvaluationSnapshotRequest(path)
        with self.start(ApiCoordinator, assembly) as ordinary:
            denied = request(ordinary, "pg05-api-has-no-snapshot", payload).result(WAIT)
            self.assertEqual((denied.status, denied.code), (ResultStatus.REJECTED, "INVALID_COMMAND"))
        with self.start(MaintenanceCoordinator, assembly) as owner:
            denied = request(owner, "pg05-operator-snapshot", payload, actor="operator").result(WAIT)
            self.assertEqual((denied.status, denied.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
            self.assertFalse(path.exists())
            snapshot = self.capture(owner, payload)
            self.assertIsInstance(snapshot, EvaluationSnapshot)
            self.assertEqual((snapshot.path, snapshot.session_id), (path, session.session_id))
            self.assertGreater(snapshot.recorded_sequence, 0)
            self.assertEqual(snapshot.effective_at, runtime.clock())
            self.assertGreaterEqual(snapshot.pause_ms, 0)
            self.assertEqual(owner.session.session_id, session.session_id)
            self.assertEqual(owner.state, Lifecycle.READY)
            before = digest(path)
            self.assertEqual((snapshot.store_sha256, snapshot.store_size_bytes), (before, path.stat().st_size))
            with snapshot.open() as reader:
                self.assertEqual(reader.cutoff(), snapshot.recorded_sequence)
                actual = reader.history.query(
                    "MATCH (a:Action {session_id:$session, action_id:$action})-[:EXECUTES]->(p:PurchaseProposal) "
                    "RETURN p.order_id AS order, a.payload_hash AS payload_hash",
                    {"session": session.session_id, "action": orders["OC102"]["action_id"]},
                )
                self.assertEqual(actual, [{"order": "OC102", "payload_hash": orders["OC102"]["payload_hash"]}])
                with self.assertRaisesRegex(relate.OperationalError, "WriteOnReadOnlyAccessDatabase"):
                    reader.history.query("CREATE (:Pg05ReadOnlyProbe {id:'must-not-write'})")
            self.assertEqual(digest(path), before)
        publication, effective, publisher = stage_change(runtime, bundle, SCENARIO)
        runtime.set_time(effective)
        with runtime.worker(ExecutionCoordinator) as reopened:
            published = runtime.send(reopened, publication, actor=publisher)
        self.assertGreater(published["recorded_sequence"], snapshot.recorded_sequence)
        with snapshot.open() as reader:
            self.assertEqual(reader.cutoff(), snapshot.recorded_sequence)
            self.assertIsNone(reader.version("policy-operations-v2"))
        original = path.read_bytes()
        try:
            path.write_bytes(original + b"\x00")
            with self.assertRaises(CommandRejected) as error:
                with snapshot.open():
                    self.fail("An altered snapshot opened")
            self.assertEqual(error.exception.code, "SNAPSHOT_INTEGRITY")
        finally:
            path.write_bytes(original)
        with snapshot.open() as reader:
            self.assertEqual(reader.cutoff(), snapshot.recorded_sequence)

    def test_reported_close_failure_does_not_copy_to_evaluation_path(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        bundle, _, runtime, _ = self.seeded()
        path = self.copy_path()
        injected = Event()

        class ObservedCloseStore(ExecutionStore):
            def close(self):
                super().close()
                if not injected.is_set():
                    injected.set()
                    raise OSError("test-only failure reported after native close")

        with self.start(MaintenanceCoordinator, self.assembly(bundle, runtime), ObservedCloseStore) as owner:
            result = request(owner, "pg05-close-failure", EvaluationSnapshotRequest(path)).result(WAIT)
            self.assertTrue(injected.is_set())
            self.assertNotEqual(result.status, ResultStatus.SUCCEEDED)
            self.assertIsNone(result.value)
            self.assertFalse(path.exists())


    def test_failed_copy_removes_partial_file_and_restores_owner(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        bundle, session, runtime, _ = self.seeded()
        path = self.copy_path()
        copied = []

        def fail_after_prefix(source, output, *unused):
            prefix = source.read(16)
            copied.append(output.write(prefix))
            raise OSError("test-only interruption during native snapshot copy")

        with self.start(MaintenanceCoordinator, self.assembly(bundle, runtime)) as owner:
            payload = EvaluationSnapshotRequest(path)
            with patch.object(maintenance.shutil, "copyfileobj", fail_after_prefix):
                failure = request(owner, "pg05-copy-interrupted", payload).result(WAIT)
            self.assertEqual(copied, [16])
            self.assertEqual((failure.status, failure.code),
                             (ResultStatus.REJECTED, "SNAPSHOT_COPY_FAILED"))
            self.assertFalse(path.exists())
            self.assertEqual(owner.state, Lifecycle.READY)
            self.assertEqual(owner.session.session_id, session.session_id)
            snapshot = self.capture(owner, payload)
            with snapshot.open() as reader:
                self.assertEqual(reader.cutoff(), snapshot.recorded_sequence)

    def empty_assembly(self):
        # The admitted snapshot work needs a cut and store header only.
        bundle = load_fixture()
        runtime = ReplayRuntime(self.data, None, bundle)
        return self.assembly(bundle, runtime)

    def test_evaluation_snapshot_withholds_a_copy_that_returns_short(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        destination = self.copy_path()
        payload = EvaluationSnapshotRequest(destination)
        with self.start(MaintenanceCoordinator, self.empty_assembly()) as owner:
            prior = owner.session

            def short_copy(source, output, *unused):
                output.write(source.read(16))

            def different_bytes(source, output, *unused):
                first = source.read(1)
                output.write(bytes((first[0] ^ 1,)))
                output.write(source.read())

            for stub in (short_copy, different_bytes):
                with self.subTest(stub=stub.__name__), patch.object(maintenance.shutil, "copyfileobj", stub):
                    failed = request(owner, stub.__name__, payload).result(WAIT)
                    self.assertEqual((failed.status, failed.code), (ResultStatus.REJECTED, "SNAPSHOT_COPY_FAILED"))
                    self.assertIsNone(failed.value)
                    self.assertFalse(destination.exists())
                    self.assertEqual((owner.session, owner.state), (prior, Lifecycle.READY))

            closed_source = []
            copy_original = shutil.copyfileobj

            def capture_closed_source(source, output, *args):
                path = Path(source.name)
                closed_source.append((digest(path), path.stat().st_size))
                return copy_original(source, output, *args)

            with patch.object(maintenance.shutil, "copyfileobj", capture_closed_source):
                intact = self.capture(owner, payload)
            self.assertEqual(intact.workspace_id, prior.workspace_id)
            self.assertEqual(closed_source, [(intact.store_sha256, intact.store_size_bytes)])
            self.assertEqual(closed_source, [(digest(destination), destination.stat().st_size)])
            with intact.open() as reader:
                self.assertEqual(reader.cutoff(), 0)

    def test_evaluation_snapshot_abstains_before_copy_after_active_session_changes(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        destination = self.copy_path()
        closed = Event()
        read_active = SessionCatalog.active_id

        class ObservedCloseStore(ExecutionStore):
            def close(self):
                super().close()
                closed.set()

        def observe_active(catalog):
            if catalog.root == self.data and closed.is_set():
                return None
            return read_active(catalog)

        with self.start(MaintenanceCoordinator, self.empty_assembly(), ObservedCloseStore) as owner:
            with (patch.object(SessionCatalog, "active_id", observe_active),
                  patch.object(maintenance, "_copy_closed", wraps=maintenance._copy_closed) as copy):
                result = request(owner, "pg05-active-changed", EvaluationSnapshotRequest(destination)).result(WAIT)
            self.assertEqual((result.status, result.code), (ResultStatus.FAILED, "STORAGE_UNAVAILABLE"))
            self.assertIsNone(result.value)
            self.assertTrue(closed.is_set())
            copy.assert_not_called()
            self.assertFalse(destination.exists())
            self.assertTrue(owner.maintenance_failed)

    def test_evaluation_snapshot_withholds_copy_if_physical_source_changes(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        destination = self.copy_path()
        copied = Event()
        original_copy = maintenance._copy_closed
        original_stat = Path.stat

        with self.start(MaintenanceCoordinator, self.empty_assembly()) as owner:
            source = owner.session.store_path

            def copy_then_observe(*args, **kwargs):
                result = original_copy(*args, **kwargs)
                copied.set()
                return result

            def observe_stat(path, *, follow_symlinks=True):
                info = original_stat(path, follow_symlinks=follow_symlinks)
                if path == source and not follow_symlinks and copied.is_set():
                    return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino + 1,
                                           st_mode=info.st_mode, st_nlink=info.st_nlink)
                return info

            with (patch.object(maintenance, "_copy_closed", copy_then_observe),
                  patch.object(Path, "stat", observe_stat)):
                result = request(owner, "pg05-instance-changed", EvaluationSnapshotRequest(destination)).result(WAIT)
            self.assertEqual((result.status, result.code), (ResultStatus.FAILED, "STORAGE_UNAVAILABLE"))
            self.assertIsNone(result.value)
            self.assertTrue(copied.is_set())
            self.assertFalse(destination.exists())
            self.assertTrue(owner.maintenance_failed)

    def test_evaluation_snapshot_open_requires_the_original_workspace(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        with self.start(MaintenanceCoordinator, self.empty_assembly()) as owner:
            owner_workspace = owner.session.workspace_id
            intact = self.capture(owner, EvaluationSnapshotRequest(self.copy_path()))
        self.assertEqual(intact.workspace_id, owner_workspace)
        with intact.open() as reader:
            self.assertEqual(reader.cutoff(), 0)
        different = "a" * 32 if owner_workspace != "a" * 32 else "b" * 32
        with self.assertRaisesRegex(CommandRejected, "SNAPSHOT_WORKSPACE_MISMATCH"):
            with replace(intact, workspace_id=different).open():
                self.fail("The reader delivered a foreign workspace")

    def test_api_owner_reads_use_clock_inside_native_owner_scope(self):
        bundle, _, runtime, orders = self.seeded()
        stores = []
        observations = []

        class ObservedStore(ExecutionStore):
            def _execute(self, query, parameters=None):
                result = super()._execute(query, parameters)
                if "coalesce(max(e.recorded_sequence), 0) AS sequence" in query:
                    observations.append(("cutoff", get_ident(), self._connection._transaction_open()))
                return result

        def factory(path, session_id):
            store = ObservedStore(path, session_id)
            stores.append(store)
            return store

        def clock():
            store = stores[-1]
            observations.append(("clock", get_ident(), store._connection._transaction_open()))
            return runtime.clock()

        assembly = self.assembly(bundle, runtime, clock=clock)
        with self.start(ApiCoordinator, assembly, factory) as owner:
            name = "pg05-api-read-clock"
            payload = ApiRequest("GET_ACTION", "operator", assembly[1].scope_universe,
                                 orders["OC102"]["action_id"], None, owner.session.session_id, name)
            outcome = request(owner, name, payload, actor="operator").result(WAIT)
            self.assertEqual(outcome.status, ResultStatus.SUCCEEDED, outcome.code)
            thread = owner.session.owner_thread_id
            self.assertEqual(observations, [("cutoff", thread, True), ("clock", thread, True)])

    def test_api_owner_rejects_payload_alias_different_from_trusted_context(self):
        bundle, _, runtime, orders = self.seeded()
        assembly = self.assembly(bundle, runtime)
        with self.start(ApiCoordinator, assembly) as owner:
            name = "pg05-api-principal-binding"
            payload = ApiRequest("GET_ACTION", "operator", assembly[1].scope_universe,
                                 orders["OC102"]["action_id"], None, owner.session.session_id, name)
            outcome = request(owner, name, payload, actor="agent").result(WAIT)
            self.assertEqual((outcome.status, outcome.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))

    def native_child(self, program, *args):
        allowed = {"PATH", "PYTHONPATH", "TZ", "LANG", "TMPDIR", "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE"}
        environment = {key: value for key, value in os.environ.items() if key in allowed}
        environment["RELATE_DURABILITY_MODE"] = "full"
        result = subprocess.run([sys.executable, "-B", "-c", program, *map(str, args)],
                                env=environment, capture_output=True, text=True, timeout=WAIT, check=False)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        observed = json.loads(result.stdout)
        self.assertNotEqual(observed["pid"], os.getpid())
        return observed

    def opened_store(self, runtime, factory=ExecutionStore):
        return ExecutionCoordinator.start_fixture(
            runtime.config, clock=runtime.clock, anchors=runtime.anchors,
            authority_sources=runtime.authority_sources, store_factory=factory,
        )

    def execute_payload(self, target, key):
        return ExecuteActionCommand(target["action_id"], target["action_revision"], target["payload_hash"], key)

    def test_at01_native_versions_and_proposal_reopen_after_exclusive_owner_closes(self):
        bundle, session, runtime, orders = self.seeded()
        publication, effective, publisher = stage_change(runtime, bundle, SCENARIO)
        runtime.set_time(effective)
        with runtime.worker(ExecutionCoordinator) as owner:
            self.assertEqual(owner.session.durability, "full")
            self.assertNotEqual(owner.session.owner_thread_id, get_ident())
            runtime.send(owner, publication, actor=publisher)
            blocked = runtime.send(owner, self.execute_payload(orders["OC101"], "pg05-v2-at01"))
            self.assertEqual(blocked.action_state, "BLOCKED")
            rejected = self.native_child(SECOND_WRITER, session.store_path)
            self.assertEqual((rejected["type"], rejected["reason"]), ("OperationalError", "storage locked"))
            native_live_reader = self.native_child(NATIVE_READ_WHILE_WRITER, session.store_path)
            if native_live_reader["opened"]:
                self.assertEqual(native_live_reader["health"], [{"value": 1}])
            cli = subprocess.run(
                [sys.executable, "-B", "-m", "proofgate", "inspect", "--data-dir", str(self.data),
                 "--session-id", session.session_id, "--action-id", orders["OC101"]["action_id"]],
                capture_output=True, text=True, timeout=WAIT, check=False,
            )
            report = json.loads(cli.stdout)
            self.assertEqual((cli.returncode, report["status"]), (1, "error"))
            self.assertRegex(report["error"]["message"], "(?i)(locked|busy|unavailable|escritor)")
        before = digest(session.store_path)
        native = self.native_child(NATIVE_READER, session.store_path, session.session_id, orders["OC101"]["action_id"])
        self.assertEqual(native["durability_requested"], "full")
        self.assertEqual(native["versions"], [{"version": "policy-operations-v1"}, {"version": "policy-operations-v2"}])
        self.assertEqual(native["chain"], [{"predecessor": "policy-operations-v1"}])
        self.assertEqual(native["proposals"], [{"order_id": "OC101", "state": "BLOCKED",
                                               "payload_hash": orders["OC101"]["payload_hash"]}])
        self.assertEqual(native["decisions"][0]["status"], "BLOCKED")
        self.assertEqual(native["policy_paths"], [{"version": "policy-operations-v2"}])
        self.assertEqual(digest(session.store_path), before)
        self.save_at01_witness(session, native, native_live_reader, before)

    def save_at01_witness(self, session, native, native_live_reader, before):
        configured = os.environ.get("PG05_WITNESS_DIR")
        if configured is None:
            return
        path = Path(configured)
        workspace = Path(__file__).resolve().parents[2]
        allowed = workspace / "evidence/v2-construction/PG-05/test-agent"
        if not path.is_absolute() or path.parent.resolve(strict=True) != allowed.resolve(strict=True):
            raise ValueError("PG05_WITNESS_DIR must be a new direct directory under the test-agent scope")
        path.mkdir(mode=0o700)
        saved = path / "store.rl"
        shutil.copyfile(session.store_path, saved)
        self.assertEqual(digest(saved), before)
        typed = {"SourceVersion": len(native["versions"]), "HAS_VERSION": len(native["versions"]),
                 "SUPERSEDES": len(native["chain"]), "EXECUTES": len(native["proposals"]),
                 "VERIFIED_BY": len(native["decisions"]), "policy_paths": len(native["policy_paths"])}
        record = {"case": "AT01", "session_id": session.session_id, "owner_pid": os.getpid(),
                  "store": saved.name, "bytes": saved.stat().st_size, "store_sha256": before,
                  "native_reopened": native, "typed_counts": typed,
                  "native_reader_while_writer_open": native_live_reader,
                  "application_reader_while_writer_open": "REJECTED"}
        with (path / "reopened.json").open("x", encoding="utf-8") as output:
            json.dump(record, output, indent=2, sort_keys=True)
            output.write("\n")

    def test_publication_queued_first_and_effect_queued_first_use_owner_clock_and_cut(self):
        for publication_first in (True, False):
            with self.subTest(publication_first=publication_first):
                self.check_ordered_work(publication_first)

    def check_ordered_work(self, publication_first):
        bundle, session, runtime, orders = self.seeded()
        publication, effective, publisher = stage_change(runtime, bundle, SCENARIO)
        execute = self.execute_payload(orders["OC101"], "pg05-v2-order")
        publish_work = ("publish", publication, publisher)
        effect_work = ("execute", execute, "operator")
        first, second = (publish_work, effect_work) if publication_first else (effect_work, publish_work)
        if publication_first:
            runtime.set_time(effective)
        gate = NativeCommitGate()
        owner = self.opened_store(runtime, gate.open_store)
        try:
            self.assertEqual(owner.state, Lifecycle.READY, owner.startup_error)
            gate.armed.set()
            one = request(owner, *first)
            self.assertTrue(gate.entered.wait(WAIT))
            two = request(owner, *second)
            for pending in (one, two):
                waiting = pending.result(0)
                self.assertEqual((waiting.status, waiting.code),
                                 (ResultStatus.OUTCOME_UNKNOWN, "WAIT_TIMEOUT"))
            runtime.set_time(effective)
            gate.resume.set()
            first_result, second_result = one.result(WAIT), two.result(WAIT)
            self.assertEqual(first_result.sequence + 1, second_result.sequence)
            for outcome in (first_result, second_result):
                self.assertEqual(outcome.status, ResultStatus.SUCCEEDED, outcome.code)
        finally:
            gate.resume.set()
            owner.shutdown()
        published, executed = (first_result.value, second_result.value) if publication_first else (
            second_result.value, first_result.value,
        )
        persisted = self.native_child(NATIVE_READER, session.store_path, session.session_id,
                                      orders["OC101"]["action_id"])
        self.check_effect_order(bundle, published, executed, persisted, publication_first)

    def check_effect_order(self, bundle, published, executed, persisted, publication_first):
        record = executed.decision.decision
        (stored,) = persisted["decisions"]
        self.assertEqual((stored["decision_id"], stored["cutoff"]),
                         (record.decision_id, record.knowledge_cutoff_sequence))
        clock = bundle.base["clock"]["t1" if publication_first else "t0"]
        self.assertEqual((stored["effective_at"], record.effective_at), (clock, clock))
        if publication_first:
            self.assertEqual((executed.effect_outcome, record.status, executed.receipt), ("NONE", "BLOCKED", None))
            self.assertIn("policy-operations-v2", executed.decision.policy_versions)
            self.assertGreaterEqual(record.knowledge_cutoff_sequence, published["recorded_sequence"])
            self.assertEqual(persisted["counts"]["ExecutionReceipt"], 0)
        else:
            self.assertEqual((executed.effect_outcome, record.status), ("CREATED", "VALIDATED"))
            self.assertIn("policy-operations-v1", executed.decision.policy_versions)
            self.assertLess(executed.receipt.recorded_sequence, published["recorded_sequence"])
            self.assertIsNone(executed.receipt.commit_observed_at)
            self.assertEqual(persisted["counts"]["ExecutionReceipt"], 1)

    def test_precommit_failure_after_effect_staging_rolls_back_all_native_rows(self):
        _, session, runtime, orders = self.seeded()
        target = orders["OC102"]
        baseline = self.native_child(NATIVE_READER, session.store_path, session.session_id, target["action_id"])
        real_create = service.create_effect
        staged = []

        def abort_after_effect(history, action, decision):
            receipt = real_create(history, action, decision)
            staged.append(receipt.receipt_id)
            raise RuntimeError("test-only interruption after native staging before commit")

        with runtime.worker(ExecutionCoordinator) as owner:
            command = self.execute_payload(target, "pg05-v2-rollback")
            with patch.object(service, "create_effect", abort_after_effect):
                result = request(owner, "pg05-fault-before-commit", command, actor="operator").result(WAIT)
            self.assertEqual(len(staged), 1)
            self.assertEqual(result.status, ResultStatus.FAILED)
            self.assertEqual(result.value.effect_outcome, "UNKNOWN")
            self.assertIsNone(result.value.receipt)
        native = self.native_child(NATIVE_READER, session.store_path, session.session_id, target["action_id"])
        self.assertEqual(native["proposals"], baseline["proposals"])
        self.assertEqual(native["decisions"], [])
        self.assertEqual(native["counts"], {"ExecutionReceipt": 0, "SimulatedExecution": 0, "ExecutionKey": 0})


    def test_snapshot_destination_cannot_be_inside_active_operating_directory(self):
        from proofgate.snapshot import EvaluationSnapshotRequest

        bundle, _, runtime, _ = self.seeded()
        nested = self.data / "not-for-evaluation"
        nested.mkdir(mode=0o700)
        path = nested / "store.rl"
        with self.start(MaintenanceCoordinator, self.assembly(bundle, runtime)) as owner:
            rejected = request(owner, "pg05-operating-path", EvaluationSnapshotRequest(path)).result(WAIT)
            self.assertEqual((rejected.status, rejected.code), (ResultStatus.REJECTED, "INVALID_DESTINATION"))
            self.assertFalse(path.exists())
            self.assertEqual(owner.state, Lifecycle.READY)


    def test_nested_history_boundaries_reject_without_rolling_back_outer_native_write(self):
        path = self.root / "outer.rl"
        store = RelateStore(path, "pg05-outer-transaction")
        history = History(store)
        try:
            with history.transaction():
                history.query("CREATE (:Pg05OuterTransaction {identity:'kept'})")
                self.assertTrue(store._connection._transaction_open())
                for boundary in (history.read, history.transaction):
                    with self.subTest(boundary=boundary.__name__):
                        with self.assertRaises(CommandRejected) as rejection:
                            with boundary():
                                pass
                        self.assertEqual(rejection.exception.code, "NESTED_TRANSACTION")
                        self.assertEqual(history.query("MATCH (n:Pg05OuterTransaction) RETURN n.identity AS identity"),
                                         [{"identity": "kept"}])
        finally:
            store.close()
        reopened = self.native_child(PERSISTED_OUTER_RECORD, path)
        self.assertEqual(reopened["rows"], [{"identity": "kept"}])
