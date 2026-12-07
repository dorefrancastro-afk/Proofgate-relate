"""Prove workspace and session isolation through actual loopback and closed Relate stores."""

from contextlib import closing, contextmanager
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate.replay_inspect import scenario_snapshot
from proofgate_execution import ExecutionStore


CHECKOUT = Path(__file__).resolve().parents[1]
PREFIX = "/api/v1"
COLLIDING_SESSION = "0123456789abcdef" * 2
ABSENT_RESOURCE = "f" * 32
POLICY_V2 = {
    "source_version_id": "policy-operations-v2",
    "kind": "POLICY",
    "scope_id": "OPERACIONES",
    "scope_revision_id": "scope-operations-r2",
    "valid_from": "2026-11-22T12:01:00Z",
    "valid_to": None,
    "supersedes_version_id": "policy-operations-v1",
    "content": {"scope_id": "OPERACIONES", "second_approval_above_cents": 40000},
}


def prepare_empty_session(root):
    root.mkdir(mode=0o700)
    with SessionCatalog(root) as catalog:
        runtime = _SessionRuntime(catalog, ExecutionStore)
        try:
            session = runtime._install(COLLIDING_SESSION, existing=False)
        finally:
            runtime.close()
    return session.store_path


def local_ports():
    with socket.socket() as first, socket.socket() as second:
        for listener in (first, second):
            listener.bind(("127.0.0.1", 0))
        return first.getsockname()[1], second.getsockname()[1]


class LocalServer:
    def __init__(self, root, port):
        self.root = root
        self.port = port
        self.pid = None

    def request(self, method, path, *, identity=None, body=None, key=None, timeout=15):
        headers = {"Origin": f"http://127.0.0.1:{self.port}"}
        if identity is not None:
            session, capability = identity
            headers.update(Authorization=f"Bearer {capability}", **{"X-ProofGate-Session": session})
        if key is not None:
            headers["Idempotency-Key"] = key
        encoded = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            encoded = json.dumps(body).encode()
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=timeout)) as connection:
            connection.request(method, path, body=encoded, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())

    def health(self):
        try:
            return self.request("GET", "/health", timeout=1) == (200, {"status": "ready"})
        except OSError:
            return False

    def credentials(self):
        filename = self.root / ".proofgate-api" / "credentials.json"
        return json.loads(filename.read_bytes())

    def identity(self, alias):
        credentials = self.credentials()
        return credentials["session_id"], credentials["capabilities"][alias]

    @contextmanager
    def process(self):
        argv = [sys.executable, "-B", "-m", "proofgate.export_api",
                "--data-dir", str(self.root), "--port", str(self.port), "--fixture-clock"]
        with subprocess.Popen(argv, cwd=CHECKOUT, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            self.pid = process.pid
            try:
                yield process
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.communicate(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raise AssertionError("The local ProofGate process did not close") from None

    @contextmanager
    def running(self):
        with self.process() as process:
            deadline = monotonic() + 20
            while monotonic() < deadline:
                if process.poll() is not None:
                    _, diagnostics = process.communicate()
                    raise AssertionError(diagnostics.decode(errors="replace"))
                if self.health():
                    yield self
                    return
                sleep(0.03)
            raise AssertionError("The local ProofGate process did not become ready")


def projection(server, alias, method, endpoint, **request):
    return server.request(method, PREFIX + endpoint, identity=server.identity(alias), **request)


def evidence_directory():
    value = os.environ.get("PROOFGATE_PG32_ARTIFACT_DIR")
    if value is None:
        return None
    path = Path(value)
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def binding(action):
    return {name: action[name] for name in ("action_revision", "payload_hash")}


class WorkspaceIsolationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg32-"))).resolve()
        self.a, self.b = (LocalServer(root / label, port) for label, port in zip(("a", "b"), local_ports(), strict=True))
        self.store_a = prepare_empty_session(self.a.root)
        self.store_b = prepare_empty_session(self.b.root)

    def orders(self, server):
        status, board = projection(server, "reviewer", "GET", "/actions")
        self.assertEqual(status, 200)
        self.assertEqual(board["session_id"], COLLIDING_SESSION)
        orders = {row["order_id"]: row for row in board["items"]}
        self.assertEqual(set(orders), {"OC101", "OC102", "OC103", "OC104"})
        return orders

    def verify(self, server, order, expected_state, policy):
        status, decision = projection(server, "operator", "POST", f"/actions/{order['action_id']}/verify",
                                      body=binding(order))
        self.assertEqual(status, 200, decision)
        self.assertEqual(decision["status"], expected_state)
        self.assertEqual(decision["policy_versions"], [policy])
        self.assertEqual(decision["coverage_status"], "COMPLETE")
        return decision

    def execute(self, server, order, expected_state, effect):
        status, result = projection(server, "operator", "POST", f"/actions/{order['action_id']}/execute",
                                    body=binding(order), key="pg32-local-key")
        self.assertEqual(status, 201 if effect == "CREATED" else 200)
        self.assertEqual((result["action_state"], result["effect_outcome"]), (expected_state, effect))
        return result

    def workspace(self, server):
        status, result = projection(server, "reviewer", "GET", "/demo/session")
        self.assertEqual(status, 200)
        workspace_id = result["workspace_id"]
        self.assertRegex(workspace_id, r"^[a-f0-9]{32}$")
        self.assertEqual(workspace_id, server.credentials()["workspace_id"])
        self.assertEqual(result["session_id"], server.identity("reviewer")[0])
        return workspace_id

    def assert_crossed_requests_denied(self, order, export):
        action = f"/actions/{order['action_id']}"
        for method, path, key in (("GET", action, None), ("POST", action + "/execute", "pg32-crossed-key")):
            with self.subTest(method=method):
                port_b_response = self.b.request(method, PREFIX + path, identity=self.a.identity("operator"),
                                                 key=key, body=binding(order) if key else None)
                self.assertEqual(port_b_response[0], 401)
                self.assertEqual(port_b_response[1]["error"]["code"], "INVALID_CAPABILITY")
        export_id = export["export_id"]
        target = f"/exports/{export_id}"
        status, local = projection(self.a, "reviewer", "GET", target)
        self.assertEqual((status, local["manifest_sha256"]), (200, export["manifest_sha256"]))
        (self.b.root / "exports").mkdir(mode=0o700)
        absent = projection(self.b, "reviewer", "GET", f"/exports/{ABSENT_RESOURCE}")
        foreign = projection(self.b, "reviewer", "GET", target)
        self.assertEqual((foreign[0], foreign[1]["error"]), (404, absent[1]["error"]))
        # Simulate importing an authentic foreign artifact into this disposable fixture.
        original = self.a.root / "exports" / export_id
        copied_directory = self.b.root / "exports" / export_id
        shutil.copytree(original, copied_directory)
        copied = projection(self.b, "reviewer", "GET", target)
        self.assertEqual((copied[0], copied[1]["error"]), (404, absent[1]["error"]))
        manifest_path = copied_directory / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        self.assertEqual(manifest["workspace_id"], self.workspace(self.a))
        manifest["workspace_id"] = self.workspace(self.b)
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        relabeled = projection(self.b, "reviewer", "GET", target)
        self.assertEqual((relabeled[0], relabeled[1]["error"]), (404, absent[1]["error"]))
        for field, value in (("workspace_id", "claimed-workspace"), ("principal_id", "operator"),
                             ("store_relative_path", "../a/foreign.rl")):
            with self.subTest(claim=field):
                status, result = projection(self.b, "operator", "POST", action + "/execute",
                                            key="pg32-forged-context", body=binding(order) | {field: value})
                self.assertEqual(status, 422)
                self.assertEqual(result["error"]["code"], "INVALID_COMMAND")

    def assert_receipts_after_close(self, receipt, workspaces):
        persisted_a = scenario_snapshot(self.a.root, COLLIDING_SESSION)
        persisted_b = scenario_snapshot(self.b.root, COLLIDING_SESSION)
        self.assertFalse(self.store_a.samefile(self.store_b))
        self.assertEqual((persisted_a["receipt_count"], persisted_a["simulated_effect_count"]), (1, 1))
        self.assertEqual((persisted_b["receipt_count"], persisted_b["simulated_effect_count"]), (0, 0))
        self.assertEqual(persisted_a["receipts"], [receipt])
        self.assertEqual(persisted_a["actions"]["OC104"]["state"], "VALIDATED")
        self.assertEqual(persisted_b["actions"]["OC104"]["state"], "BLOCKED")
        self.capture_isolated_evidence(workspaces, persisted_a, persisted_b)

    def capture_isolated_evidence(self, workspaces, *snapshots):
        evidence = evidence_directory()
        if evidence is None:
            return
        fixtures = (("a", self.a, self.store_a), ("b", self.b, self.store_b))
        for (label, server, store), workspace_id, snapshot in zip(fixtures, workspaces, snapshots, strict=True):
            filename = f"workspace-{label}.rl"
            copied = evidence / filename
            shutil.copyfile(store, copied)
            self.assertEqual(sha256(copied.read_bytes()).hexdigest(), snapshot["store_sha256"])
            config = {"workspace_id": workspace_id, "session_id": snapshot["session_id"],
                      "store": filename, "host": "127.0.0.1", "port": server.port, "process_id": server.pid}
            (evidence / f"config-{label}.json").write_text(json.dumps(config, indent=2) + "\n")
            (evidence / f"snapshot-{label}.json").write_text(json.dumps(snapshot, indent=2) + "\n")

    def test_same_session_and_action_ids_resolve_only_locally(self):
        with self.a.running(), self.b.running():
            self.assertNotEqual(self.a.pid, self.b.pid)
            self.assertNotEqual(self.a.port, self.b.port)
            workspaces = (self.workspace(self.a), self.workspace(self.b))
            self.assertNotEqual(*workspaces)
            a, b = self.orders(self.a), self.orders(self.b)
            for name in a:
                self.assertEqual(a[name]["action_id"], b[name]["action_id"])
                self.assertEqual(binding(a[name]), binding(b[name]))

            # The established policy scene has a verified baseline for every order before impact.
            for order, row in b.items():
                policy = "policy-services-v1" if order == "OC103" else "policy-operations-v1"
                self.verify(self.b, row, "VALIDATED", policy)
            status, _ = projection(self.b, "publisher", "POST", "/sources/policy-operations/versions", body=POLICY_V2)
            self.assertEqual(status, 201)
            self.verify(self.a, a["OC101"], "VALIDATED", "policy-operations-v1")
            self.verify(self.b, b["OC101"], "BLOCKED", "policy-operations-v2")
            held = self.execute(self.b, b["OC101"], "BLOCKED", "NONE")
            self.assertIsNone(held["receipt"])
            created = self.execute(self.a, a["OC101"], "EXECUTED", "CREATED")
            receipt = created["receipt"]
            self.assertIsNotNone(receipt)
            self.assertEqual(created["decision"]["policy_versions"], ["policy-operations-v1"])
            status, export = projection(self.a, "reviewer", "POST", "/exports",
                                        body={"decision_id": created["decision"]["decision_id"]})
            self.assertEqual(status, 201)
            self.assertEqual(export["decision_id"], created["decision"]["decision_id"])
            self.assert_crossed_requests_denied(b["OC101"], export)

            self.verify(self.b, b["OC104"], "VALIDATED", "policy-operations-v2")
            status, _ = projection(self.b, "publisher", "POST", "/sources/certificate-supplier-a/revocations",
                                   body={"source_version_id": "certificate-supplier-a-v1"})
            self.assertEqual(status, 200)
            self.verify(self.b, b["OC104"], "BLOCKED", "policy-operations-v2")
            self.verify(self.a, a["OC104"], "VALIDATED", "policy-operations-v1")
            self.assertEqual(self.execute(self.a, a["OC101"], "EXECUTED", "EXISTING")["receipt"], receipt)
        self.assert_receipts_after_close(receipt, workspaces)

    def assert_offline_history(self, action_id, receipt, workspace_id):
        prior_digest = sha256(self.store_a.read_bytes()).hexdigest()
        argv = [sys.executable, "-B", "-m", "proofgate", "inspect", "--data-dir", str(self.a.root),
                "--session-id", COLLIDING_SESSION, "--action-id", action_id]
        process = subprocess.run(argv, cwd=CHECKOUT, capture_output=True, timeout=20, check=False)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))
        inspection = json.loads(process.stdout)
        self.assertNotEqual(inspection["process_id"], self.a.pid)
        self.assertEqual(inspection["session_id"], COLLIDING_SESSION)
        with SessionCatalog(self.a.root) as catalog:
            self.assertEqual(catalog.workspace_id(), workspace_id)
        self.assertEqual((inspection["action_id"], inspection["state"]), (action_id, "EXECUTED"))
        self.assertEqual(inspection["receipt"], receipt)
        self.assertEqual(inspection["store_sha256"], prior_digest)
        self.assertEqual(sha256(self.store_a.read_bytes()).hexdigest(), prior_digest)
        output = evidence_directory()
        if output is not None:
            with (output / "reset-historical-inspect.json").open("xb") as file:
                file.write(process.stdout)

    def test_reset_preserves_native_history_and_rotates_only_local_credentials(self):
        with self.a.running(), self.b.running():
            workspaces = (self.workspace(self.a), self.workspace(self.b))
            a_before, b_before = self.orders(self.a), self.orders(self.b)
            receipt = self.execute(self.a, a_before["OC101"], "EXECUTED", "CREATED")["receipt"]
            self.assertIsNotNone(receipt)
        prior_a = scenario_snapshot(self.a.root, COLLIDING_SESSION)
        self.assertEqual(prior_a["receipts"], [receipt])
        with self.a.running(), self.b.running():
            self.assertEqual((self.workspace(self.a), self.workspace(self.b)), workspaces)
            self.assertEqual(self.execute(self.a, a_before["OC101"], "EXECUTED", "EXISTING")["receipt"], receipt)
            old_identity, b_identity = self.a.identity("operator"), self.b.identity("operator")
            status, reset = projection(self.a, "operator", "POST", "/sessions/reset", body={"scenario": "policy-change"})
            self.assertEqual(status, 201)
            new_identity = self.a.identity("operator")
            self.assertEqual(reset["previous_session_id"], COLLIDING_SESSION)
            self.assertEqual(reset["session_id"], new_identity[0])
            self.assertEqual(reset["workspace_id"], workspaces[0])
            self.assertEqual((self.workspace(self.a), self.workspace(self.b)), workspaces)
            self.assertNotEqual(new_identity[0], old_identity[0])
            self.assertTrue(new_identity[1] != old_identity[1], "Reset did not rotate the local capability")
            self.assertTrue(self.b.identity("operator") == b_identity, "Reset altered foreign credentials")

            for identity, expected in (((new_identity[0], old_identity[1]), 401),
                                       ((COLLIDING_SESSION, new_identity[1]), 404)):
                result, _ = self.a.request("GET", PREFIX + "/actions", identity=identity)
                self.assertEqual(result, expected)
            self.assertEqual(self.orders(self.b), b_before)
        historical = scenario_snapshot(self.a.root, COLLIDING_SESSION)
        self.assertEqual(historical["actions"], prior_a["actions"])
        self.assertEqual(historical["receipts"], [receipt])
        self.assertEqual(scenario_snapshot(self.a.root, new_identity[0])["receipt_count"], 0)
        self.assertEqual(scenario_snapshot(self.b.root, COLLIDING_SESSION)["receipt_count"], 0)
        self.assert_offline_history(a_before["OC101"]["action_id"], receipt, workspaces[0])

    def test_copied_store_rejected_despite_colliding_session(self):
        # Replace only B's disposable closed store, retaining B's workspace identity.
        pointer = self.b.root / "active.json"
        active = pointer.read_bytes()
        shutil.copyfile(self.store_a, self.store_b)
        copied_digest = sha256(self.store_b.read_bytes()).hexdigest()
        with self.b.process() as process:
            deadline = monotonic() + 20
            while monotonic() < deadline and process.poll() is None:
                self.assertFalse(self.b.health(), "Workspace B accepted a store belonging to workspace A")
                sleep(0.03)
            self.assertIsNotNone(process.poll(), "Workspace B did not report a startup result")
            self.assertNotEqual(process.returncode, 0)
            _, diagnostics = process.communicate()
            self.assertIn(b"WORKSPACE_MISMATCH", diagnostics)
        self.assertFalse((self.b.root / ".proofgate-api" / "credentials.json").exists())
        self.assertEqual(pointer.read_bytes(), active)
        self.assertEqual(sha256(self.store_b.read_bytes()).hexdigest(), copied_digest)


if __name__ == "__main__":
    unittest.main()
