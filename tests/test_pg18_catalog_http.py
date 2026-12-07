"""Exercise the mounted catalog against a persisted native Relate workspace."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import test_pg11_pack_decisions as native_decisions
from test_pg33_catalog import observe_catalog


class CatalogHttpTests(unittest.TestCase):
    def test_local_catalog_lists_both_packs_and_enforces_capability_and_scope(self):
        private = Path(self.enterContext(TemporaryDirectory())).resolve()
        root = private / "catalog"
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        command = [
            sys.executable, "-B", "-m", "proofgate", "catalog-demo", "--data-dir", str(root),
            "--fixture-version", "3", "--serve-port", str(port),
        ]
        with (private / "server.log").open("w+") as log:
            server = subprocess.Popen(command, env=os.environ.copy(), stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while True:
                    try:
                        status, schema = self.request(origin + "/openapi.json")
                        break
                    except URLError:
                        if server.poll() is not None or time.monotonic() >= deadline:
                            log.seek(0)
                            self.fail(log.read())
                        time.sleep(0.05)
                self.assertEqual(status, 200)
                self.assertEqual(set(schema["paths"]), {"/v2/action-types", "/v2/actions/{id}/decision", "/v2/changes/{id}/impact"})
                self.assertTrue(schema["paths"]["/v2/action-types"]["get"]["x-http-mounted"])
                path = root / ".proofgate-api" / "credentials.json"
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                credentials = json.loads(path.read_bytes())
                headers = {
                    "Authorization": "Bearer " + credentials["capabilities"]["reviewer"],
                    "X-ProofGate-Session": credentials["session_id"],
                }
                endpoint = origin + "/v2/action-types"
                query = endpoint + "?scope_id=OPERACIONES"
                self.assertEqual(self.request(query)[0], 401)
                self.assertEqual(self.request(query, {**headers, "Origin": "https://invalid.example"})[0], 403)
                self.assertEqual(self.request(query, {**headers, "X-ProofGate-Session": "stale"})[0], 404)
                self.assertEqual(self.request(endpoint + "?scope_id=OTHER", headers)[0], 404)
                self.assertEqual(self.request(query + "&scope_id=OPERACIONES", headers)[0], 422)
                self.assertEqual(self.request(origin + "/v2/actions", headers, method="POST")[0], 404)
                status, first = self.request(query + "&page_size=1", headers)
                self.assertEqual(status, 200)
                status, second = self.request(query + "&page_size=1&cursor=" + first["next_cursor"], headers)
                self.assertEqual(status, 200)
                rows = first["packs"] + second["packs"]
                self.assertEqual([(row["pack_id"], row["version"]) for row in rows],
                                 [("compras", 3), ("devops", 3)])
                self.assertIsNone(second["next_cursor"])
                self.assertEqual(self.request(query, headers)[1]["packs"], rows)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
        self.assertFalse(path.exists())
        (store,) = root.glob("*.rl")
        persisted = observe_catalog(store)
        self.assertEqual([(row["target_id"], row["target_version"]) for row in persisted["activations"]],
                         [("compras", 3), ("devops", 3)])
        for label in ("Action", "Decision", "ExecutionReceipt", "SimulatedExecution"):
            self.assertEqual(persisted["counts"][label], 0)

    def test_saved_verify_is_read_over_http_in_the_same_native_scope(self):
        fixture = native_decisions.PackDecisionWriterTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.prepare_action()
        with patch.object(native_decisions, "DECISION", "a" * 32):
            decision = fixture.write()
        self.assertEqual(decision.status, "VALIDATED")
        before = fixture.rows()
        action = fixture.action
        root = fixture.case.root
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        script = """
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from proofgate.catalog_http import create_catalog_app
from proofgate.coordinator import CoordinatorConfig
from proofgate.local_server import serve_local
from proofgate_packs.catalog import CatalogSettings
root, workspace, session, scope, instant, port = sys.argv[1:]
settings = CatalogSettings(CoordinatorConfig(Path(root)), lambda: datetime.fromisoformat(instant), {}, ())
identity = SimpleNamespace(workspace_id=workspace, session_id=session)
serve_local(int(port), lambda: create_catalog_app(settings, identity, scope, int(port)))
"""
        command = [sys.executable, "-B", "-c", script, str(root), action.workspace_id, action.session_id,
                   action.scope_id, fixture.case.time.isoformat(), str(port)]
        with (root.parent / "decision-http.log").open("w+") as log:
            server = subprocess.Popen(command, env=os.environ.copy(), stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 20
                while True:
                    try:
                        status, schema = self.request(origin + "/openapi.json")
                        break
                    except URLError:
                        if server.poll() is not None or time.monotonic() >= deadline:
                            log.seek(0)
                            self.fail(log.read())
                        time.sleep(0.05)
                self.assertEqual(status, 200)
                path = "/v2/actions/{id}/decision"
                self.assertTrue(schema["paths"][path]["get"]["x-http-mounted"])
                auth = json.loads((root / ".proofgate-api/credentials.json").read_bytes())
                headers = {"Authorization": "Bearer " + auth["capabilities"]["reviewer"],
                           "X-ProofGate-Session": action.session_id}
                route = origin + path.format(id=action.action_id)
                url = route + f"?scope_id={action.scope_id}"
                self.assertEqual(self.request(url)[0], 401)
                self.assertEqual(self.request(route + "?scope_id=OTHER", headers)[0], 404)
                self.assertEqual(self.request(url, {**headers, "X-ProofGate-Session": "stale"})[0], 404)
                self.assertEqual(self.request(route + f"?scope_id={action.scope_id}&page_size=1", headers)[0], 422)
                status, body = self.request(url, headers)
                self.assertEqual(status, 200)
                self.assertEqual((body["decision_id"], body["revision_id"], body["payload_hash"], body["status"]),
                                 (decision.decision_id, action.revision_id, action.payload_hash, decision.status))
                self.assertEqual(body["coverage"]["status"], "COMPLETE")
                self.assertEqual(len(body["checks"]), len(decision.checks))
                self.assertEqual(self.request(url.replace(action.action_id, "f" * 32), headers)[0], 404)
                self.assertEqual(self.request(route.replace("/decision", "/receipt") + f"?scope_id={action.scope_id}",
                                              headers)[0], 404)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
        self.assertEqual(fixture.rows(), before)

    @staticmethod
    def request(url, headers=None, *, method="GET"):
        try:
            with urlopen(Request(url, headers=headers or {}, method=method), timeout=3) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            with error:
                return error.code, json.load(error)
