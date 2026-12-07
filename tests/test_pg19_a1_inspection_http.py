"""Exercise the installed inspection contract through a real loopback listener."""

from contextlib import contextmanager
from dataclasses import asdict, replace
from html import unescape
import json
import os
from pathlib import Path
from shutil import copytree
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from proofgate.a1_inspection import _CHANGE, _reopen
from proofgate.commands import CommandRejected
from proofgate_graph.versioned import VersionedStore


_SERVE = """
from pathlib import Path
import sys
from proofgate.a1_inspection import serve_inspection
root, port, reopen = sys.argv[1:]
serve_inspection(Path(root), int(port), reopen=reopen == 'true')
"""
_READ_OLD_CUT = """
from pathlib import Path
import sys
from proofgate.a1_inspection import _BEFORE, _configuration, _reopen
from proofgate.catalog_http import create_catalog_app
from proofgate.local_server import serve_local
root, port = Path(sys.argv[1]), int(sys.argv[2])
session, _ = _reopen(root)
settings, _, _ = _configuration(root, _BEFORE)
serve_local(port, lambda: create_catalog_app(settings, session, 'OPERACIONES', port,
                                           additional_read_scopes=('DOCUMENTS',)))
"""
_READ_POLICY_JOURNAL = """
from datetime import datetime
import json
from pathlib import Path
import sys
from proofgate.catalog import SessionCatalog
from proofgate.catalog_http import create_catalog_app
from proofgate.coordinator import CoordinatorConfig, SessionInfo
from proofgate.local_server import serve_local
from proofgate_packs.catalog import CatalogSettings
from proofgate_resolution import AuthorityAnchor

root, port = Path(sys.argv[1]), int(sys.argv[2])
fixture = json.loads((root / "policy-http-fixture.json").read_bytes())
with SessionCatalog(root)._read_existing_lease() as lease:
    workspace, identity = lease.workspace_id(), lease.active_id()
    session = SessionInfo(identity, lease.store_path(identity, existing=True), "full", 0, workspace)
settings = CatalogSettings(
    CoordinatorConfig(root), lambda: datetime.fromisoformat(fixture["effective_at"]), {},
    tuple(AuthorityAnchor(**anchor) for anchor in fixture["anchors"]),
)
serve_local(port, lambda: create_catalog_app(settings, session, "OPERACIONES", port))
"""
_PATHS = {"/v2/action-types", "/v2/actions/{id}/decision", "/v2/changes/{id}/impact"}
_IMPACT = f"/v2/changes/{_CHANGE}/impact?scope_id=DOCUMENTS"


def _request(origin, path, headers=None, method="GET", *, timeout=15):
    try:
        with urlopen(Request(origin + path, headers=headers or {}, method=method), timeout=timeout) as response:
            return response.status, response.read()
    except HTTPError as error:
        with error:
            return error.code, error.read()


def _credentials(root):
    auth = json.loads((root / ".proofgate-api" / "credentials.json").read_bytes())
    return {"Authorization": "Bearer " + auth["capabilities"]["reviewer"],
            "X-ProofGate-Session": auth["session_id"]}


def _decision(action, scope="OPERACIONES"):
    return f"/v2/actions/{action}/decision?scope_id={scope}"


class InstalledInspectionTests(unittest.TestCase):
    @contextmanager
    def service(self, root, *, reopen=False, old_cut=False, policy_journal=False, expect_start=True):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        launcher = os.environ.get("PROOFGATE_INSPECTION_LAUNCHER")
        if policy_journal:
            command = [sys.executable, "-B", "-c", _READ_POLICY_JOURNAL, str(root), str(port)]
        elif old_cut:
            command = [sys.executable, "-B", "-c", _READ_OLD_CUT, str(root), str(port)]
        elif launcher:
            command = [launcher, "inspection", "--data-dir", str(root), "--port", str(port)]
            if reopen:
                command.append("--reopen")
        else:
            command = [sys.executable, "-B", "-c", _SERVE, str(root), str(port), str(reopen).lower()]

        with TemporaryDirectory() as logs, (Path(logs) / "server.log").open("w+") as log:
            server = subprocess.Popen(command, stdout=log, stderr=log)
            origin = f"http://127.0.0.1:{port}"
            try:
                if expect_start:
                    deadline = time.monotonic() + 90
                    while True:
                        try:
                            if _request(origin, "/openapi.json", timeout=2)[0] == 200:
                                break
                        except (URLError, TimeoutError):
                            if server.poll() is not None or time.monotonic() >= deadline:
                                log.seek(0)
                                self.fail(log.read())
                            time.sleep(.05)
                    yield origin
                else:
                    self.assertNotEqual(server.wait(timeout=30), 0)
                    with self.assertRaises(URLError):
                        _request(origin, "/openapi.json")
                    yield None
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=5)

    def read(self, origin, path, auth):
        status, raw = _request(origin, path, auth)
        self.assertEqual(status, 200, raw)
        body = json.loads(raw)
        body.pop("request_id")
        return body

    def snapshot(self, origin, root):
        auth = _credentials(root)
        actions = json.loads((root / "inspection-navigation.json").read_bytes())["actions"]
        decisions = {name: self.read(origin, _decision(identity, "DOCUMENTS" if name.startswith("document-")
                                                      else "OPERACIONES"), auth)
                     for name, identity in actions.items()}
        catalog = self.read(origin, "/v2/action-types?scope_id=OPERACIONES", auth)
        impact = self.read(origin, _IMPACT, auth)
        return auth, actions, {"catalog": catalog, "decisions": decisions, "impact": impact}

    def test_installed_owner_read_only_routes_and_reopen(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve() / "workspace"
        with self.service(root) as origin:
            _, schema = _request(origin, "/openapi.json")
            self.assertEqual(set(json.loads(schema)["paths"]), _PATHS)
            self.assertTrue(all(set(methods) == {"get"} for methods in json.loads(schema)["paths"].values()))
            status, html = _request(origin, "/")
            self.assertEqual(status, 200)
            self.assertIn(b"Decision Center", html)
            metadata = html.split(b'<template id="inspection-navigation">', 1)[1].split(b"</template>", 1)[0]
            self.assertEqual(json.loads(unescape(metadata.decode()))["purchase_amounts"], {"OC101": 45000, "OC102": 25000})
            auth, actions, first = self.snapshot(origin, root)
            self.assertNotIn(auth["Authorization"].encode(), html)
            self.assertEqual([p["pack_id"] for p in first["catalog"]["packs"]], ["compras", "devops"])
            decisions = first["decisions"]
            self.assertEqual({key: result["status"] for key, result in decisions.items()}, {
                "OC101-before": "VALIDATED", "OC101-after": "BLOCKED",
                "OC102-before": "VALIDATED", "OC102-after": "VALIDATED",
                "SEC-A-before": "VALIDATED", "SEC-A-after": "BLOCKED",
                "SEC-B-before": "VALIDATED", "SEC-B-after": "VALIDATED",
                "document-affected": "VALIDATED", "document-independent": "VALIDATED",
            })
            def sources(key):
                return {path[-1]["target_id"] for path in decisions[key]["evidence_paths"]}
            self.assertIn("policy-operations-v1", sources("OC101-before"))
            self.assertIn("policy-operations-v2", sources("OC101-after"))
            self.assertIn("APPROVAL_REQUIRED", decisions["OC101-after"]["obligation_codes"])
            self.assertIn("SEC-A-v1", sources("SEC-A-before"))
            self.assertIn("SEC-B-v1", sources("SEC-B-after"))
            impact = first["impact"]
            self.assertEqual(impact["coverage"], "COMPLETE")
            self.assertEqual(impact["affected_ids"], [actions["document-affected"]])
            self.assertEqual(impact["independent_ids"], [actions["document-independent"]])
            self.assertEqual(impact["uncertain_ids"], [])
            self.assertTrue(impact["affected_paths"])

            self.assertEqual(_request(origin, _IMPACT)[0], 401)
            self.assertEqual(_request(origin, _IMPACT, auth | {"X-ProofGate-Session": "old"})[0], 404)
            self.assertEqual(_request(origin, _IMPACT.replace("DOCUMENTS", "OPERACIONES"), auth)[0], 404)
            self.assertEqual(_request(origin, _decision(actions["OC101-after"], "DOCUMENTS"), auth)[0], 404)
            self.assertEqual(_request(origin, "/v2/actions", auth, method="POST")[0], 404)
            self.assertEqual(_request(origin, _IMPACT.replace("/impact", "/revalidate"), auth, method="POST")[0], 404)
            self.assertEqual(_request(origin, _decision(actions["OC101-after"]).replace("/decision", "/execute"),
                                      auth, method="POST")[0], 404)
            self.assertEqual(_request(origin, _decision(actions["OC101-after"]).replace("/decision", "/receipt"),
                                      auth)[0], 404)
            self.assertEqual(_request(origin, _IMPACT, auth, method="PUT")[0], 405)

        self.assertFalse((root / ".proofgate-api" / "credentials.json").exists())
        with self.service(root, reopen=True) as origin:
            latest, _, reopened = self.snapshot(origin, root)
            self.assertNotEqual(latest["Authorization"], auth["Authorization"])
            self.assertEqual(reopened, first)
            self.assertEqual(_request(origin, _IMPACT, auth)[0], 401)

        with VersionedStore._open(_reopen(root)[0].store_path, read_only=True) as native:
            rows = native.execute(
                "MATCH (s:SourceVersion {scope_id:'OPERACIONES',kind:'POLICY'}) "
                "RETURN s.source_version_id AS version, s.raw_content AS payload",
            ).data()
            self.assertEqual({row["version"]: json.loads(row["payload"])["second_approval_above_cents"] for row in rows},
                             {"policy-operations-v1": 50000, "policy-operations-v2": 40000})
            for label in ("SimulatedExecution", "ExecutionKey", "ExecutionReceipt"):
                self.assertEqual(native.execute(f"MATCH (n:{label}) RETURN count(n) AS count").data(), [{"count": 0}])

        with self.service(root, old_cut=True) as origin:
            auth = _credentials(root)
            status, raw = _request(origin, _decision(actions["OC101-after"]), auth)
            self.assertEqual((status, json.loads(raw)["error"]["code"]), (503, "OWNER_UNAVAILABLE"))
            status, raw = _request(origin, _IMPACT, auth)
            self.assertNotEqual(status, 200)
            self.assertNotIn("affected_ids", json.loads(raw))

        corrupt = root.with_name("corrupt")
        copytree(root, corrupt)
        with VersionedStore._open(_reopen(corrupt)[0].store_path) as native:
            native.execute("MATCH (d:Decision {decision_id:$id}) SET d.evaluation_contract_sha256 = $corrupted",
                           {"id": decisions["OC101-after"]["decision_id"], "corrupted": "0" * 64})
        with self.service(corrupt, reopen=True) as origin:
            status, raw = _request(origin, _decision(actions["OC101-after"]), _credentials(corrupt))
            self.assertEqual((status, json.loads(raw)["error"]["code"]), (503, "OWNER_UNAVAILABLE"))

        wrong_amount = root.with_name("wrong-amount")
        copytree(root, wrong_amount)
        with VersionedStore._open(_reopen(wrong_amount)[0].store_path) as native:
            native.execute(
                "MATCH (a:Action {action_id:$id})-[:EXECUTES]->(v:ActionRevision) SET v.canonical_payload = '{}'",
                {"id": actions["OC101-before"]},
            )
        with self.assertRaisesRegex(CommandRejected, "INSPECTION_NAVIGATION_INVALID"):
            _reopen(wrong_amount)

        absent = root.with_name("absent")
        copytree(root, absent)
        _reopen(absent)[0].store_path.unlink()
        with self.service(absent, reopen=True, expect_start=False):
            self.assertFalse((absent / ".proofgate-api" / "credentials.json").exists())

    def test_policy_impact_uses_same_http_owner_after_engineering_batch(self):
        from proofgate.api_protocol import TrustedContext
        from proofgate_impact.publication_journal import prepare_publication_journal, stage_publication_journal
        from proofgate_revalidation.publication_batch import PublicationRevalidation, stage_publication_revalidation
        import test_pg11_canonical_purchases as purchases
        import test_pg13_native_purchase_publication as publication

        fixture = publication.NativePurchasePublicationTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        actions, baseline = fixture.policy_change(revalidation=True)
        case = fixture.case
        with purchases.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            context = TrustedContext(info.workspace_id, info.session_id, purchases.OPERATOR,
                                     frozenset({"OPERACIONES"}), "ASSESS_IMPACT")
            with store._read_transaction():
                observation = prepare_publication_journal(
                    catalog, fixture.request, context, anchors=case.anchors, clock=case.settings.clock,
                )
            with store._transaction():
                journal = stage_publication_journal(catalog, observation, context, clock=case.settings.clock)
            command = PublicationRevalidation(
                fixture.request.change_id, "OPERACIONES", "publication-http-fixture", journal.position.report_id,
                journal.position.analyzed_report_sha256, journal.observation.report.effective_at,
                journal.position.recorded_sequence, journal.observation.report.universe_digest,
            )
            with store._transaction():
                batch = stage_publication_revalidation(
                    catalog, command, replace(context, operation="REVALIDATE_IMPACT"),
                    clock=case.settings.clock, anchors=case.anchors, authority_sources=case.settings.authority_sources,
                )

        self.assertEqual(json.loads(batch.canonical)["status"], "ENGINEERING_MATCH")
        root = case.directory
        (root / "policy-http-fixture.json").write_text(json.dumps({
            "effective_at": case.now.isoformat(),
            "anchors": [asdict(anchor) for anchor in case.anchors],
        }))
        change = fixture.request.change_id
        impact = f"/v2/changes/{change}/impact?scope_id=OPERACIONES"
        with self.service(root, policy_journal=True) as origin:
            auth = _credentials(root)
            first = self.read(origin, impact, auth)
            self.assertEqual((first["change_id"], first["report_id"], first["report_sha256"]),
                             (change, journal.position.report_id, journal.position.analyzed_report_sha256))
            self.assertEqual((first["coverage"], first["target_path"]["source_version_id"]), ("COMPLETE", purchases.V2))
            self.assertEqual(set(first["affected_ids"]), {actions[name].action_id for name in ("OC101", "OC102", "OC104")})
            self.assertNotIn(actions["OC103"].action_id, set(first["affected_ids"]) | set(first["uncertain_ids"]))
            self.assertEqual(first["independent_ids"], [])
            status, html = _request(origin, impact, auth | {"Accept": "text/html"})
            self.assertEqual(status, 200)
            self.assertIn(purchases.V2.encode(), html)
            self.assertIn(b"Operational revalidation pending.", html)
            blocked = self.read(origin, _decision(actions["OC101"].action_id), auth)
            self.assertEqual(blocked["decision_id"], baseline["OC101"].decision_id)
            self.assertEqual(blocked["status"], "VALIDATED")
            self.assertEqual(_request(origin, impact.replace("OPERACIONES", "SERVICIOS"), auth)[0], 404)
            self.assertEqual(_request(origin, impact.replace("/impact", "/revalidate"), auth, method="POST")[0], 404)

        with self.service(root, policy_journal=True) as origin:
            latest = _credentials(root)
            self.assertEqual(self.read(origin, impact, latest), first)
            self.assertEqual(_request(origin, impact, auth)[0], 401)
        with VersionedStore._open(case.info.store_path, read_only=True) as native:
            for label in ("SimulatedExecution", "ExecutionKey", "ExecutionReceipt"):
                self.assertEqual(native.execute(f"MATCH (n:{label}) RETURN count(n) AS count").data(), [{"count": 0}])
