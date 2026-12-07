"""Exercise the unregistered journal writer and public read on disposable Relate stores."""
from contextlib import contextmanager
from dataclasses import asdict, replace
import json
import os
import socket
import subprocess
import sys
import time
import unittest
from urllib.error import URLError
from urllib.request import Request, urlopen

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate_evaluation.pack_decisions import _digest, _json
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactRequest
from proofgate_impact.publication_record import prepare_publication_record
from proofgate_impact.publication_journal import (
    prepare_publication_journal, read_publication_journal, stage_publication_journal,
)
from proofgate_revalidation.pack_shadow import prepare_pack_revalidation_shadow
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut, owner_cut

import test_pg11_canonical_purchases as audit
import test_pg11_document_core as doc
import test_pg13_native_publication_fallback as native_fixture
import test_pg18_catalog_http as http_fixture


class NativeImpactJournalTests(unittest.TestCase):
    def setUp(self):
        fixture = native_fixture.PublicationFallbackTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.case = fixture.case
        self.request = PackImpactRequest(
            fixture.publication["event_id"], doc.SCOPE, doc.PACK,
            WorkCut(self.case.instant, fixture.publication["recorded_sequence"]), change_kind="SOURCE_PUBLICATION",
        )
        self.clock = lambda: self.case.instant
        self.anchors = self.case.settings.anchors
        self.context = TrustedContext(self.case.info.workspace_id, self.case.info.session_id, doc.AUTHOR,
                                      frozenset({doc.SCOPE}), "ASSESS_IMPACT")

    @contextmanager
    def native(self):
        with SessionCatalog(self.case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                yield runtime.store.versioned_catalog(info.workspace_id)
            finally:
                runtime.close()

    def save(self):
        with self.native() as catalog:
            with catalog._store._read_transaction():
                observation = prepare_publication_journal(catalog, self.request, self.context, anchors=self.anchors, clock=self.clock)
            with catalog._store._transaction():
                staged = stage_publication_journal(catalog, observation, self.context, clock=self.clock)
            with catalog._store._transaction():
                self.assertEqual(stage_publication_journal(catalog, observation, self.context, clock=self.clock),
                                 staged)
        return staged

    def test_owner_transaction_reopens_with_exact_census_and_no_effects(self):
        before = audit.native_audit(self.case.info.store_path)
        staged = self.save()
        with self.native() as reopened:
            with reopened._store._read_transaction():
                cut = owner_cut(EvidenceReader(reopened._store), self.clock)
                result = read_publication_journal(reopened, self.request.change_id, doc.SCOPE, cut, anchors=self.anchors)
                self.assertEqual(result, staged)
                self.assertEqual(result.observation.report.independent_ids, ())
                self.assertEqual(len(result.observation.report.uncertain_ids), 3)
                self.assertEqual(len(result.observation.reference.index.entries), 3)
                self.assertEqual(len(result.observation.report.publication_target_path), 1)
                with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
                    read_publication_journal(reopened, self.request.change_id, "OTHER", cut, anchors=self.anchors)
        after = audit.native_audit(self.case.info.store_path)
        self.assertEqual(before["counts"], after["counts"])
        self.assertEqual(before["decisions"], after["decisions"])

    def test_aborted_journal_stage_is_absent_after_reopen(self):
        class AbortStage(Exception):
            pass

        with self.native() as catalog:
            with catalog._store._read_transaction():
                observation = prepare_publication_journal(catalog, self.request, self.context, anchors=self.anchors, clock=self.clock)
            with self.assertRaises(AbortStage), catalog._store._transaction():
                stage_publication_journal(catalog, observation, self.context, clock=self.clock)
                raise AbortStage
        with self.native() as catalog, catalog._store._read_transaction():
            cut = owner_cut(EvidenceReader(catalog._store), self.clock)
            self.assertEqual(cut, self.request.expected_cut)
            with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
                read_publication_journal(catalog, self.request.change_id, doc.SCOPE, cut, anchors=self.anchors)
        recovered = self.save()
        with self.native() as catalog, catalog._store._read_transaction():
            cut = owner_cut(EvidenceReader(catalog._store), self.clock)
            self.assertEqual(read_publication_journal(
                catalog, self.request.change_id, doc.SCOPE, cut, anchors=self.anchors,
            ), recovered)

    def test_unregistered_writer_requires_same_admitted_operation_session_scope_and_principal(self):
        unauthorized = (
            (replace(self.context, operation="READ_IMPACT"), "UNAUTHORIZED"),
            (replace(self.context, scopes=frozenset({"OTHER"})), "UNAUTHORIZED"),
            (replace(self.context, session_id="old-session"), "SESSION_MISMATCH"),
        )
        with self.native() as catalog:
            with catalog._store._read_transaction():
                for context, error in unauthorized:
                    with self.subTest(context=context), self.assertRaisesRegex(CommandRejected, error):
                        prepare_publication_journal(
                            catalog, self.request, context, anchors=self.anchors, clock=self.clock,
                        )
                observation = prepare_publication_journal(
                    catalog, self.request, self.context, anchors=self.anchors, clock=self.clock,
                )
            for context, error in (*unauthorized, (replace(self.context, principal_id="other"), "UNAUTHORIZED")):
                with self.subTest(context=context), self.assertRaisesRegex(CommandRejected, error):
                    with catalog._store._transaction():
                        stage_publication_journal(catalog, observation, context, clock=self.clock)
            with catalog._store._read_transaction():
                self.assertEqual(owner_cut(EvidenceReader(catalog._store), self.clock), self.request.expected_cut)

    def test_same_cut_exhaustive_reference_and_stale_revalidation_abstain(self):
        with self.native() as catalog:
            ctx = TrustedContext(catalog._context["workspace"], catalog._context["session"], doc.AUTHOR,
                                 frozenset({doc.SCOPE}), "ASSESS_IMPACT")
            options = dict(anchors=self.anchors, clock=self.clock,
                           verify_sources=self.case.settings.authority_sources)
            with catalog._store._read_transaction():
                observation = prepare_publication_journal(catalog, self.request, self.context, anchors=self.anchors, clock=self.clock)
                shadow = prepare_pack_revalidation_shadow(catalog, self.request, ctx, **options)
                self.assertEqual(shadow.impact.publication_census, observation.report.publication_census)
                self.assertEqual(shadow.impact.universe_digest, observation.report.universe_digest)
                self.assertEqual(shadow.impact.publication_target_path, observation.report.publication_target_path)
                self.assertEqual(shadow.publication_record_sha256, prepare_publication_record(shadow.impact).sha256)
                self.assertEqual(shadow.mode, "FULL_FALLBACK_REFERENCE_INCOMPLETE")
                self.assertEqual(len(shadow.reference), 3)
                self.assertEqual(shadow.reused_check_ids, ())
            with catalog._store._transaction():
                stage_publication_journal(catalog, observation, self.context, clock=self.clock)
            with catalog._store._read_transaction():
                blocked = prepare_pack_revalidation_shadow(catalog, self.request, ctx, **options)
                self.assertEqual(blocked.mode, "REVIEW_REQUIRED")
                self.assertIn("STALE_SOURCE_CUT", blocked.limitations)
                self.assertEqual(blocked.reference, ())

    @contextmanager
    def api(self, *, fail_storage=False):
        root = self.case.root
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        script = """
import json, sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from proofgate.catalog_http import create_catalog_app
from proofgate.coordinator import CoordinatorConfig
from proofgate.local_server import serve_local
from proofgate.storage import StoreUnavailable
from proofgate_graph.versioned import VersionedStore
from proofgate_packs.catalog import CatalogSettings
from proofgate_resolution import AuthorityAnchor
root, workspace, session, scope, instant, port, anchor_json, failure = sys.argv[1:]
anchors = tuple(AuthorityAnchor(**row) for row in json.loads(anchor_json))
settings = CatalogSettings(CoordinatorConfig(Path(root)), lambda: datetime.fromisoformat(instant), {}, anchors)
if failure == "True":
    original = VersionedStore._execute
    def fault(self, query, params=None):
        if "impact_change_id:$change" in query:
            raise StoreUnavailable("injected storage failure")
        return original(self, query, params)
    VersionedStore._execute = fault
identity = SimpleNamespace(workspace_id=workspace, session_id=session)
serve_local(int(port), lambda: create_catalog_app(settings, identity, scope, int(port)))
"""
        info = self.case.info
        command = [sys.executable, "-B", "-c", script, str(root), info.workspace_id, info.session_id, doc.SCOPE,
                   self.case.instant.isoformat(), str(port), json.dumps([asdict(a) for a in self.anchors]),
                   str(fail_storage)]
        with (root.parent / "impact-http.log").open("w+") as log:
            server = subprocess.Popen(command, env=os.environ.copy(), stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 15
                while True:
                    try:
                        status, schema = http_fixture.CatalogHttpTests.request(origin + "/openapi.json")
                        break
                    except URLError:
                        if server.poll() is not None or time.monotonic() >= deadline:
                            log.seek(0)
                            self.fail(log.read())
                        time.sleep(0.05)
                self.assertEqual(status, 200)
                self.assertTrue(schema["paths"]["/v2/changes/{id}/impact"]["get"]["x-http-mounted"])
                auth = json.loads((root / ".proofgate-api/credentials.json").read_bytes())
                headers = {"Authorization": "Bearer " + auth["capabilities"]["reviewer"],
                           "X-ProofGate-Session": info.session_id}
                yield origin + f"/v2/changes/{self.request.change_id}/impact", headers
            finally:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)

    def test_http_reopens_native_report_and_rejects_altered_record_or_storage_failure(self):
        staged = self.save()
        request = http_fixture.CatalogHttpTests.request
        with self.api() as (route, headers):
            url = route + f"?scope_id={doc.SCOPE}"
            self.assertEqual(request(url)[0], 401)
            self.assertEqual(request(url, {**headers, "X-ProofGate-Session": "stale"})[0], 404)
            self.assertEqual(request(route + "?scope_id=OTHER", headers)[0], 404)
            status, body = request(url, headers)
            self.assertEqual(status, 200, body)
            self.assertEqual((body["coverage"], body["independent_ids"]), ("INCOMPLETE", []))
            self.assertEqual(len(body["uncertain_ids"]), 3)
            self.assertEqual(body["report_id"], staged.position.report_id)
            self.assertEqual(body["target_path"], {
                "change_id": self.request.change_id, "relation": "TARGETS",
                "source_version_id": staged.observation.report.source_version_id,
            })
            self.assertEqual(body["census_sha256"], staged.observation.reference.index.census_sha256)
            with urlopen(Request(url, headers={**headers, "Accept": "text/html"}), timeout=5) as response:
                page = response.read().decode("utf-8")
            self.assertIn("Coverage INCOMPLETE", page)
            self.assertIn("Operational revalidation pending", page)
        with self.api(fail_storage=True) as (route, headers):
            self.assertEqual(request(route + f"?scope_id={doc.SCOPE}", headers)[0], 503)
        with self.native() as catalog:
            with catalog._store._transaction():
                query = "MATCH (e:ChangeEvent {event_id:$id}) "
                (row,) = catalog._execute(query + "RETURN e.details AS body", id=staged.position.report_id)
                payload = json.loads(row["body"])
                payload["record"]["independent_ids"] = list(staged.observation.report.uncertain_ids)
                raw = _json(payload)
                catalog._execute(query + "SET e.details=$body, e.impact_report_sha256=$digest",
                                 id=staged.position.report_id, body=raw, digest=_digest(raw))
        with self.api() as (route, headers):
            self.assertEqual(request(route + f"?scope_id={doc.SCOPE}", headers)[0], 503)
