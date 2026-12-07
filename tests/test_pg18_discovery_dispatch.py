"""Exercise one REST v2 read through its private dispatcher and the Relate owner."""

import asyncio
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from starlette.requests import Request

from proofgate import catalog_cli
from proofgate.api_auth import DemoCredentials
from proofgate.api_protocol import TrustedContext
from proofgate.api_v2_contract import DISCOVERY_ROUTE, dispatch_v2_discovery, prepare_v2_request
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings
from test_pg33_catalog import observe_catalog


_HOST = "127.0.0.1:48261"
_SCOPE = "DOCUMENTS"
_PUBLISHER = "fixture-catalog-publisher"
_OPERATION = "DISCOVER_PACKS"
_FIXTURE = Path(__file__).resolve().parents[1] / "app/fixtures/packs/fixture_document/1"


class DiscoveryDispatchTests(unittest.TestCase):
    def setUp(self):
        private = Path(self.enterContext(TemporaryDirectory(prefix="pg18-discovery-"))).resolve()
        root = catalog_cli._new_root(private / "store")
        issuer = catalog_cli._authority(_PUBLISHER, _PUBLISHER, _SCOPE, "PUBLISH_PACK")
        session, anchor = catalog_cli._bootstrap(root, issuer)
        self.session = session
        self.settings = CatalogSettings(CoordinatorConfig(root), lambda: catalog_cli._DEMO_AT,
                                        {(_PUBLISHER, _SCOPE): issuer.source_id}, (anchor,))
        pack = load_pack(_FIXTURE)
        owner = self.open_owner()
        try:
            context = self.context(_PUBLISHER, "PUBLISH_PACK")
            command = CommandEnvelope("fixture-publish", session.session_id, ActivatePack(pack, _SCOPE, None))
            result = owner.submit(command, context).result(timeout=10)
            self.assertEqual(result.status, ResultStatus.SUCCEEDED, result.code)
            self.published = result.value
        finally:
            owner.shutdown()

    def open_owner(self):
        owner = CatalogCoordinator.start(self.settings)
        self.addCleanup(owner.shutdown)
        self.assertEqual(owner.state, Lifecycle.READY, owner.startup_error)
        return owner

    def context(self, principal="reviewer", operation=_OPERATION):
        return TrustedContext(self.session.workspace_id, self.session.session_id, principal,
                              frozenset({_SCOPE}), operation)

    def prepared(self):
        context = self.context()
        creds = DemoCredentials(self.settings.config.data_dir, {context.principal_id: frozenset({_OPERATION})},
                                context.scopes, frozenset(), f"http://{_HOST}")
        creds.rotate(context.session_id, context.workspace_id)
        self.addCleanup(creds.close)
        # This is an ephemeral capability issued in the private test workspace.
        capability = json.loads(creds.path.read_bytes())["capabilities"][context.principal_id]
        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        request = Request({
            "type": "http", "method": "GET", "path": "/v2/action-types",
            "headers": [(b"host", _HOST.encode()),
                        (b"authorization", f"Bearer {capability}".encode()),
                        (b"x-proofgate-session", context.session_id.encode())],
            "client": ("127.0.0.1", 55555), "query_string": b"scope_id=DOCUMENTS",
        }, receive=receive)
        return asyncio.run(prepare_v2_request(request, DISCOVERY_ROUTE, credentials=creds, host=_HOST,
                                             origin=f"http://{_HOST}", transport_request_id="request-discover"))

    def test_discovery_projects_the_existing_native_pack_without_writing(self):
        prepared = self.prepared()
        before = observe_catalog(self.session.store_path)
        owner = self.open_owner()
        with patch.object(owner, "submit", wraps=owner.submit) as submit:
            response = dispatch_v2_discovery(prepared, self.context(), owner=owner, timeout=10)
            self.assertEqual(submit.call_count, 1)
        owner.shutdown()
        self.assertEqual(observe_catalog(self.session.store_path), before)
        self.assertEqual(response.status_code, 200)
        body = response.body.model_dump(mode="json")
        self.assertEqual((body["request_id"], body["session_id"], body["scope_id"]),
                         ("request-discover", self.session.session_id, _SCOPE))
        expected = self.published
        self.assertEqual(body["packs"], [{
            "pack_id": expected["pack_id"], "version": expected["version"], "digest": expected["digest"],
            "status": "ACTIVE", "publication_effective_at": expected["effective_at"],
            "publication_sequence": expected["recorded_sequence"], "action_types": ["verify_publication"],
        }])

    def test_context_mismatch_and_wrong_command_stop_before_the_owner(self):
        prepared = self.prepared()
        owner = self.open_owner()
        context = self.context()
        cases = (
            (prepared, None, 403),
            (prepared, replace(context, operation="VERIFY"), 403),
            (prepared, replace(context, principal_id="operator"), 403),
            (prepared, replace(context, workspace_id="another-workspace"), 404),
            (prepared, replace(context, session_id="previous-session"), 404),
            (prepared, replace(context, scopes=frozenset({"OTHER"})), 404),
            (replace(prepared, catalog_command=None), context, 422),
            (replace(prepared, request=replace(prepared.request, operation="EXECUTE")), context, 400),
        )
        with patch.object(owner, "submit", wraps=owner.submit) as submit:
            for request, authorized, status in cases:
                with self.subTest(status=status, context=authorized):
                    response = dispatch_v2_discovery(request, authorized, owner=owner, timeout=10)
                    self.assertEqual(response.status_code, status)
                    self.assertNotIn("packs", response.body.model_dump())
            submit.assert_not_called()

    def test_owner_rejects_a_read_bound_to_another_session(self):
        prepared = self.prepared()
        old = replace(self.context(), session_id="previous-session")
        prepared = replace(prepared, request=replace(prepared.request, session_id=old.session_id))
        response = dispatch_v2_discovery(prepared, old, owner=self.open_owner(), timeout=10)
        self.assertEqual((response.status_code, response.body.error.code), (404, "REFERENCE_MISSING"))
        self.assertNotIn("packs", response.body.model_dump())

    def test_native_owner_unavailable_and_duplicate_are_typed(self):
        prepared = self.prepared()
        owner = self.open_owner()
        context = self.context()
        self.assertEqual(dispatch_v2_discovery(prepared, context, owner=owner, timeout=10).status_code, 200)
        duplicate = dispatch_v2_discovery(prepared, context, owner=owner, timeout=10)
        self.assertEqual((duplicate.status_code, duplicate.body.error.code), (409, "VERSION_CONFLICT"))
        owner.shutdown()
        unavailable = dispatch_v2_discovery(prepared, context, owner=owner, timeout=10)
        self.assertEqual((unavailable.status_code, unavailable.body.error.code), (503, "OWNER_UNAVAILABLE"))
