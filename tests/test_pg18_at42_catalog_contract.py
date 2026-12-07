"""Cross the AT42 client's wire contract with the real read-only catalog owner."""

import asyncio
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from hashlib import sha256
from http import HTTPStatus
from http.client import HTTPConnection, parse_headers
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
from shutil import copy2
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse

from proofgate.api_auth import DemoCredentials
from proofgate.api_protocol import ApiError, TrustedContext
from proofgate.api_v2_contract import DISCOVERY_ROUTE, dispatch_v2_discovery, prepare_v2_request
from proofgate.api_v2_responses import project_v2_transport_error
from proofgate.catalog_cli import _BOOTSTRAP_ACTOR, _authority
from proofgate.coordinator import CoordinatorConfig, Lifecycle
from proofgate_graph.versioned import VersionedStore
from proofgate_packs.catalog import CatalogCoordinator, CatalogSettings, DiscoverPacks
from proofgate_resolution import AuthorityAnchor
from scripts.at42_read import main
from test_pg33_discovery_inventory import FIXTURE, _REPORT, _REPORT_SHA, _STORE, _STORE_SHA


_HOST = "127.0.0.1:48261"
_ORIGIN = f"http://{_HOST}"
_REQUEST_ID = "fixture-catalog-query"
_SEAL = {
    _STORE: _STORE_SHA,
    f"reports/{_REPORT}": _REPORT_SHA,
    "active.json": "1f28a321aa1fb02540110ce3dc42e0b84382ea9a23b1d5ad938cd79d338016ff",
    ".proofgate-workspace.json": "5eb44f27e947e798f665b314991dab09900e227d05c9308cf50189c7327cf2cd",
    ".proofgate.lock": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


class _ReadOnlyFixtureStore(VersionedStore):
    @classmethod
    def _open(cls, path, *, read_only=True):
        return super()._open(path, read_only=True)


class _MemoryWire:
    def __init__(self, exchange):
        self.request = BytesIO()
        self.exchange = exchange

    def sendall(self, data):
        self.request.write(data)

    def makefile(self, mode):
        return BytesIO(self.exchange(self.request.getvalue()))

    def close(self):
        self.request.close()


class _CatalogWireTests(unittest.TestCase):
    def assert_seal(self, root, seal):
        for name, digest in seal.items():
            self.assertEqual(sha256((root / name).read_bytes()).hexdigest(), digest, name)

    def copy_sealed_store(self, source, seal):
        self.assert_seal(source, seal)
        self.private = Path(self.enterContext(TemporaryDirectory(prefix="pg18-at42-catalog-"))).resolve()
        store = self.private / "catalog"
        store.mkdir(mode=0o700)
        for name in seal:
            target = store / name
            target.parent.mkdir(mode=0o700, exist_ok=True)
            copy2(source / name, target)
        self.assert_seal(store, seal)
        for root in (source, store):
            self.addCleanup(self.assert_seal, root, seal)
        return store

    def open_catalog(self, store, report, observed_at):
        self.assertEqual(report["evidence_origin"], "fictional_fixture")
        self.scope = report["scope_id"]
        self.session = report["session_id"]
        operation = DISCOVERY_ROUTE.operation
        # The fixture's independently assigned authorization does not come from the request.
        self.authorized = TrustedContext(report["workspace_id"], self.session, "reviewer",
                                         frozenset({self.scope}), operation)
        bootstrap = _authority(_BOOTSTRAP_ACTOR, _BOOTSTRAP_ACTOR, None, "PUBLISH_SOURCE")
        anchors = (AuthorityAnchor(bootstrap.source_version_id, bootstrap.content_hash),)
        settings = CatalogSettings(CoordinatorConfig(store), lambda: observed_at, {}, anchors)
        self.owner = CatalogCoordinator.start(settings, store_factory=_ReadOnlyFixtureStore)
        self.addCleanup(self.owner.shutdown)
        self.assertEqual(self.owner.state, Lifecycle.READY, self.owner.startup_error)

        self.creds = DemoCredentials(self.private, {"reviewer": frozenset({operation})},
                                     self.authorized.scopes, frozenset(), _ORIGIN)
        self.creds.rotate(self.session, self.authorized.workspace_id)
        self.addCleanup(self.creds.close)
        self.capability = json.loads(self.creds.path.read_bytes())["capabilities"]["reviewer"]

    def exchange(self, wire_bytes):
        stream = BytesIO(wire_bytes)
        method, location, version = stream.readline().decode("ascii").strip().split()
        target = urlsplit(location)
        self.assertEqual((method, target.path, version), ("GET", "/v2/action-types", "HTTP/1.1"))
        headers = [(name.lower().encode("ascii"), value.encode("latin-1"))
                   for name, value in parse_headers(stream).raw_items()]
        async def receive():
            return {"type": "http.request", "body": stream.read(), "more_body": False}

        request = Request({
            "type": "http", "method": method, "path": target.path,
            "headers": headers, "client": ("127.0.0.1", 55555), "query_string": target.query.encode("ascii"),
        }, receive=receive)
        try:
            prepared = asyncio.run(prepare_v2_request(
                request, DISCOVERY_ROUTE, credentials=self.creds, host=_HOST, origin=_ORIGIN,
                transport_request_id=self.request_id,
            ))
        except ApiError as error:
            projection = project_v2_transport_error(self.request_id, error)
        else:
            projection = dispatch_v2_discovery(prepared, self.authorized, owner=self.owner, timeout=10)

        response = JSONResponse(projection.body.model_dump(mode="json"), status_code=projection.status_code)
        status = HTTPStatus(response.status_code)
        status_line = f"HTTP/1.1 {status.value} {status.phrase}\r\n".encode("ascii")
        headers = b"".join(name + b": " + value + b"\r\n" for name, value in response.raw_headers)
        return status_line + headers + b"\r\n" + response.body

    def run_client(self, session, scope, *options, request_id=_REQUEST_ID):
        self.request_id = request_id
        def connect(connection):
            self.assertEqual((connection.host, connection.port), ("127.0.0.1", 48261))
            connection.sock = _MemoryWire(self.exchange)

        with (patch.object(HTTPConnection, "connect", connect),
              patch.dict("os.environ", {"PROOFGATE_CAPABILITY": self.capability}),
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
            code = main(["--port", "48261", "--session", session, "--scope", scope, *options])
        self.assertNotIn(self.capability, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

@unittest.skipUnless(FIXTURE, "sealed documentary catalog fixture not provisioned")
class At42CatalogContractTests(_CatalogWireTests):
    def setUp(self):
        store = self.copy_sealed_store(Path(FIXTURE), _SEAL)
        report = json.loads((store / f"reports/{_REPORT}").read_bytes())
        self.activation = report["activation"]
        self.open_catalog(store, report, datetime.fromisoformat(self.activation["effective_at"]))

    def test_discovery_preserves_native_publication_over_the_byte_contract(self):
        with patch.object(self.owner, "submit", wraps=self.owner.submit) as submit:
            code, out, err = self.run_client(self.session, self.scope)
        submit.assert_called_once()
        command, context = submit.call_args.args
        self.assertEqual((command.request_id, command.session_id, command.payload, context),
                         (_REQUEST_ID, self.session, DiscoverPacks(self.scope), self.authorized))

        self.assertEqual((code, err), (0, ""))
        activation = self.activation
        self.assertEqual(json.loads(out), {
            "request_id": _REQUEST_ID, "session_id": self.session, "scope_id": self.scope,
            "packs": [{
                "pack_id": activation["pack_id"], "version": activation["version"],
                "digest": activation["digest"], "status": activation["status"],
                "publication_effective_at": activation["effective_at"],
                "publication_sequence": activation["recorded_sequence"], "action_types": activation["action_types"],
            }],
        })

    def test_wrong_session_or_scope_is_opaque_and_stops_before_the_owner(self):
        with patch.object(self.owner, "submit", wraps=self.owner.submit) as submit:
            for session, scope in (("previous-session", self.scope), (self.session, "OTHER")):
                with self.subTest(session=session, scope=scope):
                    code, out, err = self.run_client(session, scope)
                    self.assertEqual((code, out), (1, ""))
                    self.assertEqual(json.loads(err), {"status": 404, "code": "REFERENCE_MISSING",
                                                       "disposition": "REJECTED"})
            submit.assert_not_called()


_TWO_PACK_FIXTURE = os.environ.get("PROOFGATE_PG33_SEALED_TWO_PACK_CATALOG")
_TWO_PACK_SEAL = {
    "7393eedd05284a2bba2b84e4fdfcb902.rl": "bf2223859326a78bfc1cad73367ff283d81f78d18423f45e0b8690e40226a1e4",
    "active.json": "5eaf22404f9c4f22fc8548f2f9296d4ba4fac1bb61c8b43a85eb5481cf92d8c4",
    ".proofgate-workspace.json": "245cb50c2019ac3d54acde724efd5332e2cab47bebb59525cbabab4d772f6e0a",
    ".proofgate.lock": _SEAL[".proofgate.lock"],
}
_TWO_PACK_REPORT = {"native-demo.json": "4b2489145272eb91cb99f3e4b9861141a54dd3a8b2784d9c86bacd6c1ec41c4a"}


@unittest.skipUnless(_TWO_PACK_FIXTURE, "sealed two-pack catalog fixture not provisioned")
class At42CatalogPagesTests(_CatalogWireTests):
    def setUp(self):
        source = Path(_TWO_PACK_FIXTURE)
        store = self.copy_sealed_store(source / "catalog", _TWO_PACK_SEAL)
        records = source / "contents"
        self.assert_seal(records, _TWO_PACK_REPORT)
        self.addCleanup(self.assert_seal, records, _TWO_PACK_REPORT)
        self.report = json.loads((records / "native-demo.json").read_bytes())
        self.open_catalog(store, self.report, datetime.fromisoformat("2026-11-22T12:00:00Z"))

    def page(self, label, *options):
        code, output, error = self.run_client(self.session, self.scope, *options,
                                              request_id=f"{_REQUEST_ID}-{label}")
        self.assertEqual((code, error), (0, ""))
        return json.loads(output)

    def test_client_reads_each_page_from_the_same_authorized_native_owner(self):
        with patch.object(self.owner, "submit", wraps=self.owner.submit) as submit:
            legacy = self.page("initial")
            first = self.page("first", "--page-size", "1")
            last = self.page("second", "--page-size", "1", "--cursor", first["next_cursor"])
            _, digest, offset = first["next_cursor"].split(".")
            code, output, error = self.run_client(
                self.session, self.scope, "--page-size", "1", "--cursor", f"{'0' * 64}.{digest}.{offset}",
                request_id=f"{_REQUEST_ID}-foreign",
            )
            self.assertEqual((code, output, json.loads(error)["status"]), (1, "", 404))
        self.assertEqual(submit.call_count, 3)
        for call in submit.call_args_list:
            command, context = call.args
            self.assertEqual((command.payload, context), (DiscoverPacks(self.scope), self.authorized))
        self.assertNotIn("next_cursor", legacy)
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(first["packs"] + last["packs"], legacy["packs"])
        self.assertEqual(
            [(pack["pack_id"], pack["publication_sequence"]) for pack in legacy["packs"]],
            [("compras", 3), ("devops", 4)],
        )
