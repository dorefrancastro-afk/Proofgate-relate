"""Exercise the unmounted transport preparation, without a write dispatcher."""

import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from starlette.requests import Request

from proofgate.api_auth import DemoCredentials
from proofgate.api_protocol import ApiError
from proofgate.api_v2_contract import REVALIDATE_ROUTE, prepare_v2_request, project_v2_response, v2_openapi_contract
from proofgate_revalidation.publication_batch import PublicationRevalidation


HOST = "127.0.0.1:48261"
ORIGIN = "http://" + HOST
SESSION = "fixture-session"
SCOPE = "OPERACIONES"


class RevalidationTransportTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.creds = DemoCredentials(root, {"operator": frozenset({"REVALIDATE_IMPACT"}),
                                           "reviewer": frozenset({"REVALIDATE_IMPACT"}),
                                           "publisher": frozenset({"READ_IMPACT"})},
                                     frozenset({SCOPE}), frozenset(), ORIGIN)
        self.creds.rotate(SESSION, "a" * 32)
        self.addCleanup(self.creds.close)
        self.tokens = json.loads(self.creds.path.read_bytes())["capabilities"]
        self.payload = {"scope_id": SCOPE, "request_id": "request-001", "expected_report_id": "1" * 64,
                        "expected_report_sha256": "2" * 64, "expected_effective_at": "2026-11-22T12:00:00Z",
                        "expected_knowledge_cutoff": 8, "expected_universe_digest": "3" * 64}

    def prepare(self, *, alias="operator", session=SESSION, host=HOST, payload=None, key="batch-key", query=b""):
        data = json.dumps(self.payload if payload is None else payload).encode()
        headers = [(b"host", host.encode()), (b"content-type", b"application/json"),
                   (b"x-proofgate-session", session.encode())]
        if alias is not None:
            headers.append((b"authorization", ("Bearer " + self.tokens[alias]).encode()))
        if key is not None:
            headers.append((b"idempotency-key", key.encode()))

        async def receive():
            return {"type": "http.request", "body": data, "more_body": False}

        request = Request({"type": "http", "method": "POST", "path": "/v2/changes/change-1/revalidate",
                           "path_params": {"id": "change-1"}, "headers": headers,
                           "client": ("127.0.0.1", 30000), "query_string": query}, receive=receive)
        return asyncio.run(prepare_v2_request(
            request, REVALIDATE_ROUTE, credentials=self.creds, host=HOST, origin=ORIGIN,
            transport_request_id="transport-1",
        ))

    def test_complete_transport_produces_only_a_typed_unregistered_owner_command(self):
        prepared = self.prepare()
        self.assertEqual(prepared.catalog_command, PublicationRevalidation(
            "change-1", SCOPE, "batch-key", "1" * 64, "2" * 64, "2026-11-22T12:00:00Z", 8, "3" * 64,
        ))
        self.assertEqual(prepared.owner_context().session_id, SESSION)
        self.assertEqual(prepared.owner_context().operation, "REVALIDATE_IMPACT")
        self.assertEqual(project_v2_response(prepared).status_code, 503)
        operation = v2_openapi_contract()["paths"]["/v2/changes/{id}/revalidate"]["post"]
        self.assertFalse(operation["x-http-mounted"])
        self.assertTrue(any(item["name"] == "Idempotency-Key" and item["required"]
                            for item in operation["parameters"]))
        self.assertNotIn("200", operation["responses"])

    def test_transport_rejects_capability_context_cut_shape_and_operation_identity(self):
        for status, options in (
            (401, {"alias": None}),
            (403, {"alias": "reviewer"}),
            (403, {"alias": "publisher"}),
            (403, {"host": "other.invalid"}),
            (404, {"session": "previous-session"}),
            (404, {"payload": self.payload | {"scope_id": "SERVICIOS"}}),
            (422, {"query": b"scope_id=OPERACIONES"}),
            (422, {"key": None}),
            (422, {"key": "contains whitespace"}),
            (422, {"payload": self.payload | {"expected_knowledge_cutoff": 0}}),
            (422, {"payload": self.payload | {"expected_report_sha256": "unbound"}}),
            (422, {"payload": {k: v for k, v in self.payload.items() if k != "expected_effective_at"}}),
        ):
            with self.subTest(options=options):
                with self.assertRaises(ApiError) as error:
                    self.prepare(**options)
                self.assertEqual(error.exception.status, status)
