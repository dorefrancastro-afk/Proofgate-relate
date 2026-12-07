"""Check ordinary GET contracts in memory, without a server or owner."""

import asyncio
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import AsyncMock, Mock

from starlette.requests import Request

from proofgate.api_protocol import ApiError
from proofgate.api_v2_contract import DISCOVERY_ROUTE, ROUTES_V2, prepare_v2_request
from proofgate.api_v2_responses import project_v2_transport_error
from proofgate_packs.catalog import DiscoverPacks


_HOST = "127.0.0.1:48261"
_ORIGIN = f"http://{_HOST}"
_SCOPE = "DOCUMENTS"


class BodylessReadsTests(TestCase):
    def prepare(self, route=DISCOVERY_ROUTE, *, headers=(), body=b"", scope=_SCOPE, disconnected=False, suffix=b""):
        message = {"type": "http.request", "body": body, "more_body": False}
        receive = AsyncMock(return_value={"type": "http.disconnect"} if disconnected else message)
        principal = SimpleNamespace(
            permissions=frozenset({route.operation}), alias="reviewer", scopes=frozenset({_SCOPE}),
            session_id="fixture-session", workspace_id="fixture-workspace",
        )
        credentials = Mock()
        credentials.resolve.return_value = principal
        path = route.path.replace("{id}", "fixture-resource")
        path_params = {"id": "fixture-resource"} if "{id}" in route.path else {}
        request = Request({
            "type": "http", "method": "GET", "path": path, "path_params": path_params,
            "headers": [(b"host", _HOST.encode()), *headers],
            "client": ("127.0.0.1", 55555), "query_string": f"scope_id={scope}".encode() + suffix,
        }, receive=receive)
        return asyncio.run(prepare_v2_request(request, route, credentials=credentials, host=_HOST, origin=_ORIGIN,
                                              transport_request_id="fixture-read"))

    def test_bodyless_reads_keep_the_requested_scope_and_no_payload(self):
        for headers in ((), ((b"content-length", b"0"),)):
            with self.subTest(explicit_length=bool(headers)):
                prepared = self.prepare(headers=headers)
                self.assertEqual(prepared.scope_id, _SCOPE)
                self.assertIsNone(prepared.request.payload)
                self.assertEqual(prepared.catalog_command, DiscoverPacks(_SCOPE))

    def test_discovery_page_is_separate_from_the_owner_command(self):
        prepared = self.prepare(suffix=b"&page_size=100")
        self.assertEqual(prepared.catalog_page.page_size, 100)
        self.assertIsNone(prepared.catalog_page.cursor)
        self.assertEqual(prepared.catalog_command, DiscoverPacks(_SCOPE))
        self.assertIsNone(prepared.request.payload)

    def test_invalid_query_fields_are_rejected_before_dispatch(self):
        for suffix in (
            b"&page_size=0", b"&page_size=101", b"&page_size=01", b"&page_size=1.0",
            b"&page_size=2&page_size=2", b"&scope_id=DOCUMENTS",
            b"&cursor=invalid", b"&page_size=1&cursor=invalid",
            b"&page_size=1&other=argument",
        ):
            with self.subTest(suffix=suffix), self.assertRaises(ApiError) as error:
                self.prepare(suffix=suffix)
            self.assertEqual((error.exception.status, error.exception.code), (422, "INVALID_COMMAND"))
        for route in ROUTES_V2:
            if route.method == "GET" and route is not DISCOVERY_ROUTE:
                with self.subTest(route=route.path), self.assertRaises(ApiError):
                    self.prepare(route, suffix=b"&page_size=1")

    def test_each_get_route_rejects_ordinary_content(self):
        for route in ROUTES_V2:
            if route.method != "GET":
                continue
            with self.subTest(route=route.operation):
                with self.assertRaises(ApiError) as failure:
                    self.prepare(route, headers=((b"content-length", b"1"),), body=b"x")
                projection = project_v2_transport_error("fixture-read", failure.exception)
                self.assertEqual((projection.status_code, projection.body.error.code), (422, "INVALID_COMMAND"))

    def test_preparation_checks_the_receive_stream_when_no_length_is_declared(self):
        with self.assertRaises(ApiError) as failure:
            self.prepare(body=b"x")
        self.assertEqual((failure.exception.status, failure.exception.code), (422, "INVALID_COMMAND"))

    def test_disconnected_get_is_rejected_before_owner_work_is_prepared(self):
        with self.assertRaises(ApiError) as failure:
            self.prepare(disconnected=True)
        projection = project_v2_transport_error("fixture-read", failure.exception)
        self.assertEqual((projection.status_code, projection.body.error.code), (400, "INVALID_REQUEST"))

    def test_out_of_scope_remains_an_opaque_reference_rejection(self):
        with self.assertRaises(ApiError) as failure:
            self.prepare(scope="OTHER")
        self.assertEqual((failure.exception.status, failure.exception.code), (404, "REFERENCE_MISSING"))
