"""Check the offline REST v2 document through the existing local CLI dispatcher."""

import json
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest

from fastapi.openapi.models import OpenAPI
from pydantic import ValidationError

from proofgate.api import BODY_LIMIT, create_app
from proofgate.api_protocol import ApiError, ApiRequest
from proofgate.api_v2_contract import (
    PREFIX_V2, ROUTES_V2, PreparedV2Request, V2ActionTarget, project_v2_response, v2_openapi_contract,
)
from proofgate.api_v2_responses import (
    SUCCESS, CatalogPageRequest, V2ActionTypes, V2ErrorEnvelope, V2OwnerReply, project_v2_transport_error,
)
from proofgate.commands import CommandResult, RequestHandle, ResultStatus
from proofgate_packs.catalog import DiscoverPacks, VerifyPackAction


def schema_references(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "$ref":
                yield child
            else:
                yield from schema_references(child)
    elif isinstance(value, list):
        for child in value:
            yield from schema_references(child)


def error_variants(schema):
    base, variants = schema["allOf"]
    assert base == {"$ref": "#/components/schemas/V2ErrorEnvelope"}
    assert variants["required"] == ["recovery"]
    shapes = variants["oneOf"] if "oneOf" in variants else [variants]
    results = set()
    for shape in shapes:
        props = shape["properties"]
        recovery = props["recovery"]
        assert "const" in recovery or recovery == {"type": "null"}
        results.add((props["error"]["properties"]["code"]["const"], props["disposition"]["const"],
                     recovery.get("const")))
    assert len(results) == len(shapes)
    return results


class OfflineOpenApiTests(unittest.TestCase):
    def cli(self, *args, seed="39"):
        return subprocess.run(
            [sys.executable, "-B", "-m", "proofgate", "openapi-v2", *args],
            env={**os.environ, "PYTHONHASHSEED": seed},
            timeout=15, capture_output=True, check=False,
        )

    def test_canonical_contract_is_self_contained_with_explicit_unmounted_operations(self):
        doc = v2_openapi_contract()
        self.assertIn("openapi", doc)
        self.assertEqual(doc["openapi"], "3.1.0")
        self.assertTrue(doc["info"]["title"] and doc["info"]["version"])
        self.assertNotIn("servers", doc)
        self.assertEqual(doc["x-http-mounted"], False)
        doc_model = OpenAPI.model_validate(doc)
        self.assertEqual(doc_model.openapi, doc["openapi"])
        self.assertEqual(set(doc_model.paths), set(doc["paths"]))

        by_path = {(path, verb.upper()): operation for path, verbs in doc["paths"].items()
                   for verb, operation in verbs.items()}
        self.assertEqual(set(by_path), {(PREFIX_V2 + route.path, route.method) for route in ROUTES_V2})
        self.assertEqual(len(by_path), 8)
        self.assertEqual(len({item["operationId"] for item in by_path.values()}), 8)
        schemas = doc["components"]["schemas"]
        refs = tuple(schema_references(doc))
        self.assertTrue(refs)
        for ref in refs:
            self.assertTrue(ref.startswith("#/components/schemas/"), ref)
            self.assertIn(ref.rsplit("/", 1)[1], schemas)

        available_shapes = 0
        for route in ROUTES_V2:
            operation = by_path[PREFIX_V2 + route.path, route.method]
            self.assertIs(operation["x-http-mounted"], False)
            self.assertEqual(operation["x-owner-operation"], route.operation)
            self.assertEqual(operation["x-cookie-status"], "v1-path-only-in-current-server")
            self.assertNotIn("servers", operation)
            self.assertEqual({name for requirements in operation["security"] for name in requirements},
                             set(doc["components"]["securitySchemes"]))
            path_parameters = {parameter["name"]: parameter["required"] for parameter in operation["parameters"]
                               if parameter["in"] == "path"}
            self.assertEqual(path_parameters, {"id": True} if "{id}" in route.path else {})
            self.assertIn("503", operation["responses"])
            success_codes = {code for code in operation["responses"] if code.startswith("2")}
            if route.operation in SUCCESS:
                available_shapes += 1
                integration = "private-read-dispatch" if route.operation in {"DISCOVER_PACKS", "READ_DECISION", "READ_IMPACT"} else "projection-only"
                self.assertEqual(operation["x-owner-integration"], integration)
                self.assertEqual(success_codes, {str(SUCCESS[route.operation][0])})
            else:
                self.assertEqual(operation["x-owner-integration"], "unavailable")
                self.assertEqual(success_codes, set())
            if route.method == "GET":
                self.assertIn("Send no request body", operation["description"])
                self.assertNotIn("requestBody", operation)
            if route.model:
                self.assertEqual(operation["x-body-max-bytes"], BODY_LIMIT)
                self.assertIs(schemas[route.model.__name__]["additionalProperties"], False)
        self.assertEqual(available_shapes, 5)

    def test_cli_document_describes_private_receipt_without_advertising_success(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        receipt = doc["paths"]["/v2/actions/{id}/receipt"]["get"]
        self.assertFalse(receipt["x-http-mounted"])
        self.assertEqual(receipt["x-owner-integration"], "unavailable")
        reference = receipt["x-private-projection-schema"]["$ref"]
        body = doc["components"]["schemas"][reference.rsplit("/", 1)[1]]
        self.assertFalse(body["additionalProperties"])
        self.assertEqual(body["properties"]["commit_observed_at"]["type"], "null")
        self.assertEqual(body["properties"]["effect_outcome"]["const"], "EXISTING")
        self.assertNotIn("200", receipt["responses"])
        self.assertFalse(any(item["name"] == "Idempotency-Key" for item in receipt["parameters"]))

    def test_server_factory_keeps_the_private_v2_read_unmounted(self):
        with TemporaryDirectory(prefix="pg18-server-routes-") as temp:
            app = create_app(Path(temp) / "unused", 48261)
            paths = {route.path for route in app.routes}
            self.assertTrue(any(path.startswith("/api/v1/") for path in paths))
            self.assertFalse(any(path.startswith(f"{PREFIX_V2}/") for path in paths))
            self.assertFalse((Path(temp) / "unused").exists())

    def test_error_schema_constrains_each_status_and_requires_recovery(self):
        doc = v2_openapi_contract()
        expected_4xx = {
            "400": "INVALID_REQUEST", "401": "INVALID_CAPABILITY", "403": "UNAUTHORIZED",
            "404": "REFERENCE_MISSING", "409": "VERSION_CONFLICT", "413": "BODY_TOO_LARGE",
            "422": "INVALID_COMMAND",
        }
        for route in ROUTES_V2:
            responses = doc["paths"][PREFIX_V2 + route.path][route.method.lower()]["responses"]
            for status, code in expected_4xx.items():
                with self.subTest(operation=route.operation, status=status):
                    schema = responses[status]["content"]["application/json"]["schema"]
                    self.assertIn("allOf", schema)
                    self.assertEqual(error_variants(schema), {(code, "REJECTED", None)})
            expected_503 = {("OWNER_UNAVAILABLE", "UNAVAILABLE", None)}
            if route.operation in SUCCESS and route.method == "POST":
                expected_503.add(("OUTCOME_UNKNOWN", "UNKNOWN", "INSPECT_BEFORE_RETRY"))
            if route.operation not in SUCCESS:
                expected_503.add(("V2_OPERATION_UNAVAILABLE", "UNAVAILABLE", None))
            schema = responses["503"]["content"]["application/json"]["schema"]
            with self.subTest(operation=route.operation, status="503"):
                self.assertIn("allOf", schema)
                self.assertEqual(error_variants(schema), expected_503)

    def test_error_schemas_match_local_transport_and_owner_projections(self):
        doc = v2_openapi_contract()
        scope = "DOCUMENTS"
        discovery = "/v2/action-types"
        closed_read = "/v2/actions/{id}/receipt"

        def accepts(path, status, body, *, method="get"):
            try:
                envelope = V2ErrorEnvelope.model_validate(body)
            except ValidationError:
                return False
            responses = doc["paths"][path][method]["responses"]
            schema = responses[str(status)]["content"]["application/json"]["schema"]
            return "recovery" in body and (
                envelope.error.code, envelope.disposition, envelope.recovery,
            ) in error_variants(schema)

        for status in (400, 401, 403, 404, 409, 413, 422):
            response = project_v2_transport_error("local-request", ApiError(status, "PRIVATE", "Internal detail"))
            data = response.body.model_dump(mode="json")
            with self.subTest(transport_status=status):
                self.assertTrue(accepts(discovery, response.status_code, data))
                self.assertEqual(set(data), {"request_id", "error", "disposition", "recovery"})
                self.assertNotIn("Internal detail", json.dumps(data))
                self.assertFalse(accepts(discovery, status, data | {"recovery": "INSPECT_BEFORE_RETRY"}))
                other_status = 401 if status == 400 else 400
                self.assertFalse(accepts(discovery, other_status, data))

        request = ApiRequest("DISCOVER_PACKS", "operator", frozenset({scope}), None, None,
                             "document-session", "discover-document", workspace_id="c" * 32)
        command = DiscoverPacks(scope)
        prepared = PreparedV2Request(request, scope, command)
        unavailable = project_v2_response(prepared)
        data = unavailable.body.model_dump(mode="json")
        self.assertEqual(unavailable.status_code, 503)
        self.assertTrue(accepts(discovery, 503, data))
        self.assertTrue(accepts(closed_read, 503, data))
        self.assertFalse(accepts(discovery, 503, data | {"recovery": "INSPECT_BEFORE_RETRY"}))

        cases = {
            "timeout": RequestHandle(request.request_id).result(timeout=0),
            "unexpected_commit_code": CommandResult(request.request_id, ResultStatus.FAILED, code="COMMIT_UNKNOWN"),
            "contradictory_code": CommandResult(request.request_id, ResultStatus.SUCCEEDED, code="WAIT_TIMEOUT"),
            "malformed_catalog": CommandResult(request.request_id, ResultStatus.SUCCEEDED, value="not a catalog"),
        }
        for name, owner_result in cases.items():
            reply = V2OwnerReply(prepared.owner_context(), command, owner_result)
            outcome = project_v2_response(prepared, reply)
            with self.subTest(owner_result=name):
                self.assertEqual(outcome.status_code, 503)
                self.assertEqual(outcome.body, unavailable.body)
                self.assertTrue(accepts(discovery, 503, outcome.body.model_dump(mode="json")))

        verify = ApiRequest(
            "VERIFY", "operator", frozenset({scope}), "a" * 32,
            V2ActionTarget(request_id="verify-document", scope_id=scope, expected_revision=1,
                           expected_payload_hash="b" * 64),
            request.session_id, "verify-document", workspace_id=request.workspace_id,
        )
        verify_command = VerifyPackAction(verify.resource, 1, verify.payload.expected_payload_hash, scope)
        verify_prepared = PreparedV2Request(verify, scope, verify_command)
        uncertain_result = CommandResult(verify.request_id, ResultStatus.OUTCOME_UNKNOWN, code="COMMIT_UNKNOWN")
        uncertain_reply = V2OwnerReply(verify_prepared.owner_context(), verify_command, uncertain_result)
        outcome = project_v2_response(verify_prepared, uncertain_reply)
        data = outcome.body.model_dump(mode="json")
        self.assertEqual(outcome.status_code, 503)
        self.assertEqual((data["error"]["code"], data["disposition"], data["recovery"]),
                         ("OUTCOME_UNKNOWN", "UNKNOWN", "INSPECT_BEFORE_RETRY"))
        self.assertTrue(accepts("/v2/actions/{id}/verify", 503, data, method="post"))
        self.assertFalse(accepts(discovery, 503, data))
        self.assertFalse(accepts(closed_read, 503, data))
        self.assertFalse(accepts("/v2/actions/{id}/verify", 503, data | {"recovery": None}, method="post"))

        closed = ApiRequest("READ_RECEIPT", "operator", frozenset({scope}), "a" * 32, None,
                            request.session_id, "read-document", workspace_id=request.workspace_id)
        result = project_v2_response(PreparedV2Request(closed, scope, None))
        data = result.body.model_dump(mode="json")
        self.assertEqual(result.status_code, 503)
        self.assertTrue(accepts(closed_read, 503, data))
        self.assertFalse(accepts(discovery, 503, data))

        redacted = project_v2_transport_error("invalid request id", ApiError(400, "PRIVATE", "Internal detail"))
        data = redacted.body.model_dump(mode="json")
        self.assertIsNone(data["request_id"])
        self.assertTrue(accepts(discovery, 400, data))

    def test_discovery_requires_a_single_version_and_active_action_types(self):
        scope = "DOCUMENTS"
        request = ApiRequest("DISCOVER_PACKS", "reviewer", frozenset({scope}), None, None,
                             "sealed-session", "catalog-read", workspace_id="c" * 32)
        command = DiscoverPacks(scope)
        prepared = PreparedV2Request(request, scope, command)
        pack = {"scope_id": scope, "pack_id": "documents", "version": 1, "digest": "a" * 64,
                "effective_at": "2026-11-27T00:00:00Z", "recorded_sequence": 1,
                "status": "ACTIVE", "action_types": ("verify_publication",)}
        cases = (
            ((pack,), 200),
            ((pack | {"action_types": ()},), 200),
            ((pack | {"action_types": ("verify_publication", "verify_publication")},), 503),
            ((pack, pack | {"version": 2, "recorded_sequence": 2}), 503),
            ((pack | {"status": "REVIEW_REQUIRED"},), 503),
            ((pack | {"status": "SCHEDULED"},), 503),
            ((pack | {"status": "REVIEW_REQUIRED", "action_types": ()},), 200),
            ((pack | {"status": "SCHEDULED", "action_types": ()},), 200),
        )
        for rows, expected in cases:
            with self.subTest(rows=rows):
                result = CommandResult(request.request_id, ResultStatus.SUCCEEDED, value=rows)
                reply = V2OwnerReply(prepared.owner_context(), command, result)
                response = project_v2_response(prepared, reply)
                self.assertEqual(response.status_code, expected)
                if expected == 503:
                    self.assertEqual(response.body.error.code, "OWNER_UNAVAILABLE")
                    self.assertNotIn("packs", response.body.model_dump())

    def test_catalog_success_model_and_schema_restrict_action_types(self):
        schema = v2_openapi_contract()["components"]["schemas"]["V2PackEntry"]
        self.assertTrue(schema["properties"]["action_types"]["uniqueItems"])
        self.assertEqual(schema["if"]["properties"]["status"]["enum"], ["SCHEDULED", "REVIEW_REQUIRED"])
        self.assertIn("status", schema["if"]["required"])
        self.assertEqual(schema["then"]["properties"], {"action_types": {"maxItems": 0}})
        response = {"request_id": "query", "session_id": "session", "scope_id": "DOCUMENTS"}
        pack = {"pack_id": "documents", "version": 1, "digest": "a" * 64,
                "status": "ACTIVE", "publication_effective_at": "2026-11-27T00:00:00Z",
                "publication_sequence": 1, "action_types": ["verify_publication"]}
        V2ActionTypes.model_validate(response | {"packs": [pack]})
        for rows in (
            [pack, pack | {"version": 2}],
            [pack | {"status": "SCHEDULED"}],
            [pack | {"status": "REVIEW_REQUIRED"}],
            [pack | {"action_types": ["verify_publication", "verify_publication"]}],
        ):
            with self.subTest(rows=rows), self.assertRaises(ValidationError):
                V2ActionTypes.model_validate(response | {"packs": rows})

    def catalog_page(self, rows, *, page_size=100, cursor=None, session="session"):
        scope = "DOCUMENTS"
        work = ApiRequest("DISCOVER_PACKS", "reviewer", frozenset({scope}), None, None,
                          session, "catalog-read", workspace_id="c" * 32)
        command = DiscoverPacks(scope)
        page = CatalogPageRequest(page_size=page_size, cursor=cursor)
        prepared = PreparedV2Request(work, scope, command, page)
        result = CommandResult(work.request_id, ResultStatus.SUCCEEDED, value=rows)
        return project_v2_response(prepared, V2OwnerReply(prepared.owner_context(), command, result))

    @staticmethod
    def catalog_rows(count):
        return tuple({
            "scope_id": "DOCUMENTS", "pack_id": f"pack-{i:03}", "version": 1, "digest": "a" * 64,
            "effective_at": "2026-11-27T00:00:00Z", "recorded_sequence": i + 1,
            "status": "ACTIVE", "action_types": ("verify_publication",),
        } for i in range(count))

    def test_catalog_pages_keep_limits_and_check_every_native_row(self):
        for count in (0, 1, 100, 101):
            with self.subTest(count=count):
                rows = self.catalog_rows(count)
                first = self.catalog_page(rows[::-1])
                self.assertEqual(first.status_code, 200)
                self.assertEqual([pack.pack_id for pack in first.body.packs], [row["pack_id"] for row in rows[:100]])
                if count <= 100:
                    self.assertIsNone(first.body.next_cursor)
                else:
                    last = self.catalog_page(rows, cursor=first.body.next_cursor)
                    self.assertEqual((last.status_code, last.body.next_cursor), (200, None))
                    self.assertEqual([pack.pack_id for pack in last.body.packs], ["pack-100"])
        rows = self.catalog_rows(101)
        for last in (
            rows[0], rows[-1] | {"action_types": ("same", "same")},
            rows[-1] | {"action_types": ("sk-" + "x" * 32,)},
        ):
            with self.subTest(later_row=last):
                reply = self.catalog_page(rows[:-1] + (last,))
                self.assertEqual((reply.status_code, reply.body.error.code), (503, "OWNER_UNAVAILABLE"))

    def test_catalog_continuation_fails_closed_when_context_or_observation_changes(self):
        rows = self.catalog_rows(3)
        cursor = self.catalog_page(rows, page_size=1).body.next_cursor
        for changed in (rows[:-1], rows[:-1] + (rows[-1] | {"version": 2},),
                        rows[:-1] + (rows[-1] | {"status": "SCHEDULED", "action_types": ()},)):
            with self.subTest(changed=changed):
                reply = self.catalog_page(changed, page_size=1, cursor=cursor)
                self.assertEqual((reply.status_code, reply.body.error.code), (409, "VERSION_CONFLICT"))
        reply = self.catalog_page(rows, page_size=1, cursor=cursor, session="other-session")
        self.assertEqual((reply.status_code, reply.body.error.code), (404, "REFERENCE_MISSING"))
        self.assertNotIn("packs", reply.body.model_dump())

    def test_openapi_describes_the_legacy_and_paged_catalog_forms(self):
        document = v2_openapi_contract()
        discovery = document["paths"]["/v2/action-types"]["get"]
        query = {item["name"]: item for item in discovery["parameters"] if item["in"] == "query"}
        self.assertEqual(set(query), {"scope_id", "page_size", "cursor"})
        self.assertEqual(query["page_size"]["schema"]["maximum"], 100)
        success = discovery["responses"]["200"]["content"]["application/json"]["schema"]
        self.assertEqual(success["oneOf"], [
            {"$ref": "#/components/schemas/V2ActionTypes"}, {"$ref": "#/components/schemas/V2ActionTypesPage"},
        ])
        paged = document["components"]["schemas"]["V2ActionTypesPage"]
        self.assertIn("next_cursor", paged["required"])
        self.assertIs(paged["additionalProperties"], False)

    def test_cli_stdout_matches_the_contract_across_hash_seeds(self):
        first, second = self.cli(seed="102"), self.cli(seed="450")
        for execution in (first, second):
            self.assertEqual(execution.returncode, 0, execution.stderr.decode())
            self.assertEqual(execution.stderr, b"")
            self.assertEqual(json.loads(execution.stdout), v2_openapi_contract())
            self.assertTrue(execution.stdout.endswith(b"\n"))
        self.assertEqual(first.stdout, second.stdout)

    def test_emitter_has_no_output_file_option(self):
        with TemporaryDirectory(prefix="pg18-openapi-") as temporary:
            path = Path(temporary) / "contract.json"
            result = self.cli("--output", str(path))
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"unrecognized arguments", result.stderr)
            self.assertEqual(result.stdout, b"")
            self.assertFalse(path.exists())
