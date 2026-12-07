"""Unregistered REST v2 request and offline OpenAPI contract.

The local documentation command imports this module without mounting routes.
Owner authorization and execution belong to separate runtime boundaries.
"""

from dataclasses import dataclass
import json
import re
from typing import Annotated

from pydantic import Field, JsonValue, ValidationError
from pydantic.json_schema import models_json_schema
from starlette.requests import ClientDisconnect

from proofgate_evidence.integrity import EvidenceError, reject_sensitive
from proofgate_packs.catalog import CatalogCoordinator, DiscoverPacks, ReadPackDecision, ReadPublicationImpact, VerifyPackAction
from proofgate_proposals.pack_intake import ProposePackAction

from .api import BODY_LIMIT, _IDENTIFIER, _body, _invalid, _key, _resource, _transport_is_local
from .api_auth import COOKIE, one_header
from .api_protocol import ApiError, ApiRequest, TrustedContext
from .api_schemas import (
    Digest, Identifier, PositiveInteger, RouteSpec, StrictBody, UtcTimestamp, openapi_body,
)
from .api_v2_responses import (
    CATALOG_CURSOR_PATTERN, CATALOG_PAGE_LIMIT, SUCCESS, CatalogPageRequest,
    V2ActionTypesPage, V2ErrorEnvelope, V2OwnerReply, V2Projection, V2ReceiptResult, _public_request_id,
    catalog_page_position, project_catalog_page, project_v2_owner_failure, v2_error,
)
from .commands import CommandEnvelope, CommandResult, ResultStatus


PREFIX_V2 = "/v2"
_READER = frozenset({"operator", "agent", "approver_a", "approver_b", "reviewer", "publisher"})
_OPERATOR = frozenset({"operator"})
_SUGGESTER = _OPERATOR | {"agent"}
_REFERENCE = "#/components/schemas/{model}"


class V2Command(StrictBody):
    request_id: Identifier
    scope_id: Identifier


class V2Proposal(V2Command):
    pack_id: Identifier
    action_type: Identifier
    payload: Annotated[dict[Identifier, JsonValue], Field(min_length=1, max_length=128)]


class V2ActionTarget(V2Command):
    expected_revision: PositiveInteger
    expected_payload_hash: Digest


class V2Revalidation(V2Command):
    expected_report_id: Digest
    expected_report_sha256: Digest
    expected_effective_at: UtcTimestamp
    expected_knowledge_cutoff: PositiveInteger
    expected_universe_digest: Digest


_ERRORS = {
    "400": "Invalid request.",
    "401": "Capability required.",
    "403": "Capability or origin denied.",
    "404": "Resource unavailable in this scope.",
    "409": "Revision, cutoff or idempotency conflict.",
    "413": "Request body too large.",
    "422": "Request violates the typed contract.",
    "503": "Owner integration or result unavailable.",
}
DISCOVERY_ROUTE = RouteSpec("GET", "/action-types", "DISCOVER_PACKS", _READER)
DECISION_ROUTE = RouteSpec("GET", "/actions/{id}/decision", "READ_DECISION", _READER)
IMPACT_ROUTE = RouteSpec("GET", "/changes/{id}/impact", "READ_IMPACT", _READER)
REVALIDATE_ROUTE = RouteSpec("POST", "/changes/{id}/revalidate", "REVALIDATE_IMPACT", _OPERATOR, V2Revalidation)
MOUNTED_READ_ROUTES = (DISCOVERY_ROUTE, DECISION_ROUTE, IMPACT_ROUTE)
RECEIPT_ROUTE = RouteSpec("GET", "/actions/{id}/receipt", "READ_RECEIPT", _READER)
ROUTES_V2 = (
    DISCOVERY_ROUTE,
    RouteSpec("POST", "/actions", "PROPOSE", _SUGGESTER, V2Proposal),
    RouteSpec("POST", "/actions/{id}/verify", "VERIFY", _SUGGESTER, V2ActionTarget),
    DECISION_ROUTE,
    IMPACT_ROUTE,
    REVALIDATE_ROUTE,
    RouteSpec("POST", "/actions/{id}/execute", "EXECUTE", _OPERATOR, V2ActionTarget),
    RECEIPT_ROUTE,
)


@dataclass(frozen=True)
class PreparedV2Request:
    request: ApiRequest
    scope_id: str
    catalog_command: object | None
    catalog_page: CatalogPageRequest | None = None

    def owner_context(self):
        """Derive the sole candidate owner scope from the admitted transport context."""
        work = self.request
        return TrustedContext(work.workspace_id, work.session_id, work.alias, frozenset({self.scope_id}), work.operation)


def _is_configured_loopback(host, origin):
    name, separator, port = host.partition(":")
    return (name == "127.0.0.1" and separator and port.isascii() and port.isdecimal()
            and 1 <= len(port) <= 5 and 1 <= int(port) <= 65_535 and origin == f"http://{host}")


def _scope_query(request, *, allow_page):
    items = request.query_params.multi_items()
    fields = dict(items)
    allowed = {"scope_id", "page_size", "cursor"} if allow_page else {"scope_id"}
    if len(items) != len(fields) or "scope_id" not in fields or fields.keys() - allowed:
        _invalid()
    try:
        scope = _IDENTIFIER.validate_python(fields["scope_id"])
        size = fields.get("page_size")
        cursor = fields.get("cursor")
        if size is None and cursor is None:
            return scope, None
        if size is None or not re.fullmatch(r"[1-9][0-9]{0,2}", size):
            _invalid()
        return scope, CatalogPageRequest(page_size=int(size), cursor=cursor)
    except ValidationError:
        _invalid()


async def _require_empty_get(request):
    length = one_header(request.headers, "content-length")
    if length not in (None, "0") or one_header(request.headers, "transfer-encoding") is not None:
        _invalid()
    try:
        async for chunk in request.stream():
            if chunk:
                _invalid()
    except ClientDisconnect as error:
        raise ApiError(400, "INVALID_REQUEST", "La solicitud no se recibió completa.") from error


def _command(operation, identifier, payload, scope, *, key=None):
    if operation == "DISCOVER_PACKS":
        return DiscoverPacks(scope)
    if operation == "READ_DECISION":
        return ReadPackDecision(identifier, scope)
    if operation == "READ_IMPACT":
        return ReadPublicationImpact(identifier, scope)
    if operation == "PROPOSE":
        try:
            raw = json.dumps(payload.payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                             allow_nan=False).encode()
        except (UnicodeError, ValueError) as error:
            raise ApiError(422, "INVALID_COMMAND", "El payload debe ser JSON válido.") from error
        return ProposePackAction(payload.pack_id, scope, payload.action_type, raw)
    if operation == "VERIFY":
        return VerifyPackAction(identifier, payload.expected_revision, payload.expected_payload_hash, scope)
    if operation == "REVALIDATE_IMPACT":
        from proofgate_revalidation.publication_batch import PublicationRevalidation

        return PublicationRevalidation(identifier, scope, key, payload.expected_report_id,
                                       payload.expected_report_sha256, payload.expected_effective_at,
                                       payload.expected_knowledge_cutoff, payload.expected_universe_digest)
    return None


async def prepare_v2_request(request, route, *, credentials, host, origin, transport_request_id):
    """Validate local transport and credentials before preparing owner work."""
    if route not in ROUTES_V2 or request.method != route.method:
        _invalid()
    if not _is_configured_loopback(host, origin) or not _transport_is_local(request, host, origin):
        raise ApiError(403, "ORIGIN_DENIED", "La API v2 solo admite el origen local configurado.")
    principal = credentials.resolve(request)
    if (route.operation not in principal.permissions
            or (route is REVALIDATE_ROUTE and principal.alias not in route.roles)):
        raise ApiError(403, "UNAUTHORIZED", "La capacidad local no incluye esta operación.")
    resource = _resource(request)
    if ("{id}" in route.path) != (resource is not None):
        _invalid()
    page = None
    if route.method == "POST":
        if request.query_params.multi_items():
            _invalid()
        payload = await _body(request, route)
        scope, request_id = payload.scope_id, payload.request_id
    else:
        scope, page = _scope_query(request, allow_page=route.operation == DISCOVERY_ROUTE.operation)
        request_id, payload = transport_request_id, None
    if scope not in principal.scopes:
        raise ApiError(404, "REFERENCE_MISSING", "La sesión o el recurso solicitado no está disponible.")
    if route.method == "GET":
        await _require_empty_get(request)
    key = _key(request) if route.operation in {"EXECUTE", "REVALIDATE_IMPACT"} else None
    work = ApiRequest(route.operation, principal.alias, principal.scopes, resource, payload,
                      principal.session_id, request_id, key, principal.workspace_id)
    return PreparedV2Request(work, scope, _command(route.operation, resource, payload, scope, key=key), page)


def dispatch_v2_discovery(
    prepared: PreparedV2Request, authorized: TrustedContext, *, owner: CatalogCoordinator, timeout: float,
) -> V2Projection:
    """Keep catalog-only callers bound to the discovery route."""
    return dispatch_v2_read(prepared, authorized, route=DISCOVERY_ROUTE, owner=owner, timeout=timeout)


def dispatch_v2_read(prepared, authorized, *, route, owner, timeout):
    """Dispatch an admitted read to the existing owner, with no mutation routes."""
    if type(prepared) is not PreparedV2Request or type(prepared.request) is not ApiRequest:
        return v2_error(None, 400)
    work = prepared.request
    request_id = _public_request_id(work.request_id)
    if request_id is None or route not in MOUNTED_READ_ROUTES or work.operation != route.operation:
        return v2_error(request_id, 400)
    try:
        for value in (work.workspace_id, work.session_id, prepared.scope_id):
            _IDENTIFIER.validate_python(value)
        if route is not DISCOVERY_ROUTE:
            _IDENTIFIER.validate_python(work.resource)
    except ValidationError:
        return v2_error(request_id, 422)

    if (type(authorized) is not TrustedContext or type(work.alias) is not str
            or work.alias not in route.roles
            or (authorized.principal_id, authorized.operation) != (work.alias, work.operation)):
        return v2_error(request_id, 403)
    selected_scope = frozenset({prepared.scope_id})
    if (type(work.scopes) is not frozenset or prepared.scope_id not in work.scopes
            or type(authorized.scopes) is not frozenset or authorized.scopes != selected_scope
            or (authorized.workspace_id, authorized.session_id) != (work.workspace_id, work.session_id)):
        return v2_error(request_id, 404)

    command = prepared.catalog_command
    expected = _command(work.operation, work.resource, None, prepared.scope_id)
    if (type(command) is not type(expected) or command != expected
            or any(value is not None for value in (work.payload, work.key))
            or (route is DISCOVERY_ROUTE and work.resource is not None)
            or (route is not DISCOVERY_ROUTE and prepared.catalog_page is not None)):
        return v2_error(request_id, 422)
    if prepared.catalog_page is not None:
        try:
            catalog_page_position(prepared.catalog_page, authorized)
        except ApiError as error:
            return v2_error(request_id, error.status)
        except ValidationError:
            return v2_error(request_id, 422)
    if not isinstance(owner, CatalogCoordinator):
        return v2_error(request_id, 503)
    envelope = CommandEnvelope(request_id, authorized.session_id, command)
    result = owner.submit(envelope, authorized).result(timeout=timeout)
    return project_v2_response(prepared, V2OwnerReply(authorized, command, result))


def _may_commit(route):
    return route.method == "POST" and route.operation in SUCCESS


def project_v2_response(prepared, reply=None):
    """Project a bound owner result. This function does not dispatch any work."""
    request_id = None
    confirmed_reply = False
    may_commit = False
    try:
        if type(prepared) is not PreparedV2Request or type(prepared.request) is not ApiRequest:
            return v2_error(request_id, 400)
        work = prepared.request
        request_id = _IDENTIFIER.validate_python(work.request_id)
        for value in (work.workspace_id, work.session_id, work.alias, prepared.scope_id):
            _IDENTIFIER.validate_python(value)
        route = next((route for route in ROUTES_V2 if route.operation == work.operation), None)
        if route is None:
            return v2_error(request_id, 400)
        if type(work.scopes) is not frozenset or prepared.scope_id not in work.scopes:
            return v2_error(request_id, 404)
        if work.alias not in route.roles:
            return v2_error(request_id, 403)
        if (("{id}" in route.path) != (work.resource is not None)
                or (route.model is None and work.payload is not None)
                or (route.model is not None and (type(work.payload) is not route.model
                    or (work.payload.scope_id, work.payload.request_id) != (prepared.scope_id, request_id)))):
            return v2_error(request_id, 422)
        if work.resource is not None:
            _IDENTIFIER.validate_python(work.resource)
        if prepared.catalog_page is not None and work.operation != DISCOVERY_ROUTE.operation:
            return v2_error(request_id, 422)
        if work.operation not in SUCCESS:
            return v2_error(request_id, 503, unavailable_operation=True)

        may_commit = _may_commit(route)
        context = prepared.owner_context()
        command = _command(work.operation, work.resource, work.payload, prepared.scope_id)
        if (type(prepared.catalog_command) is not type(command)
                or prepared.catalog_command != command or type(reply) is not V2OwnerReply):
            return v2_error(request_id, 503)
        if (type(reply.context) is not TrustedContext or reply.context != context
                or type(reply.command) is not type(command) or reply.command != command):
            return v2_error(request_id, 404)
        result = reply.result
        if (type(result) is not CommandResult or result.request_id != request_id
                or type(result.status) is not ResultStatus):
            return v2_error(request_id, 503)
        if result.status is not ResultStatus.SUCCEEDED:
            return project_v2_owner_failure(request_id, result, may_commit=may_commit)
        confirmed_reply = True
        if result.code is not None:
            return v2_error(request_id, 503, unknown=may_commit)
        status, _, projector = SUCCESS[work.operation]
        correlation = {"request_id": request_id, "session_id": context.session_id, "scope_id": prepared.scope_id}
        if prepared.catalog_page is None:
            body = projector(result.value, command, correlation, context)
        else:
            body = project_catalog_page(result.value, command, correlation, context, prepared.catalog_page)
        reject_sensitive(body.model_dump_json().encode("utf-8"))
        return V2Projection(status, body)
    except ApiError as error:
        return v2_error(request_id, error.status if error.status in (404, 409, 422) else 503)
    except ValidationError:
        return v2_error(request_id, 503 if confirmed_reply else 422, unknown=confirmed_reply and may_commit)
    except (EvidenceError, AttributeError, KeyError, TypeError, ValueError):
        return v2_error(request_id, 503, unknown=confirmed_reply and may_commit)


def _parameters(route):
    values = [
        {"name": "X-ProofGate-Session", "in": "header", "required": True, "schema": {"type": "string"}},
    ]
    if "{id}" in route.path:
        values.append({"name": "id", "in": "path", "required": True, "schema": _IDENTIFIER.json_schema()})
    if route.method == "GET":
        values.append({"name": "scope_id", "in": "query", "required": True,
                       "description": "Scope; supply exactly once.",
                       "schema": _IDENTIFIER.json_schema()})
    if route is DISCOVERY_ROUTE:
        values.extend((
            {"name": "page_size", "in": "query", "required": False,
             "description": "Opt in to pages; keep the same size on continuation.",
             "schema": {"type": "integer", "minimum": 1, "maximum": CATALOG_PAGE_LIMIT}},
            {"name": "cursor", "in": "query", "required": False,
             "description": "Return the issued next_cursor with page_size. A changed catalog returns 409.",
             "schema": {"type": "string", "maxLength": 149, "pattern": CATALOG_CURSOR_PATTERN}},
        ))
    if route.method != "GET":
        values.append({"name": "X-CSRF-Token", "in": "header", "required": False,
                       "description": "Required for cookie-based mutations.", "schema": {"type": "string"}})
    if route.operation in {"EXECUTE", "REVALIDATE_IMPACT"}:
        values.append({"name": "Idempotency-Key", "in": "header", "required": True,
                       "description": "Visible ASCII characters only (0x21–0x7E).",
                       "schema": {"type": "string", "minLength": 1, "maxLength": 128}})
    return values


def _error_variant(projection):
    body = projection.body
    return {"properties": {
        "error": {"properties": {"code": {"const": body.error.code}}},
        "disposition": {"const": body.disposition},
        "recovery": {"type": "null"} if body.recovery is None else {"const": body.recovery},
    }}


def _error_response_schema(status, route):
    """Constrain the common envelope to the variants this projection emits."""
    variants = _error_variant(v2_error(None, status))
    if status == 503:
        unavailable_operation = route.operation not in SUCCESS
        may_commit = _may_commit(route)
        if may_commit or unavailable_operation:
            other = v2_error(None, status, unknown=may_commit, unavailable_operation=unavailable_operation)
            variants = {"oneOf": [variants, _error_variant(other)]}
    return {"allOf": [
        {"$ref": _REFERENCE.format(model=V2ErrorEnvelope.__name__)},
        {"required": ["recovery"], **variants},
    ]}


def v2_openapi_contract():
    """Describe native projections and closed operations without mounting routes."""
    models = ({route.model for route in ROUTES_V2 if route.model}
              | {entry[1] for entry in SUCCESS.values()} | {V2ErrorEnvelope, V2ActionTypesPage, V2ReceiptResult})
    models = sorted(models, key=lambda model: model.__name__)
    _, definitions = models_json_schema([(model, "validation") for model in models], ref_template=_REFERENCE)
    paths = {}
    for route in ROUTES_V2:
        owner_integration = "projection-only" if route.operation in SUCCESS else "unavailable"
        if route in MOUNTED_READ_ROUTES:
            owner_integration = "private-read-dispatch"
        operation = {
            "operationId": f"v2_{route.operation.lower()}",
            "parameters": _parameters(route),
            "security": [{"LocalCapability": []}, {"DemoCookie": []}],
            "x-cookie-status": "v1-path-only-in-current-server",
            "x-http-mounted": False,
            "x-implementation-status": "preintegration",
            "x-owner-integration": owner_integration,
            "x-owner-operation": route.operation,
            "responses": {
                status: {
                    "description": description,
                    "content": {"application/json": {
                        "schema": _error_response_schema(int(status), route),
                    }},
                }
                for status, description in _ERRORS.items()
            },
        }
        if route.operation in SUCCESS:
            status, model, _ = SUCCESS[route.operation]
            schema = {"$ref": _REFERENCE.format(model=model.__name__)}
            if route is DISCOVERY_ROUTE:
                schema = {"oneOf": [schema, {"$ref": _REFERENCE.format(model=V2ActionTypesPage.__name__)}]}
            operation["responses"][str(status)] = {
                "description": "Projection of a confirmed v2 owner result; route unmounted.",
                "content": {"application/json": {"schema": schema}},
            }
        if route is RECEIPT_ROUTE:
            operation["x-private-projection-schema"] = {"$ref": _REFERENCE.format(model=V2ReceiptResult.__name__)}
        if route.method == "GET":
            operation["description"] = "Send no request body. Content-Length may be omitted or 0."
        if route.model:
            operation["requestBody"] = openapi_body(route)
            operation["requestBody"]["description"] = "UTF-8 JSON. Query parameters are disallowed."
            operation["x-body-max-bytes"] = BODY_LIMIT
        paths.setdefault(PREFIX_V2 + route.path, {})[route.method.lower()] = operation
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "ProofGate v2 HTTP contract",
            "version": "2.0.0",
            "description": ("Offline preintegration document. All v2 HTTP operations are unmounted. "
                            "Success schemas describe owner projections."),
        },
        "x-http-mounted": False,
        "paths": paths,
        "components": {
            "schemas": definitions["$defs"],
            "securitySchemes": {
                "LocalCapability": {"type": "http", "scheme": "bearer",
                                    "description": "Capability scheme described for the unmounted contract."},
                "DemoCookie": {"type": "apiKey", "in": "cookie", "name": COOKIE,
                               "description": "Documented cookie alternative. Current server scope is v1 only."},
            },
        },
    }
