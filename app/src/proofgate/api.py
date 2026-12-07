"""Entrypoint for the single-process ProofGate demo API on IPv4 loopback."""

import argparse
import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import datetime
import json
import logging
from math import isfinite
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import TypeAdapter, ValidationError

from proofgate.commands import ResultStatus, utc_now
from proofgate.replay_runtime import replay_directory
from proofgate.replay_seed import load_fixture
from proofgate_evaluation import EvaluationResult
from proofgate_execution import ExecutionOutcome

from .api_auth import COOKIE, CSRF_HEADER, SESSION_HEADER, DemoCredentials, one_header
from .api_owner import NativeOwner
from .local_server import serve_local
from .api_present import decision_envelope
from .api_protocol import ApiError, ApiRequest, ApiSettings
from .api_responses import response_schemas, responses_for
from .api_schemas import (
    Identifier, Page, RouteSpec, StrictBody, ROUTES, openapi_body, openapi_schemas, parse_body,
)
from .api_v2_responses import CatalogPageRequest


LOG = logging.getLogger(__name__)
PREFIX = "/api/v1"
BODY_LIMIT = 64 * 1024
_PAGE_OPERATIONS = {"LIST_ACTIONS", "LIST_CHANGES"}
_CREATED = {"PROPOSE", "REPLACE", "PUBLISH_SOURCE", "APPROVE", "RESET_SCENARIO"}
_UNAVAILABLE = {"AGENT_RUNS_UNAVAILABLE", "EXPORTS_UNAVAILABLE"}
_IDENTIFIER = TypeAdapter(Identifier)
_RECOVERY = ("Consulta la acción y repite el mismo POST con igual sesión, principal, acción, "
             "revisión, hash e Idempotency-Key. El dueño comprobará el registro durable.")


class DemoIdentity(StrictBody):
    alias: Identifier


_IDENTITY = RouteSpec("POST", "/demo/identity", "DEMO_IDENTITY", frozenset(), DemoIdentity)


def _reject(status, code, message):
    raise ApiError(status, code, message)


def _invalid():
    _reject(422, "INVALID_COMMAND", "La solicitud no cumple el esquema de la ruta.")


def _error(request_id, error, **fields):
    return JSONResponse({"request_id": request_id, "error": {
        "code": error.code, "message": error.message,
    }, **fields}, status_code=error.status)


def _json_object(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate JSON keys")
    return data


def _json_constant(_value):
    raise ValueError("Non-finite JSON number")


def _body_headers(headers):
    length = one_header(headers, "content-length")
    if length is not None:
        if not length.isascii() or not length.isdecimal():
            _invalid()
        if len(length) > 10 or int(length) > BODY_LIMIT:
            _reject(413, "BODY_TOO_LARGE", "El cuerpo excede 64 KiB.")
    mime = one_header(headers, "content-type")
    if mime is None or mime.partition(";")[0].strip().lower() != "application/json":
        _invalid()


async def _body(request, spec):
    _body_headers(request.headers)
    raw = bytearray()
    async for part in request.stream():
        if len(raw) + len(part) > BODY_LIMIT:
            _reject(413, "BODY_TOO_LARGE", "El cuerpo excede 64 KiB.")
        raw.extend(part)
    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=_json_object,
                             parse_constant=_json_constant)
        return parse_body(spec, decoded)
    except (ValueError, RecursionError):
        _invalid()


def _page_number(value):
    if len(value) > 19 or not value.isascii() or not value.isdecimal():
        _invalid()
    return int(value)


def _query(request, paginated=False, *, allow_cursor=False):
    items = request.query_params.multi_items()
    if not paginated:
        if items:
            _invalid()
        return None
    values = {}
    allowed = {"page", "page_size", "cursor"} if allow_cursor else {"page", "page_size"}
    for name, value in items:
        if name not in allowed or name in values:
            _invalid()
        values[name] = value if name == "cursor" else _page_number(value)
    try:
        if allow_cursor and "page_size" in values and "page" not in values:
            return CatalogPageRequest.model_validate(values)
        return Page.model_validate(values)
    except ValidationError:
        _invalid()


def _resource(request):
    raw = request.path_params.get("id")
    if raw is None:
        return None
    try:
        return _IDENTIFIER.validate_python(raw)
    except ValidationError:
        _invalid()


def _key(request):
    value = one_header(request.headers, "idempotency-key")
    if value is None or not 1 <= len(value) <= 128 or any(not 33 <= ord(char) <= 126 for char in value):
        _invalid()
    return value


def _execution(result, request_id):
    if result.effect_outcome == "UNKNOWN":
        return _uncertain(request_id, result.error or "EXECUTION_UNKNOWN")
    receipt = asdict(result.receipt) if result.receipt is not None else None
    payload = {
        "effect_outcome": result.effect_outcome,
        "action_state": result.action_state,
        "decision": decision_envelope(result.decision) if result.decision is not None else None,
        "receipt": receipt, "recorded_sequence": receipt["recorded_sequence"] if receipt else None,
        "error": result.error,
    }
    return JSONResponse(payload, status_code=201 if result.effect_outcome == "CREATED" else 200)


def _uncertain(request_id, code):
    return _error(request_id, ApiError(503, code, "El resultado durable de la ejecución está pendiente de comprobar."),
                  effect_outcome="UNKNOWN", action_state=None, decision=None, receipt=None,
                  recorded_sequence=None, recovery=_RECOVERY)


def _rejected(code):
    if code == "UNAUTHORIZED":
        return ApiError(403, code, "La identidad local carece de permiso vigente para esta operación.")
    if code in {"REFERENCE_MISSING", "SESSION_MISMATCH"}:
        return ApiError(404, "REFERENCE_MISSING", "La sesión o el recurso solicitado no está disponible.")
    if code in {"VERSION_CONFLICT", "CANCELLED", "TERMINAL_ACTION", "DUPLICATE_KEY_CONFLICT",
                "SCOPE_CONFLICT", "ALREADY_REVOKED", "STALE_EVENT_CUTOFF"}:
        return ApiError(409, code, "La operación es incompatible con el estado confirmado.")
    if code in {"NOT_READY", "QUEUE_FULL", "CLOCK_UNAVAILABLE", "IMPACT_UNAVAILABLE",
                "INTEGRITY_ERROR", "EXECUTION_LEDGER_INTEGRITY", "IMPACT_REPORT_INTEGRITY", "COVERAGE_UNAVAILABLE"}:
        return ApiError(503, code, "El resultado solicitado no está disponible en el almacén local.")
    return ApiError(422, code or "INVALID_COMMAND", "Los datos no cumplen las condiciones de la operación.")


def _failed(command, request):
    if command.status is ResultStatus.REJECTED:
        error = _rejected(command.code)
    else:
        error = ApiError(503, command.code or "STORAGE_UNAVAILABLE",
                         "El almacén no confirmó un resultado para la operación.")
    if request.operation == "EXECUTE" and error.status == 503:
        return _uncertain(request.request_id, error.code)
    return _error(request.request_id, error)


def _result(command, request):
    if command.status is not ResultStatus.SUCCEEDED:
        return _failed(command, request)
    operation = request.operation
    value = command.value
    if isinstance(value, ExecutionOutcome):
        return _execution(value, request.request_id)
    if operation in _UNAVAILABLE:
        return _error(request.request_id, ApiError(501, "NOT_IMPLEMENTED", "Esta integración aún no está disponible."))
    if operation == "EXPERIMENTS":
        return JSONResponse({"status": "not_measured"})
    if isinstance(value, EvaluationResult):
        return JSONResponse(decision_envelope(value))
    if operation == "CANCEL":
        value = value | {"action_state": value["state"]}
    created = bool(value.get("previous_action_id")) if operation == "REPLACE" else operation in _CREATED
    return JSONResponse(value, status_code=201 if created else 200)


def _route(spec):
    async def endpoint(request: Request):
        principal = request.app.state.credentials.resolve(request)
        if spec.operation not in principal.permissions:
            _reject(403, "UNAUTHORIZED", "La capacidad local no incluye esta operación.")
        payload = _query(request, spec.operation in _PAGE_OPERATIONS, allow_cursor=spec.operation == "LIST_CHANGES")
        resource = _resource(request)
        if spec.method == "POST" and spec.operation not in _UNAVAILABLE:
            payload = await _body(request, spec)
        key = _key(request) if spec.operation == "EXECUTE" else None
        work = ApiRequest(spec.operation, principal.alias, principal.scopes, resource, payload,
                          principal.session_id, request.state.request_id, key, principal.workspace_id)
        request.state.owner_operation = spec.operation
        try:
            native = await asyncio.to_thread(request.app.state.owner.dispatch, work)
        except ApiError as error:
            if spec.operation == "EXECUTE" and error.status == 503:
                return _uncertain(work.request_id, error.code)
            raise
        return _result(native, work)

    return endpoint


def _permit_map():
    return {role: frozenset(spec.operation for spec in ROUTES if role in spec.roles)
            for role in set().union(*(spec.roles for spec in ROUTES))}


def _parameters(spec):
    parameters = [{"name": "X-ProofGate-Session", "in": "header", "required": True,
                   "schema": {"type": "string"}}]
    if "{id}" in spec.path:
        parameters.append({"name": "id", "in": "path", "required": True, "schema": _IDENTIFIER.json_schema()})
    if spec.operation == "EXECUTE":
        parameters.append({"name": "Idempotency-Key", "in": "header", "required": True,
                           "schema": {"type": "string", "minLength": 1, "maxLength": 128}})
    if spec.operation in _PAGE_OPERATIONS:
        parameters.extend({"name": name, "in": "query", "required": False, "schema": fields}
                          for name, fields in Page.model_json_schema()["properties"].items())
    if spec.operation == "LIST_CHANGES":
        parameters.append({
            "name": "cursor", "in": "query", "required": False,
            "description": "Use page_size without page for a cursor read. Send the returned next_cursor for the same cut.",
            "schema": CatalogPageRequest.model_json_schema()["properties"]["cursor"],
        })
    return parameters


def _attach_openapi(app):
    generated = app.openapi

    def openapi():
        document = generated()
        components = document.setdefault("components", {})
        schemas = openapi_schemas() | response_schemas() | {"DemoIdentity": DemoIdentity.model_json_schema()}
        components.setdefault("schemas", {}).update(schemas)
        components["securitySchemes"] = {
            "LocalCapability": {"type": "http", "scheme": "bearer"},
            "DemoControl": {"type": "http", "scheme": "bearer", "description": "Control local del selector"},
            "DemoCookie": {"type": "apiKey", "in": "cookie", "name": COOKIE},
        }
        return document

    app.openapi = openapi


def _runtime_lifespan(data_dir, origin, clock, request_timeout, agent_scopes, store_factory):
    @asynccontextmanager
    async def lifespan(app):
        bundle = load_fixture()
        scopes = frozenset(row["scope_id"] for row in bundle.base["scope_registries"])
        grants = scopes if agent_scopes is None else frozenset(agent_scopes)
        if not grants <= scopes:
            raise ValueError("Agent scopes must belong to the fictional fixture")
        settings = ApiSettings(bundle, bundle.anchors, dict(bundle.authority_sources), clock,
                               {"max_nodes": 2000, "max_edges": 6000}, scopes)
        with replay_directory(data_dir, create=True) as runtime:
            credentials = DemoCredentials(runtime, _permit_map(), scopes, grants, origin)
            options = {} if store_factory is None else {"store_factory": store_factory}
            owner = NativeOwner(runtime, settings, credentials, request_timeout, **options)
            await asyncio.to_thread(owner.open)
            app.state.owner, app.state.credentials = owner, credentials
            try:
                yield
            finally:
                try:
                    await asyncio.to_thread(owner.close)
                finally:
                    credentials.close()

    return lifespan


def _transport_is_local(request, host, origin):
    return (request.headers.getlist("host") == [host]
            and request.headers.getlist("origin") in ([], [origin])
            and request.client is not None
            and request.client.host == "127.0.0.1")


def _transport(host, origin):
    async def local_transport(request, call_next):
        request_id = request.state.request_id = uuid4().hex
        try:
            if not _transport_is_local(request, host, origin):
                _reject(403, "ORIGIN_DENIED", "La API solo admite el origen local configurado.")
            response = await call_next(request)
        except ApiError as error:
            response = _error(request_id, error)
        except Exception as error:
            LOG.warning("request id=%s failed type=%s", request_id, type(error).__name__)
            if getattr(request.state, "owner_operation", None) == "EXECUTE":
                response = _uncertain(request_id, "API_UNAVAILABLE")
            else:
                response = _error(request_id, ApiError(
                    503, "API_UNAVAILABLE", "La API local no confirmó un resultado.",
                ))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Request-ID"] = request_id
        return response

    return local_transport


def _register_demo_routes(app):
    @app.get("/health", include_in_schema=False)
    @app.get(f"{PREFIX}/health")
    async def health():
        ready = app.state.owner.ready
        return JSONResponse({"status": "ready" if ready else "unavailable"}, status_code=200 if ready else 503)

    @app.get(f"{PREFIX}/demo/session", openapi_extra={"parameters": _parameters(_IDENTITY),
                                                       "security": [{"LocalCapability": []}, {"DemoCookie": []}]})
    async def demo_session(request: Request):
        _query(request)
        return app.state.credentials.resolve(request).describe()

    @app.post(f"{PREFIX}/demo/identity", openapi_extra={"parameters": _parameters(_IDENTITY) + [
        {"name": "X-CSRF-Token", "in": "header", "required": True, "schema": {"type": "string"}}],
        "requestBody": openapi_body(_IDENTITY), "security": [{"DemoControl": []}]})
    async def demo_identity(request: Request):
        _query(request)
        identity = await _body(request, _IDENTITY)
        token, payload = app.state.credentials.select(request, identity.alias)
        response = JSONResponse(payload)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", path=PREFIX)
        return response


def _register_routes(app):
    for spec in ROUTES:
        extra = {"parameters": _parameters(spec), "security": [{"LocalCapability": []}, {"DemoCookie": []}]}
        if spec.method == "POST" and spec.operation not in _UNAVAILABLE:
            extra["requestBody"] = openapi_body(spec)
            extra["x-body-max-bytes"] = BODY_LIMIT
            extra["parameters"].append({"name": "X-CSRF-Token", "in": "header", "required": False,
                                        "description": "Obligatorio con cookie de demo en una mutación.",
                                        "schema": {"type": "string"}})
        status = 201 if spec.operation in _CREATED | {"EXECUTE"} else 200
        if spec.operation in _UNAVAILABLE:
            status = 501
        app.add_api_route(PREFIX + spec.path, _route(spec), methods=[spec.method],
                          operation_id=f"{spec.operation.lower()}_{spec.method.lower()}",
                          status_code=status, responses=responses_for(spec), openapi_extra=extra)


def create_app(data_dir: Path, port: int, *, clock=utc_now, request_timeout=10.0, agent_scopes=None,
               store_factory=None):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("The loopback port must be between 1 and 65535")
    if not isfinite(request_timeout) or not 0 < request_timeout <= 60:
        raise ValueError("The owner wait must be between 0 and 60 seconds")
    host = f"127.0.0.1:{port}"
    origin = f"http://{host}"
    lifespan = _runtime_lifespan(data_dir, origin, clock, request_timeout, agent_scopes, store_factory)
    app = FastAPI(title="ProofGate API local", version="1.0", lifespan=lifespan,
                  docs_url=None, redoc_url=None, redirect_slashes=False)
    app.middleware("http")(_transport(host, origin))
    _register_demo_routes(app)
    _register_routes(app)
    _attach_openapi(app)
    return app

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--fixture-clock", action="store_true",
                        help="Freeze the server clock at the PG-03 demo's t1 on a dedicated fictional store.")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    clock = utc_now
    if args.fixture_clock:
        fixture_time = datetime.fromisoformat(load_fixture().base["clock"]["t1"])
        clock = lambda: fixture_time
    serve_local(args.port, lambda: create_app(args.data_dir, args.port, clock=clock))


if __name__ == "__main__":
    main()
