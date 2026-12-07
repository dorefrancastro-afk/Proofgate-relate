"""Serve private PG-20 evidence on the inherited loopback API."""

import argparse
import asyncio
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Request, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, StringConstraints, ValidationError

from proofgate.api import BODY_LIMIT, PREFIX, _body, _parameters, _query, _resource
from proofgate.api_protocol import ApiError
from proofgate.api_responses import ApiFailure
from proofgate.api_schemas import ROUTES, Digest, Identifier, openapi_body
from proofgate.local_server import serve_local
from proofgate.webapp import _fixture_clock, create_app as create_web_app, utc_now
from proofgate_evidence.bundle import ExportService
from proofgate_evidence.integrity import EvidenceError
from proofgate_evidence.maintenance import maintenance_lifespan


_FORMAT = "proofgate.evidence.v1"
_PATH = f"{PREFIX}/exports"
_RECORD_PATH = _PATH + "/{id}"
_ZIP = "application/zip"
_ROLES = frozenset({"reviewer", "operator"})
_CREATE, _READ = (route for route in ROUTES if route.operation == "EXPORTS_UNAVAILABLE")
_PLACEHOLDERS = {
    (_PATH, frozenset({"POST"}), "exports_unavailable_post"),
    (_RECORD_PATH, frozenset({"GET"}), "exports_unavailable_get"),
}
_SECURITY = [{"LocalCapability": []}, {"DemoCookie": []}]
_CSRF = {"name": "X-CSRF-Token", "in": "header", "required": False,
         "description": "Required with an authenticated browser cookie.", "schema": {"type": "string"}}
_DOWNLOAD = {"name": "download", "in": "query", "required": False,
             "description": "Return the verified local archive instead of metadata.",
             "schema": {"type": "string", "enum": ["1"]}}


class ExportMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    export_id: Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9_-]{1,128}$")]
    session_id: Identifier
    decision_id: Identifier
    status: Literal["complete"]
    format: Literal["proofgate.evidence.v1"]
    manifest_sha256: Digest
    download_url: str


def _principal(request):
    principal = request.app.state.credentials.resolve(request)
    if principal.alias not in _ROLES or "EXPORT" not in principal.permissions:
        raise ApiError(403, "UNAUTHORIZED", "The local identity cannot export evidence.")
    return principal


def _metadata(record, session, *, export_id=None, decision_id=None):
    public = record.public()
    resource = public.get("export_id")
    try:
        metadata = ExportMetadata.model_validate(public | {"download_url": f"{_PATH}/{resource}?download=1"})
    except ValidationError:
        raise ApiError(503, "EXPORT_INTEGRITY", "The export metadata could not be verified.") from None
    expected = {"export_id": export_id, "decision_id": decision_id, "session_id": session}
    if any(value is not None and getattr(metadata, key) != value for key, value in expected.items()):
        raise ApiError(503, "EXPORT_INTEGRITY", "The export metadata could not be verified.")
    return metadata


def _download_requested(request):
    values = request.query_params.multi_items()
    if values == []:
        return False
    if values == [("download", "1")]:
        return True
    raise ApiError(422, "INVALID_COMMAND", "Only download=1 is supported.")


def _read_export(state, principal, export_id, download):
    record = state.exports.get(state.owner, principal.session_id, principal.alias, principal.scopes, export_id)
    metadata = _metadata(record, principal.session_id, export_id=export_id)
    if not download:
        return metadata
    archive = state.exports.download(record)
    name = f"proofgate-evidence-{metadata.export_id}.zip"
    return Response(archive, media_type=_ZIP, headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def _create_endpoint(request: Request):
    principal = _principal(request)
    _query(request)
    payload = await _body(request, _CREATE)
    state = request.app.state
    try:
        record = await asyncio.to_thread(
            state.exports.create, state.owner, principal.session_id, principal.alias, principal.scopes, payload.decision_id,
        )
    except EvidenceError as error:
        raise ApiError(error.status, error.code, "The private evidence export could not be completed.") from None
    return _metadata(record, principal.session_id, decision_id=payload.decision_id)


async def _read_endpoint(request: Request):
    principal = _principal(request)
    export_id = _resource(request)
    download = _download_requested(request)
    try:
        return await asyncio.to_thread(_read_export, request.app.state, principal, export_id, download)
    except EvidenceError as error:
        raise ApiError(error.status, error.code, "The private evidence export could not be read.") from None


def _replace_routes(app):
    placeholders = []
    signatures = set()
    for route in app.router.routes:
        if isinstance(route, APIRoute):
            if route.path in {_PATH, _RECORD_PATH}:
                placeholders.append(route)
                signatures.add((route.path, frozenset(route.methods), route.operation_id))
    if signatures != _PLACEHOLDERS or len(placeholders) != len(_PLACEHOLDERS):
        raise RuntimeError("The expected sealed export placeholders are unavailable")
    for route in placeholders:
        app.router.routes.remove(route)
    app.openapi_schema = None

    failures = {
        401: {"model": ApiFailure, "description": "Local capability is required."},
        403: {"model": ApiFailure, "description": "Origin, CSRF, role, scope or current authority denied."},
        404: {"model": ApiFailure, "description": "The session, decision or export is unavailable."},
        422: {"model": ApiFailure, "description": "The request or export is invalid."},
        503: {"model": ApiFailure, "description": "The owner or verified export is unavailable."},
    }
    create_failures = failures | {413: {"model": ApiFailure, "description": "The request body is too large."}}
    app.add_api_route(_PATH, _create_endpoint, methods=["POST"], operation_id="create_export",
                      status_code=201, response_model=ExportMetadata, responses=create_failures,
                      openapi_extra={"parameters": _parameters(_CREATE) + [_CSRF], "security": _SECURITY,
                                     "requestBody": openapi_body(_CREATE), "x-body-max-bytes": BODY_LIMIT})
    responses = failures | {200: {"content": {_ZIP: {"schema": {"type": "string", "format": "binary"}}}}}
    app.add_api_route(_RECORD_PATH, _read_endpoint, methods=["GET"], operation_id="read_export",
                      response_model=ExportMetadata, responses=responses,
                      openapi_extra={"parameters": _parameters(_READ) + [_DOWNLOAD], "security": _SECURITY})


def _export_lifespan(data_dir, native):
    @asynccontextmanager
    async def lifespan(app):
        async with native(app):
            app.state.exports = ExportService(data_dir)
            yield

    return lifespan


def create_app(data_dir: Path, port: int, *, clock=None, **options):
    clock = _fixture_clock() if clock is None else clock
    app = create_web_app(data_dir, port, clock=clock, **options)
    native = maintenance_lifespan(data_dir, f"http://127.0.0.1:{port}", clock, **options)
    app.router.lifespan_context = _export_lifespan(data_dir, native)
    _replace_routes(app)
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--fixture-clock", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args()
    clock = None if args.fixture_clock else utc_now
    serve_local(args.port, lambda: create_app(args.data_dir, args.port, clock=clock))


if __name__ == "__main__":
    main()
