"""Serve scoped v2 reads from the existing owner of a local demo workspace."""
import asyncio
from contextlib import asynccontextmanager
from html import escape
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from proofgate_packs.catalog import CatalogCoordinator

from .api import _transport_is_local
from .api_auth import DemoCredentials
from .api_protocol import ApiError
from .api_v2_contract import (
    IMPACT_ROUTE, MOUNTED_READ_ROUTES, PREFIX_V2, dispatch_v2_read, prepare_v2_request, v2_openapi_contract,
)
from .api_v2_responses import project_v2_transport_error, v2_error
from .coordinator import Lifecycle


def _mounted_openapi():
    document = v2_openapi_contract()
    paths = {PREFIX_V2 + route.path: document["paths"][PREFIX_V2 + route.path] for route in MOUNTED_READ_ROUTES}
    for entry in paths.values():
        operation = entry["get"]
        operation.pop("x-cookie-status")
        operation.update(security=[{"LocalCapability": []}], **{
            "x-http-mounted": True, "x-implementation-status": "mounted", "x-owner-integration": "native-read-dispatch",
        })
        operation["responses"]["200"]["description"] = "Scoped read from the native Relate owner."
    impact = paths[PREFIX_V2 + IMPACT_ROUTE.path]["get"]["responses"]["200"]
    impact["content"]["text/html"] = {"schema": {"type": "string"}}
    schemes = document["components"]["securitySchemes"]
    schemes.pop("DemoCookie")
    schemes["LocalCapability"]["description"] = "Ephemeral capability from the private local workspace."
    document["info"]["description"] = "Read-only v2 operations of the fictional local workspace."
    document["paths"] = paths
    document["x-http-mounted"] = True
    return document


def _json_response(projection):
    return JSONResponse(projection.body.model_dump(mode="json"), status_code=projection.status_code)


def _impact_board(body):
    """Render the admitted wire projection without deriving impact in the view."""
    def items(values):
        return "<ul>" + "".join(f"<li>{escape(value)}</li>" for value in values) + "</ul>" if values else "<p>None recorded.</p>"

    paths = []
    for path in body.affected_paths:
        steps = [f"{edge.source_label} {edge.source_id} {edge.relation} {edge.target_label} {edge.target_id}"
                 for edge in path.edges]
        paths.append(f"<h3>{escape(path.action_id)}</h3>{items(steps)}")
    return HTMLResponse(
        '<!doctype html><html lang="en"><meta charset="utf-8"><title>Publication impact</title>'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><main><h1>Publication impact</h1>'
        f'<p>{escape(body.change_id)} · {escape(body.scope_id)} · Cut {body.knowledge_cutoff_sequence}</p>'
        f'<h2>Changed source</h2><p>{escape(body.target_path.source_version_id)}</p>'
        f'<p>Coverage {body.coverage}</p><h2>Affected actions</h2>{items(body.affected_ids)}'
        f'<h2>Verified independent actions</h2>{items(body.independent_ids)}'
        f'<h2>Uncertain actions</h2>{items(body.uncertain_ids)}<h2>Limitations</h2>{items(body.limitations)}'
        f'<h2>Corroborated dependency paths</h2>{"".join(paths) or items(())}'
        '<h2>Revalidation</h2><p>Operational revalidation pending.</p>'
        '<p>Reused and recomputed checks will be shown after an admitted batch.</p></main></html>',
        headers={"Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"},
    )


def create_catalog_app(settings, session, scope, port, *, additional_read_scopes=(), inspection=None):
    host = f"127.0.0.1:{port}"
    origin = f"http://{host}"
    scopes = frozenset((scope, *additional_read_scopes))

    @asynccontextmanager
    async def lifespan(app):
        owner = await asyncio.to_thread(CatalogCoordinator.start, settings)
        permissions = frozenset(route.operation for route in MOUNTED_READ_ROUTES)
        credentials = DemoCredentials(settings.config.data_dir, {"reviewer": permissions},
                                      scopes, frozenset(), origin)
        try:
            active = owner.session
            if (owner.state is not Lifecycle.READY or (active.workspace_id, active.session_id)
                    != (session.workspace_id, session.session_id)):
                raise RuntimeError("The activated catalog session could not be reopened")
            credentials.rotate(active.session_id, active.workspace_id)
            app.state.owner, app.state.credentials = owner, credentials
            yield
        finally:
            try:
                credentials.close()
            finally:
                await asyncio.to_thread(owner.shutdown)

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, redirect_slashes=False)
    app.openapi = _mounted_openapi

    @app.middleware("http")
    async def local_only(request, call_next):
        request_id = request.state.request_id = uuid4().hex
        if _transport_is_local(request, host, origin):
            response = await call_next(request)
        else:
            response = _json_response(v2_error(request_id, 403))
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Request-ID"] = request_id
        return response

    def handler_for(route):
        async def read(request: Request):
            request_id = request.state.request_id
            try:
                prepared = await prepare_v2_request(request, route, credentials=app.state.credentials,
                                                    host=host, origin=origin, transport_request_id=request_id)
                result = await asyncio.to_thread(dispatch_v2_read, prepared, prepared.owner_context(),
                                                 route=route, owner=app.state.owner, timeout=10)
            except ApiError as error:
                result = project_v2_transport_error(request_id, error)
            except TimeoutError:
                result = v2_error(request_id, 503)
            if route is IMPACT_ROUTE:
                response = (_impact_board(result.body) if result.status_code == 200
                            and request.headers.get("accept") == "text/html" else _json_response(result))
                response.headers["Vary"] = "Accept"
                return response
            return _json_response(result)

        return read

    if inspection is not None:
        @app.get("/", include_in_schema=False)
        async def inspection_page():
            return inspection

    for route in MOUNTED_READ_ROUTES:
        app.get(PREFIX_V2 + route.path)(handler_for(route))

    return app
