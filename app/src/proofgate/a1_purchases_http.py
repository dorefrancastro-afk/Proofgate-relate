"""Serve the Taller Norte Decision Center on the local A1 listener."""

from pathlib import Path
from threading import Lock
from typing import Literal
from typing import Annotated

from fastapi import FastAPI, HTTPException, Path as PathParam, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from .api import _transport_is_local
from .commands import CommandRejected
from .replay_runtime import ReplayFailure


_ASSETS = Path(__file__).resolve().parents[2] / "web"
_FILES = ("styles.css", "explorer.css", "explorer.js")
Identity = Annotated[str, PathParam(pattern=r"^[0-9a-f]{32}$")]
Version = Annotated[str, Query(min_length=1, max_length=160)]
EventIdentity = Annotated[str, PathParam(pattern=r"^[0-9a-f]{32,64}$")]


class StartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SourceChange(StartRequest):
    source_version_id: Annotated[str, Field(min_length=1, max_length=160)]


class CertificateReplacement(StartRequest):
    scope: Literal["individual", "shared"] = "individual"


def _call(operation, *args):
    try:
        return operation(*args)
    except ReplayFailure as error:
        status = {"FROZEN_SESSION": 403, "SOURCE_UNAVAILABLE": 404,
                  "UNSUPPORTED_FIXTURE_CHANGE": 422}.get(error.code, 409)
        raise HTTPException(status, error.code) from error
    except (BlockingIOError, TimeoutError) as error:
        raise HTTPException(503, "RELATE_BUSY") from error
    except FileNotFoundError as error:
        raise HTTPException(404, "SESSION_UNAVAILABLE") from error
    except CommandRejected as error:
        raise HTTPException(404 if error.code == "REFERENCE_MISSING" else 409, error.code) from error


def create_app(room, port):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    hosts = (f"127.0.0.1:{port}", f"localhost:{port}")
    lease = Lock()

    def call(operation, *args):
        # The inspection adapter takes an exclusive file lease even for reads.
        # Serialize one server's requests so overlapping browser reads can finish.
        with lease:
            return _call(operation, *args)

    @app.middleware("http")
    async def loopback(request: Request, call_next):
        if not any(_transport_is_local(request, host, f"http://{host}") for host in hosts):
            return JSONResponse({"detail": "LOOPBACK_REQUIRED"}, status_code=403)
        if request.method == "POST" and request.headers.get("content-type", "").split(";")[0] != "application/json":
            return JSONResponse({"detail": "JSON_REQUIRED"}, status_code=415)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        )
        return response

    @app.get("/")
    def board():
        return FileResponse(_ASSETS / "explorer.html")

    @app.get("/assets/{name}")
    def asset(name: str):
        if name not in _FILES:
            raise HTTPException(404)
        return FileResponse(_ASSETS / name)

    @app.post("/api/sessions", status_code=201)
    def start(body: StartRequest):
        return call(room.start)

    @app.get("/api/sessions/{session_id}")
    def state(session_id: Identity):
        return call(room.state, session_id)

    @app.get("/api/sessions/{session_id}/impact")
    def impact(session_id: Identity, source_version_id: Version, active: bool = False):
        return call(room.impact, session_id, source_version_id, active)

    @app.get("/api/sessions/{session_id}/events/{event_id}")
    def event(session_id: Identity, event_id: EventIdentity):
        return call(room.event, session_id, event_id)

    @app.get("/api/sessions/{session_id}/comparison")
    def comparison(session_id: Identity):
        return call(room.comparison, session_id)

    @app.post("/api/sessions/{session_id}/change")
    def change(session_id: Identity, body: SourceChange):
        return call(room.change, session_id, body.source_version_id)

    @app.post("/api/sessions/{session_id}/replace-certificate")
    def replace_certificate(session_id: Identity, body: CertificateReplacement):
        return call(room.replace_certificate, session_id, body.scope)

    @app.get("/api/sessions/{session_id}/orders/{action_id}")
    def order(session_id: Identity, action_id: Identity):
        return call(room.order, session_id, action_id)

    return app
