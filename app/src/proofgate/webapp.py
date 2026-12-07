"""Serve the fictional ProofGate interface and the sealed API on one loopback origin."""

import argparse
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from secrets import token_urlsafe
from threading import Lock

from fastapi import Request
from fastapi.responses import FileResponse, JSONResponse
from starlette.datastructures import Headers

from proofgate.api import PREFIX, _IDENTITY, _body, _query, create_app as create_api
from proofgate.api_auth import COOKIE, CSRF_HEADER, SESSION_HEADER, _matches, one_header
from proofgate.api_protocol import ApiError
from proofgate.commands import utc_now
from proofgate.local_server import serve_local
from proofgate.replay_seed import load_fixture


_BROWSER_PATH = PREFIX + "/browser"
_BROWSER_MARKER = "x-proofgate-browser"
_BROWSER_COOKIE = "proofgate_browser"
_ALIASES = frozenset({"reviewer", "operator", "publisher", "approver_a", "approver_b", "agent"})
_MAX_BROWSERS = 128
_ASSET_ROOT = Path(__file__).resolve().parents[2] / "web"
_ASSETS = {
    "/": ("index.html", "text/html"),
    "/assets/styles.css": ("styles.css", "text/css"),
    **{f"/assets/{name}.js": (f"{name}.js", "text/javascript")
       for name in ("ui", "api", "workflow", "presentation", "scenario")},
}
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
        "object-src 'none'; worker-src 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def _deny_browser():
    raise ApiError(403, "BROWSER_ORIGIN_DENIED", "Se requiere la interfaz local del mismo origen.")


def _require_browser(request, origin):
    headers = request.headers
    if one_header(headers, "authorization") is not None:
        _deny_browser()
    if (one_header(headers, _BROWSER_MARKER) != "1"
            or one_header(headers, "sec-fetch-site") != "same-origin"):
        _deny_browser()
    expected = [origin] if request.method == "POST" else None
    supplied = headers.getlist("origin")
    if (expected is not None and supplied != expected) or supplied not in ([], [origin]):
        _deny_browser()
    _query(request)


@dataclass(frozen=True)
class _IdentitySelection:
    headers: Headers
    cookies: dict


@dataclass(frozen=True)
class _Browser:
    native_cookie: str
    response: dict

    def matches(self, request, credentials):
        if not _matches(request.cookies.get(COOKIE), self.native_cookie):
            return False
        with credentials._lock:
            return (self.response["session_id"] == credentials._session_id
                    and self.native_cookie in credentials._browser)


def _select_native(credentials, request, alias, expected_session):
    # The broker obtains a coherent issuer snapshot without reading the
    # credentials file or forwarding any browser-supplied capability.
    with credentials._lock:
        session = credentials._session_id
        control, csrf = credentials._control, credentials._csrf
    if expected_session is not None and session != expected_session:
        raise ApiError(404, "SESSION_MISMATCH", "La sesión cambió. Abre la interfaz de nuevo.")
    if session is None or control is None or csrf is None:
        raise ApiError(503, "BROWSER_UNAVAILABLE", "La sesión local aún no está disponible.")
    private = _IdentitySelection(Headers({
        "origin": credentials.origin, "authorization": f"Bearer {control}",
        CSRF_HEADER: csrf, SESSION_HEADER: session,
    }), request.cookies)
    return credentials.select(private, alias)


def _browser_response(broker_token, browser):
    response = JSONResponse(browser.response)
    response.set_cookie(_BROWSER_COOKIE, broker_token, httponly=True, samesite="strict",
                        path=_BROWSER_PATH)
    response.set_cookie(COOKIE, browser.native_cookie, httponly=True, samesite="strict", path=PREFIX)
    return response


class _BrowserBroker:
    def __init__(self):
        self._lock = Lock()
        self._sessions = OrderedDict()

    def session(self, request):
        credentials = request.app.state.credentials
        token = request.cookies.get(_BROWSER_COOKIE, "")
        with self._lock:
            existing = self._sessions.get(token)
            if existing is not None and existing.matches(request, credentials):
                return _browser_response(token, existing)
            return self._issue(credentials, request, token, "reviewer")

    def switch(self, request, alias):
        credentials = request.app.state.credentials
        token = request.cookies.get(_BROWSER_COOKIE, "")
        with self._lock:
            active = self._sessions.get(token)
            if active is None or not active.matches(request, credentials):
                raise ApiError(403, "BROWSER_SESSION_REQUIRED", "Abre una sesión en la interfaz local.")
            _verify_intent(request, active.response)
            if alias not in _ALIASES:
                raise ApiError(422, "INVALID_ALIAS", "El personaje debe pertenecer a la demo.")
            return self._issue(credentials, request, token, alias,
                               expected_session=active.response["session_id"])

    def _issue(self, credentials, request, old_token, alias, *, expected_session=None):
        native_cookie, identity = _select_native(credentials, request, alias, expected_session)
        token = token_urlsafe(32)
        browser = _Browser(native_cookie, identity)
        self._sessions.pop(old_token, None)
        self._sessions[token] = browser
        if len(self._sessions) > _MAX_BROWSERS:
            self._sessions.popitem(last=False)
        return _browser_response(token, browser)


def _verify_intent(request, identity):
    if one_header(request.headers, SESSION_HEADER) != identity["session_id"]:
        raise ApiError(404, "SESSION_MISMATCH", "La sesión cambió. Abre la interfaz de nuevo.")
    if not _matches(one_header(request.headers, CSRF_HEADER), identity["csrf_token"]):
        raise ApiError(403, "INVALID_CSRF", "Elige la identidad desde una sesión local válida.")


def _register_browser(app, origin):
    broker = _BrowserBroker()

    @app.get(_BROWSER_PATH + "/session", include_in_schema=False)
    async def browser_session(request: Request):
        _require_browser(request, origin)
        return broker.session(request)

    @app.post(_BROWSER_PATH + "/identity", include_in_schema=False)
    async def browser_identity(request: Request):
        _require_browser(request, origin)
        identity = await _body(request, _IDENTITY)
        return broker.switch(request, identity.alias)


def _asset_handler(name, media_type):
    async def asset():
        path = _ASSET_ROOT / name
        if path.is_symlink() or path.resolve().parent != _ASSET_ROOT or not path.is_file():
            raise ApiError(404, "ASSET_MISSING", "No se encontró el recurso local.")
        return FileResponse(path, media_type=media_type)

    return asset


async def _browser_headers(request, call_next):
    response = await call_next(request)
    response.headers.update(_SECURITY_HEADERS)
    return response


def _fixture_clock():
    instant = datetime.fromisoformat(load_fixture().base["clock"]["t1"])
    return lambda: instant


def create_app(data_dir: Path, port: int, *, clock=None, **options):
    """Keep the sealed PG18 API worker and add static files and browser enrollment."""
    app = create_api(data_dir, port, clock=_fixture_clock() if clock is None else clock, **options)
    _register_browser(app, f"http://127.0.0.1:{port}")
    for route, (name, media_type) in _ASSETS.items():
        app.add_api_route(route, _asset_handler(name, media_type), methods=["GET", "HEAD"],
                          include_in_schema=False)
    app.middleware("http")(_browser_headers)
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--fixture-clock", action=argparse.BooleanOptionalAction, default=True,
                        help="Use the reproducible fictional t1 clock (default).")
    args = parser.parse_args()
    clock = None if args.fixture_clock else utc_now
    serve_local(args.port, lambda: create_app(args.data_dir, args.port, clock=clock))


if __name__ == "__main__":
    main()
