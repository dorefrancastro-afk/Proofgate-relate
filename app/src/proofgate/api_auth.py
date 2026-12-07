"""Issue ephemeral credentials for the fixed, fictional demo principals."""

from collections import OrderedDict
from dataclasses import dataclass
from hmac import compare_digest
import json
import os
from secrets import token_urlsafe
import stat
from tempfile import NamedTemporaryFile
from threading import Lock

from .api_protocol import ApiError


COOKIE = "proofgate_demo"
SESSION_HEADER = "x-proofgate-session"
CSRF_HEADER = "x-csrf-token"


@dataclass(frozen=True)
class Principal:
    alias: str
    permissions: frozenset[str]
    scopes: frozenset[str]
    session_id: str
    workspace_id: str

    def describe(self):
        return {"alias": self.alias, "permissions": sorted(self.permissions),
                "scopes": sorted(self.scopes), "session_id": self.session_id, "workspace_id": self.workspace_id}


@dataclass(frozen=True)
class BrowserSession:
    principal: Principal
    csrf: str


def _matches(candidate, expected):
    return (isinstance(candidate, str) and isinstance(expected, str) and len(candidate) == len(expected)
            and candidate.isascii() and compare_digest(candidate, expected))


def _bearer(value):
    if value is None:
        return None
    scheme, _, token = value.partition(" ")
    return token if scheme.lower() == "bearer" and len(token) == 43 and token.isascii() else ""


def one_header(headers, name):
    values = headers.getlist(name)
    if len(values) > 1:
        raise ApiError(422, "DUPLICATE_HEADER", "El encabezado debe aparecer una sola vez.")
    return values[0] if values else None


def _prepare_directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise OSError("The demo credential directory must be private and owned by this user")


def _write_private(path, data):
    _prepare_directory(path.parent)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise OSError("The credential file must be a regular file")
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".pg-",
                            delete=False) as stream:
        temporary = path.parent / os.path.basename(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


class DemoCredentials:
    def __init__(self, data_dir, permissions, scopes, agent_scopes, origin):
        self.path = data_dir / ".proofgate-api" / "credentials.json"
        self.origin = origin
        self._permissions = permissions
        self._scopes = scopes
        self._agent_scopes = agent_scopes
        self._lock = Lock()
        self._browser = OrderedDict()
        self._tokens = {}
        self._aliases = {}
        self._session_id = None
        self._control = None
        self._csrf = None

    @property
    def session_id(self):
        with self._lock:
            return self._session_id

    def matches_owner_context(self, context):
        with self._lock:
            principal = self._aliases.get(context.principal_id)
            if principal is None:
                return False
            operation = "EXPORT" if context.operation in {"CAPTURE_EXPORT", "AUTHORIZE_EXPORT"} else context.operation
            return (principal.workspace_id == context.workspace_id and principal.session_id == context.session_id
                    and principal.scopes == context.scopes and operation in principal.permissions)

    def rotate(self, session_id, workspace_id):
        with self._lock:
            if session_id == self._session_id:
                return
            aliases = {alias: Principal(alias, perms,
                                       self._agent_scopes if alias == "agent" else self._scopes,
                                       session_id, workspace_id)
                       for alias, perms in self._permissions.items()}
            capabilities = {alias: token_urlsafe(32) for alias in aliases}
            control, csrf = token_urlsafe(32), token_urlsafe(32)
            _write_private(self.path, {"session_id": session_id, "workspace_id": workspace_id,
                                       "capabilities": capabilities,
                                       "demo_control": control, "demo_csrf": csrf})
            self._aliases = aliases
            self._tokens = {capabilities[alias]: principal for alias, principal in aliases.items()}
            self._control, self._csrf = control, csrf
            self._session_id = session_id
            self._browser.clear()

    def close(self):
        with self._lock:
            if self._session_id is not None:
                self.path.unlink(missing_ok=True)
            self._tokens.clear()
            self._aliases.clear()
            self._browser.clear()
            self._session_id = self._control = self._csrf = None

    def _check_session(self, headers, principal):
        if one_header(headers, SESSION_HEADER) != principal.session_id:
            raise ApiError(404, "SESSION_MISMATCH", "La sesión o el recurso solicitado no está disponible.")

    def _check_browser_mutation(self, request, browser):
        if request.method == "GET":
            return
        headers = request.headers
        if (headers.get("origin") != self.origin
                or not _matches(one_header(headers, CSRF_HEADER), browser.csrf)):
            raise ApiError(403, "INVALID_CSRF", "La mutación exige origen y token de sesión válidos.")

    def resolve(self, request):
        headers = request.headers
        token = _bearer(one_header(headers, "authorization"))
        with self._lock:
            browser = None
            if token is None:
                cookie = request.cookies.get(COOKIE, "")
                if len(cookie) == 43 and cookie.isascii():
                    browser = self._browser.get(cookie)
                principal = browser.principal if browser is not None else None
            else:
                principal = self._tokens.get(token)
            if principal is None:
                raise ApiError(401, "INVALID_CAPABILITY", "Se requiere una capacidad local válida.")
            self._check_session(headers, principal)
            if browser is not None:
                self._check_browser_mutation(request, browser)
            return principal

    def select(self, request, alias):
        headers = request.headers
        token = _bearer(one_header(headers, "authorization"))
        with self._lock:
            if (headers.get("origin") != self.origin or not _matches(token, self._control)
                    or not _matches(one_header(headers, CSRF_HEADER), self._csrf)):
                raise ApiError(403, "DEMO_CONTROL_REQUIRED", "Se requiere el control local de la demo.")
            principal = self._aliases.get(alias)
            if principal is None:
                raise ApiError(422, "INVALID_ALIAS", "El personaje debe pertenecer a la demo.")
            self._check_session(headers, principal)
            token, csrf = token_urlsafe(32), token_urlsafe(32)
            self._browser.pop(request.cookies.get(COOKIE, ""), None)
            self._browser[token] = BrowserSession(principal, csrf)
            if len(self._browser) > 128:
                self._browser.popitem(last=False)
            return token, principal.describe() | {"csrf_token": csrf}
