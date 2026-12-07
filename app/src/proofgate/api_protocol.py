"""Commands admitted by the local API and sent to the native owner."""

from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from proofgate.replay_seed import FixtureBundle


@dataclass(frozen=True)
class TrustedContext:
    workspace_id: str
    session_id: str
    principal_id: str
    scopes: frozenset[str]
    operation: str


@dataclass(frozen=True)
class ApiRequest:
    operation: str
    alias: str
    scopes: frozenset[str]
    resource: str | None
    payload: object
    session_id: str
    request_id: str
    key: str | None = None
    workspace_id: str | None = None

    def trusted_context(self):
        return TrustedContext(self.workspace_id, self.session_id, self.alias, self.scopes, self.operation)


@dataclass(frozen=True)
class ApiSettings:
    fixture: FixtureBundle
    anchors: tuple
    authority_sources: dict
    clock: Callable[[], datetime]
    budgets: dict
    scope_universe: frozenset[str]


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
