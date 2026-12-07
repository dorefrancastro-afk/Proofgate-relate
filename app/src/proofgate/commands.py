"""Immutable messages at the ProofGate coordinator boundary."""
from concurrent.futures import Future, TimeoutError
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Callable


class CommandRejected(ValueError):
    """A typed command failed a deterministic precondition."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class ResultStatus(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    REJECTED = "REJECTED"
    FAILED = "FAILED"
    OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"


@dataclass(frozen=True)
class GetValue:
    key: str


@dataclass(frozen=True)
class PutValues:
    values: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ResetScenario:
    pass


@dataclass(frozen=True)
class CommandEnvelope:
    request_id: str
    session_id: str
    payload: GetValue | PutValues | ResetScenario
    deadline: float | None = None  # Absolute monotonic time for starting the command.

    @property
    def command_type(self) -> str:
        return type(self.payload).__name__


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class CommandContext:
    """Identity and logical clock supplied by trusted application assembly."""

    principal_id: str
    clock: Callable[[], datetime] = field(default=utc_now, repr=False)


@dataclass(frozen=True)
class CommandResult:
    request_id: str
    status: ResultStatus
    code: str | None = None
    value: object = None
    sequence: int | None = None


class RequestHandle:
    def __init__(self, request_id: str):
        self._request_id = request_id
        self._future: Future[CommandResult] = Future()

    def result(self, timeout: float | None = None) -> CommandResult:
        try:
            return self._future.result(timeout)
        except TimeoutError:
            return CommandResult(self._request_id, ResultStatus.OUTCOME_UNKNOWN, "WAIT_TIMEOUT")

    def _complete(self, result: CommandResult) -> None:
        self._future.set_result(result)
