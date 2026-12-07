"""Provider-neutral typed turns used by local doubles and the agent runner."""

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class ToolCall:
    call_id: str
    name: str
    arguments: dict = field(repr=False)


@dataclass(frozen=True)
class ModelTurn:
    tool_calls: tuple[ToolCall, ...]
    input_tokens: int
    output_tokens: int
    request_id: str


class ProviderError(Exception):
    def __init__(self, code: str, acquired_usage: tuple[int, int] | None = None):
        super().__init__(code)
        self.code = code
        self.acquired_usage = acquired_usage


def token_count(value: object) -> int:
    """Reject coercions at the shared provider boundary."""
    if type(value) is not int or not 0 <= value < 2**63:
        raise ProviderError("PROVIDER_USAGE_INVALID")
    return value


class ProviderAdapter(Protocol):
    """Runner-supplied remaining time bounds each attempt and reservation."""

    @property
    def mode(self) -> str: ...

    def count_tokens(self, messages: list[dict], tools: list[dict], *, remaining_seconds: float) -> int: ...

    def generate(self, messages: list[dict], tools: list[dict], *, remaining_seconds: float) -> ModelTurn: ...
