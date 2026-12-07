"""Offline wire adapter for the proposed Claude Messages candidate."""

import json
from queue import Empty, SimpleQueue
import re
from threading import Thread
from time import monotonic
from typing import Callable

from .contracts import provider_tool_schemas
from .provider import ModelTurn, ProviderError, ToolCall, token_count


MODEL = "claude-haiku-5-5"
API_VERSION = "2026-10-21"
MAX_OUTPUT_TOKENS = 4096
_MAX_SECONDS = 60
_MESSAGE_PATH = "/v1/messages"
_COUNT_PATH = "/v1/messages/count_tokens"
_MESSAGE_ID = re.compile(r"msg_[A-Za-z0-9_-]{1,124}")
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_TOOL_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CALL_FIELDS = {"type", "id", "name", "input"}
_STOP_FAILURES = {
    "max_tokens": "PROVIDER_OUTPUT_LIMIT",
    "model_context_window_exceeded": "PROVIDER_OUTPUT_LIMIT",
    "refusal": "PROVIDER_REFUSED",
}
_DISCARDED_CONTENT = ("text", "thinking", "redacted_thinking")
_REQUEST_INVALID = "PROVIDER_REQUEST_INVALID"
_RESPONSE_INVALID = "PROVIDER_RESPONSE_INVALID"
_USAGE_INVALID = "PROVIDER_USAGE_INVALID"
_TIMEOUT = "PROVIDER_TIMEOUT"


_Transport = Callable[[str, dict, dict, float], dict]


def _json_copy(value, code):
    try:
        copy = json.loads(json.dumps(value, allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        raise ProviderError(code) from None
    if copy != value:
        raise ProviderError(code)
    return copy


def _identifier(pattern, value, code):
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise ProviderError(code)
    return value


def _tool_call(block, code):
    identity = _identifier(_CALL_ID, block.get("id"), code)
    name = _identifier(_TOOL_NAME, block.get("name"), code)
    arguments = block.get("input")
    if type(arguments) is not dict:
        raise ProviderError(code)
    return ToolCall(identity, name, _json_copy(arguments, code))


def _message_content(message, role):
    if type(message) is not dict or message.keys() != {"role", "content"} or message["role"] != role:
        raise ProviderError(_REQUEST_INVALID)
    return message["content"]


def _valid_prompt(content):
    if type(content) is list and len(content) == 1:
        block = content[0]
        if type(block) is dict and block.keys() == {"type", "text"} and block["type"] == "text":
            content = block["text"]
    return type(content) is str and bool(content.strip())


def _echoed_ids(content, allowed_names):
    if type(content) is not list or not content:
        raise ProviderError(_REQUEST_INVALID)
    identities = []
    for block in content:
        if type(block) is not dict or block.keys() != _CALL_FIELDS or block["type"] != "tool_use":
            raise ProviderError(_REQUEST_INVALID)
        call = _tool_call(block, _REQUEST_INVALID)
        if call.name not in allowed_names:
            raise ProviderError(_REQUEST_INVALID)
        identities.append(call.call_id)
    return identities


def _tool_result_id(block):
    fields = {"type", "tool_use_id", "content"}
    if type(block) is not dict or block.keys() not in (fields, fields | {"is_error"}):
        raise ProviderError(_REQUEST_INVALID)
    if block["type"] != "tool_result" or type(block["content"]) is not str:
        raise ProviderError(_REQUEST_INVALID)
    if type(block.get("is_error", False)) is not bool:
        raise ProviderError(_REQUEST_INVALID)
    return _identifier(_CALL_ID, block["tool_use_id"], _REQUEST_INVALID)


def _check_history(messages, allowed_names):
    if type(messages) is not list or len(messages) % 2 != 1:
        raise ProviderError(_REQUEST_INVALID)
    if not _valid_prompt(_message_content(messages[0], "user")):
        raise ProviderError(_REQUEST_INVALID)
    seen = set()
    for i in range(1, len(messages), 2):
        calls = _echoed_ids(_message_content(messages[i], "assistant"), allowed_names)
        results = _message_content(messages[i + 1], "user")
        if type(results) is not list or calls != [_tool_result_id(block) for block in results]:
            raise ProviderError(_REQUEST_INVALID)
        fresh = set(calls)
        if len(fresh) != len(calls) or not fresh.isdisjoint(seen):
            raise ProviderError(_REQUEST_INVALID)
        seen.update(fresh)


def _request_body(messages, tools):
    if tools != provider_tool_schemas():
        raise ProviderError(_REQUEST_INVALID)
    _check_history(messages, {tool["name"] for tool in tools})
    return _json_copy({
        "model": MODEL, "messages": messages, "tools": tools,
        "thinking": {"type": "disabled"}, "tool_choice": {"type": "auto"},
    }, _REQUEST_INVALID)


def _usage(body):
    usage = body.get("usage")
    if type(usage) is not dict:
        raise ProviderError(_USAGE_INVALID)
    cache_fields = ("cache_creation_input_tokens", "cache_read_input_tokens")
    if any(token_count(usage.get(name, 0)) for name in cache_fields):
        raise ProviderError(_USAGE_INVALID)
    expected = {"service_tier": "standard", "speed": "standard", "inference_geo": "global"}
    if any(usage.get(name, value) != value for name, value in expected.items()):
        raise ProviderError(_USAGE_INVALID)
    return token_count(usage.get("input_tokens")), token_count(usage.get("output_tokens"))


def _tool_calls(blocks):
    if type(blocks) is not list:
        raise ProviderError(_RESPONSE_INVALID)
    calls = []
    for block in blocks:
        if type(block) is not dict:
            raise ProviderError(_RESPONSE_INVALID)
        kind = block.get("type")
        if kind == "tool_use":
            calls.append(_tool_call(block, _RESPONSE_INVALID))
        elif kind not in _DISCARDED_CONTENT:
            raise ProviderError(_RESPONSE_INVALID)
    if len({call.call_id for call in calls}) != len(calls):
        raise ProviderError(_RESPONSE_INVALID)
    return tuple(calls)


def _read_turn(body):
    if (body.get("type"), body.get("role"), body.get("model")) != ("message", "assistant", MODEL):
        raise ProviderError(_RESPONSE_INVALID)
    message_id = _identifier(_MESSAGE_ID, body.get("id"), _RESPONSE_INVALID)
    usage = _usage(body)
    stop = body.get("stop_reason")
    if type(stop) is not str:
        raise ProviderError(_RESPONSE_INVALID, usage)
    if stop in _STOP_FAILURES:
        raise ProviderError(_STOP_FAILURES[stop], usage)
    try:
        calls = _tool_calls(body.get("content"))
    except ProviderError as error:
        raise ProviderError(error.code, usage) from None
    if stop != ("tool_use" if calls else "end_turn"):
        raise ProviderError(_RESPONSE_INVALID, usage)
    return ModelTurn(calls, *usage, message_id)


def _invoke(transport, path, payload, remaining_seconds, result):
    headers = {"anthropic-version": API_VERSION, "content-type": "application/json"}
    try:
        response = transport(path, headers, payload, remaining_seconds)
    except TimeoutError:
        result.put(ProviderError(_TIMEOUT))
    except Exception:
        result.put(ProviderError("PROVIDER_FAILURE"))
    else:
        result.put(response)


def _checked_response(body):
    if type(body) is not dict:
        raise ProviderError(_RESPONSE_INVALID)
    if body.get("type") == "error":
        error = body.get("error")
        if type(error) is dict and error.get("type") == "rate_limit_error":
            raise ProviderError("PROVIDER_RATE_LIMIT")
        raise ProviderError("PROVIDER_FAILURE")
    return body


class AnthropicAdapter:
    """Invoke a hermetic double once per request and bound how long the caller waits.

    The callback must honor the supplied deadline to stop its own work. Late results
    stay in a private queue and are discarded when the callback exits.
    """

    mode = "double"

    def __init__(self, transport: _Transport | None = None):
        self._transport = transport

    def _send(self, path, payload, remaining_seconds):
        if self._transport is None:
            raise ProviderError("PROVIDER_DISABLED")
        if type(remaining_seconds) not in (int, float) or not 0 < remaining_seconds <= _MAX_SECONDS:
            raise ProviderError(_TIMEOUT)
        deadline = monotonic() + remaining_seconds
        result = SimpleQueue()
        Thread(target=_invoke, args=(self._transport, path, payload, remaining_seconds, result),
               daemon=True, name="proofgate-model-double").start()
        try:
            response = result.get(timeout=max(0, deadline - monotonic()))
        except Empty:
            raise ProviderError(_TIMEOUT) from None
        if monotonic() >= deadline:
            raise ProviderError(_TIMEOUT)
        if isinstance(response, ProviderError):
            raise response
        return _checked_response(response)

    def count_tokens(self, messages, tools, *, remaining_seconds: float) -> int:
        body = self._send(_COUNT_PATH, _request_body(messages, tools), remaining_seconds)
        return token_count(body.get("input_tokens"))

    def generate(self, messages, tools, *, remaining_seconds: float) -> ModelTurn:
        body = _request_body(messages, tools)
        body["max_tokens"] = MAX_OUTPUT_TOKENS
        return _read_turn(self._send(_MESSAGE_PATH, body, remaining_seconds))
