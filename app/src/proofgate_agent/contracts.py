"""Define and validate the five fictional procurement tools used by the agent."""

from copy import deepcopy
from dataclasses import dataclass
import json
import re
from typing import Callable

from proofgate_proposals import PurchaseInput
from proofgate_proposals.canonical import _unique_json_fields


_MAX_WIRE_BYTES = 64 * 1024
_MAX_ID_LENGTH = 128
_MAX_LINES = 100
_MAX_INT64 = 2**63 - 1
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class ReadPolicy:
    scope_id: str


@dataclass(frozen=True)
class ReadQuote:
    quote_version_id: str


@dataclass(frozen=True)
class ReadSupplier:
    supplier_id: str


@dataclass(frozen=True)
class RequestVerification:
    action_id: str
    action_revision: int
    payload_hash: str


ToolArguments = ReadPolicy | ReadQuote | ReadSupplier | PurchaseInput | RequestVerification


class ToolContractError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _text(value: object) -> str:
    if type(value) is not str:
        raise ValueError("Expected a string")
    return value


def _identifier(value: object) -> str:
    text = _text(value)
    if not 1 <= len(text) <= _MAX_ID_LENGTH or text in {".", ".."}:
        raise ValueError("Invalid identifier length or value")
    if not text.isprintable() or any(char.isspace() or char in "/\\" for char in text):
        raise ValueError("Invalid identifier character")
    return text


def _positive_integer(value: object) -> int:
    if type(value) is not int or not 1 <= value <= _MAX_INT64:
        raise ValueError("Expected a positive signed 64-bit integer")
    return value


def _sha256(value: object) -> str:
    text = _text(value)
    if not _DIGEST.fullmatch(text):
        raise ValueError("Expected a lowercase SHA-256")
    return text


def _currency(value: object) -> str:
    if _text(value) != "USD":
        raise ValueError("Expected USD")
    return value


@dataclass(frozen=True)
class _Field:
    schema: dict
    validate: Callable


def _object(fields: dict[str, _Field]) -> _Field:
    def validate(value: object) -> dict:
        if type(value) is not dict or value.keys() != fields.keys():
            raise ValueError("Expected exactly the tool's argument fields")
        return {key: field.validate(value[key]) for key, field in fields.items()}

    properties = {key: field.schema for key, field in fields.items()}
    return _Field({"type": "object", "properties": properties, "required": list(fields),
                   "additionalProperties": False}, validate)


def _line_array(line: _Field) -> _Field:
    def validate(value: object) -> list[dict]:
        if type(value) is not list or not 1 <= len(value) <= _MAX_LINES:
            raise ValueError("Expected 1 to 100 purchase lines")
        return [line.validate(item) for item in value]

    return _Field({"type": "array", "items": line.schema, "description": "One to 100 purchase lines."}, validate)


# Keep provider schemas in the strict portable subset. The local validator
# enforces the domain, character, byte, and numeric limits for every call.
_ID = _Field({"type": "string", "description": "Exact existing identifier, up to 128 characters."}, _identifier)
_TEXT = _Field({"type": "string"}, _text)
_INT = _Field({"type": "integer", "description": "Positive signed 64-bit integer."}, _positive_integer)
_HASH = _Field({"type": "string", "description": "Exact lowercase 64-character SHA-256."}, _sha256)
_USD = _Field({"type": "string", "enum": ["USD"]}, _currency)
_LINE = _object({"line_id": _ID, "description": _TEXT, "quantity": _INT, "unit_price_cents": _INT})
_PURCHASE = _object({"order_id": _ID, "scope_id": _ID, "supplier_id": _ID, "quote_version_id": _ID,
                     "currency": _USD, "lines": _line_array(_LINE)})
_VERIFICATION = _object({"action_id": _ID, "action_revision": _INT, "payload_hash": _HASH})


@dataclass(frozen=True)
class _Tool:
    description: str
    parameters: _Field
    build: Callable[..., ToolArguments]


def _purchase_input(**fields):
    return PurchaseInput.from_mapping(fields)


_TOOLS = {
    "read_policy": _Tool("Read the currently applicable policy for an exact allowed scope.",
                         _object({"scope_id": _ID}), ReadPolicy),
    "read_quote": _Tool("Read a specific quote version using its exact identifier.",
                        _object({"quote_version_id": _ID}), ReadQuote),
    "read_supplier": _Tool("Read an exact supplier's current eligibility evidence.",
                           _object({"supplier_id": _ID}), ReadSupplier),
    "propose_purchase": _Tool("Submit one fictional purchase proposal for server-side validation.",
                              _PURCHASE, _purchase_input),
    "request_verification": _Tool("Verify the action returned by proposal intake using its exact binding.",
                                  _VERIFICATION, RequestVerification),
}
TOOL_NAMES = frozenset(_TOOLS)


def _reject_constant(_value):
    raise ValueError("Non-finite JSON number")


def _check_wire_size(text: str) -> None:
    if len(text) > _MAX_WIRE_BYTES or len(text.encode("utf-8")) > _MAX_WIRE_BYTES:
        raise ValueError("Tool arguments exceed 64 KiB")


def _decode(arguments: object) -> object:
    if type(arguments) is dict:
        wire = json.dumps(arguments, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        _check_wire_size(wire)
        return arguments
    if type(arguments) is str:
        _check_wire_size(arguments)
        return json.loads(arguments, object_pairs_hook=_unique_json_fields, parse_constant=_reject_constant)
    raise ValueError("Expected a JSON object or its encoded text")


def parse_tool(name: object, arguments: dict | str) -> ToolArguments:
    """Return typed arguments without resolving identities or mutating the graph."""
    if type(name) is not str or name not in _TOOLS:
        raise ToolContractError("TOOL_FORBIDDEN")
    spec = _TOOLS[name]
    try:
        return spec.build(**spec.parameters.validate(_decode(arguments)))
    except (ValueError, TypeError, RecursionError):
        raise ToolContractError("INVALID_TOOL_ARGUMENTS") from None


def provider_tool_schemas() -> list[dict]:
    """Project client-tool definitions for the Anthropic Messages API."""
    return [{"name": name, "description": spec.description, "strict": True,
             "input_schema": deepcopy(spec.parameters.schema)} for name, spec in _TOOLS.items()]
