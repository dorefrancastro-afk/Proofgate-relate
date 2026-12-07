"""Canonical draft payloads for action schemas in validated domain packs."""

from dataclasses import dataclass
from hashlib import sha256
import json
from unicodedata import normalize

from proofgate_graph.source_binding import _text
from proofgate_packs import PackValidationError, ValidatedPack
from proofgate_packs.manifest import _check, _decode, _encode, _keys
from proofgate_packs.registry import matches_string_format

from .canonical import canonicalize_purchase
from .model import PurchaseInput, _exact_mapping, _parse_lines, _PURCHASE_FIELDS


_INVALID = "INVALID_PAYLOAD"
_PAYLOAD = "$.payload"
_PURCHASE_SCHEMA = ("proofgate.purchase.v1", 1)
_PURCHASE_DERIVED = {"amount_cents", "schema_version"}


@dataclass(frozen=True)
class CanonicalPackPayload:
    pack_id: str
    pack_version: int
    pack_digest: str
    scope_id: str
    action_type: str
    schema_id: str
    schema_version: int
    canonical_payload: str
    payload_hash: str


def _validate(callback, value, path):
    try:
        callback(value)
    except ValueError:
        raise PackValidationError(_INVALID, path) from None


def _object(value, shape, path):
    properties = shape["properties"]
    required = set(shape["required"])
    _keys(value, required, path, optional=properties.keys() - required, code=_INVALID)
    return {name: _field(value[name], properties[name], f"{path}.{name}") for name in sorted(value)}


def _array(value, shape, path):
    _check(type(value) is list and shape.get("minItems", 0) <= len(value) <= shape["maxItems"], path, _INVALID)
    return [_field(item, shape["items"], f"{path}[{index}]") for index, item in enumerate(value)]


def _integer(value, shape, path):
    _check(type(value) is int, path, _INVALID)
    _check(shape.get("minimum", value) <= value <= shape.get("maximum", value), path, _INVALID)
    return value


def _string(value, shape, path):
    _check(type(value) is str, path, _INVALID)
    value = normalize("NFC", value)
    if "enum" in shape:
        _check(value in shape["enum"], path, _INVALID)
    _check(matches_string_format(value, shape.get("format")), path, _INVALID)
    return value


def _boolean(value, _shape, path):
    _check(type(value) is bool, path, _INVALID)
    return value


_FIELDS = {"object": _object, "array": _array, "integer": _integer, "string": _string, "boolean": _boolean}


def _field(value, shape, path):
    return _FIELDS[shape["type"]](value, shape, path)


def _binding_fields(schema, body):
    names = set(schema["resource_key"]) | set(schema["material_fields"])
    for name in sorted(names & body.keys()):
        if type(body[name]) is str:
            _validate(_text, body[name], f"{_PAYLOAD}.{name}")


def _purchase_input_shape(shape):
    return {
        **shape,
        "properties": {name: rule for name, rule in shape["properties"].items() if name not in _PURCHASE_DERIVED},
        "required": [name for name in shape["required"] if name not in _PURCHASE_DERIVED],
    }


def _purchase_payload(payload, shape):
    fields = _object(payload, _purchase_input_shape(shape), _PAYLOAD)
    try:
        _exact_mapping(fields, _PURCHASE_FIELDS)
        fields["lines"] = _parse_lines(fields["lines"])
        purchase = canonicalize_purchase(PurchaseInput(**fields))
    except (TypeError, ValueError):
        raise PackValidationError(_INVALID, _PAYLOAD) from None
    return json.loads(purchase.canonical_payload)


def _action_schema(pack, action_type, scope_id):
    _check(type(pack) is ValidatedPack, "$.pack", "INVALID_PACK")
    _check(type(action_type) is str, "$.action_type", "ACTION_TYPE_UNKNOWN")
    entry = pack.manifest["action_types"].get(action_type)
    _check(entry is not None, "$.action_type", "ACTION_TYPE_UNKNOWN")
    _check(type(scope_id) is str and scope_id in entry["scopes"], "$.scope_id", "PAYLOAD_SCOPE_MISMATCH")
    return entry["adapter"], pack.documents[entry["schema"]]


def _prepare(payload, adapter, schema, scope_id):
    body = _decode(payload, _PAYLOAD)
    shape = schema["payload"]
    if adapter == {"id": "simulated_purchase", "version": 1}:
        _check((schema["schema_id"], schema["schema_version"]) == _PURCHASE_SCHEMA,
               "$.schema_id", "PAYLOAD_ADAPTER_SCHEMA")
        body = _purchase_payload(body, shape)
    body = _object(body, shape, _PAYLOAD)
    if "scope_id" in body:
        _check(body["scope_id"] == scope_id, f"{_PAYLOAD}.scope_id", "PAYLOAD_SCOPE_MISMATCH")
    _binding_fields(schema, body)
    return body


def canonicalize_pack_payload(pack: ValidatedPack, *, action_type: str, scope_id: str,
                              payload: bytes) -> CanonicalPackPayload:
    """Validate a draft with the caller's selected pack and scope."""
    adapter, schema = _action_schema(pack, action_type, scope_id)
    schema_id, version = schema["schema_id"], schema["schema_version"]
    body = _prepare(payload, adapter, schema, scope_id)
    canonical = _encode({"action_type": action_type, "schema_id": schema_id, "schema_version": version, "payload": body})
    return CanonicalPackPayload(pack.pack_id, pack.version, pack.digest, scope_id, action_type, schema_id, version,
                                canonical.decode("utf-8"), sha256(canonical).hexdigest())
