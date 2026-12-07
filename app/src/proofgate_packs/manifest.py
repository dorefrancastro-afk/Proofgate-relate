"""Validate a bounded pack and retain the exact configuration accepted."""

from collections.abc import Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from .registry import (
    ADAPTERS, CORE_CONTRACT_VERSION, FORMATS, OPERATOR_REGISTRY_VERSION, OPERATORS,
    ORIGINS, ROLE_OPERATIONS, UNITS, matches_string_format,
)


_MAX_DOCUMENT = 32 * 1024
_MAX_TOTAL = 160 * 1024
_MAX_MEMBERS = 64
_MAX_DEPTH = 16
_MAX_INT = 2**63 - 1
_MANIFEST = "manifest.json"
_DIGEST = "manifest_sha256"
_AUTHORITY = "authority.json"
_ID = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}")
_PATH = re.compile(r"(?:(?:actions|evidence)/[a-z][a-z0-9_-]{0,47}\.schema\.json|rules/[a-z][a-z0-9_-]{0,47}\.json)")
_SHA = re.compile(r"[a-f0-9]{64}")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
_KEYS = {
    "schema_version", "pack_id", "version", "core_contract_range", "operator_registry_version",
    "action_types", "evidence_types", "rules", "authority", "files", _DIGEST,
}


class PackValidationError(ValueError):
    """Stable codes and field paths, without input values."""

    def __init__(self, code: str, path: str, *, other_diagnostics: tuple[tuple[str, str], ...] = ()):
        self.code = code
        self.path = path
        self.diagnostics = ((code, path), *other_diagnostics)
        super().__init__(f"{code} at {path}")


@dataclass(frozen=True)
class ValidatedPack:
    pack_id: str
    version: int
    digest: str
    manifest_bytes: bytes
    files: tuple[tuple[str, bytes], ...]
    rule_order: tuple[tuple[str, int], ...]
    scopes: tuple[str, ...]

    @property
    def manifest(self) -> dict:
        return json.loads(self.manifest_bytes)

    @property
    def documents(self) -> dict:
        return {path: json.loads(raw) for path, raw in self.files}


@dataclass(frozen=True)
class _Type:
    fields: dict
    scopes: frozenset[str]
    selection: dict | None = None


@dataclass(frozen=True)
class _Rule:
    identity: tuple[str, int]
    action: str
    scopes: frozenset[str]
    environment: str | None
    requires: tuple[tuple[str, int], ...]
    path: str


def _check(condition, path, code="INVALID_FIELD"):
    if not condition:
        raise PackValidationError(code, path)


class _Duplicate(ValueError):
    pass


def _pairs(items):
    result = dict(items)
    if len(result) != len(items):
        raise _Duplicate
    return result


def _no_float(_value):
    raise ValueError


def _encode(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _bounded_json(value, path):
    frontier = [(value, 1)]
    while frontier:
        candidate, depth = frontier.pop()
        _check(depth <= _MAX_DEPTH, path, "PACK_LIMIT")
        if isinstance(candidate, dict):
            frontier.extend((part, depth + 1) for part in (*candidate.keys(), *candidate.values()))
        elif isinstance(candidate, list):
            frontier.extend((part, depth + 1) for part in candidate)
        elif type(candidate) is int:
            _check(-_MAX_INT - 1 <= candidate <= _MAX_INT, path, "INVALID_JSON")
        elif isinstance(candidate, str):
            candidate.encode("utf-8")


def _decode(raw, path):
    _check(type(raw) is bytes, path, "INVALID_JSON")
    _check(len(raw) <= _MAX_DOCUMENT, path, "PACK_LIMIT")
    try:
        result = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_no_float, parse_constant=_no_float,
        )
        _bounded_json(result, path)
    except _Duplicate:
        raise PackValidationError("DUPLICATE_JSON_KEY", path) from None
    except PackValidationError:
        raise
    except (ValueError, RecursionError):
        raise PackValidationError("INVALID_JSON", path) from None
    return result


def _keys(data, required, path, *, optional=(), code="INVALID_FIELD"):
    _check(type(data) is dict, path, code)
    _check(set(required) <= data.keys() <= set(required).union(optional), path, code)


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _positive(value):
    return type(value) is int and 0 < value <= _MAX_INT


def _integer(value):
    return type(value) is int and -_MAX_INT - 1 <= value <= _MAX_INT


def _unique_ids(values, path, *, allow_empty=False, code="INVALID_FIELD"):
    _check(type(values) is list and len(values) <= _MAX_MEMBERS, path, code)
    _check((bool(values) or allow_empty) and all(map(_id, values)), path, code)
    _check(len(set(values)) == len(values), path, code)
    return frozenset(values)


def _version_ref(value, path):
    _keys(value, {"id", "version"}, path)
    _check(_id(value["id"]) and _positive(value["version"]), path)
    return value["id"], value["version"]


def _member_ref(ref, section, path, members):
    _check(type(ref) is str and ref.startswith(section + "/") and ref in members, path, "REFERENCE_UNKNOWN")
    return ref


def _allowed_ref(ref, section, path, documents):
    return documents[_member_ref(ref, section, path, documents)]


def _digest(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


def _file_names(files):
    path = "$.files"
    _check(type(files) is dict and 0 < len(files) <= _MAX_MEMBERS, path, "PACK_LIMIT")
    for name, digest in files.items():
        _check(name == _AUTHORITY or _PATH.fullmatch(name) is not None, path, "INVALID_PATH")
        _check(_digest(digest), path, "INVALID_FIELD")
    return tuple(sorted(files))


def _file_documents(files, hashes):
    names = _file_names(hashes)
    _check(isinstance(files, Mapping) and len(files) == len(names), "$.files", "FILE_SET_MISMATCH")
    _check(set(files) == set(names), "$.files", "FILE_SET_MISMATCH")
    copied = tuple((name, files[name]) for name in names)
    _check(all(type(raw) is bytes for _, raw in copied), "$.files", "INVALID_JSON")
    _check(sum(len(raw) for _, raw in copied) <= _MAX_TOTAL, "$.files", "PACK_LIMIT")
    documents = {}
    for index, (name, raw) in enumerate(copied):
        path = f"$.files[{index}]"
        _check(sha256(raw).hexdigest() == hashes[name], path, "FILE_HASH_MISMATCH")
        documents[name] = _decode(raw, path)
    return copied, documents


def _manifest(raw):
    body = _decode(raw, "$")
    _keys(body, _KEYS, "$")
    _check(type(body["schema_version"]) is int and body["schema_version"] == 1, "$.schema_version")
    _check(_id(body["pack_id"]), "$.pack_id")
    _check(_positive(body["version"]), "$.version")
    _check(type(body["operator_registry_version"]) is int and body["operator_registry_version"] == OPERATOR_REGISTRY_VERSION,
           "$.operator_registry_version", "REGISTRY_INCOMPATIBLE")
    version_range = body["core_contract_range"]
    range_path = "$.core_contract_range"
    _keys(version_range, {"min", "max_exclusive"}, range_path)
    _check(all(map(_positive, version_range.values())), range_path)
    _check(version_range["min"] <= CORE_CONTRACT_VERSION < version_range["max_exclusive"],
           range_path, "CORE_INCOMPATIBLE")
    expected = sha256(_encode({key: value for key, value in body.items() if key != _DIGEST})).hexdigest()
    _check(body[_DIGEST] == expected, "$.manifest_sha256", "MANIFEST_HASH_MISMATCH")
    return body


def _check_member_references(body, names):
    """Prove the roster before opening any file other than the manifest."""
    _check(body["authority"] == _AUTHORITY and _AUTHORITY in names, "$.authority", "REFERENCE_UNKNOWN")
    references = {_AUTHORITY}
    for key, section in (("action_types", "actions"), ("evidence_types", "evidence")):
        entries = body[key]
        _check(type(entries) is dict and 0 < len(entries) <= _MAX_MEMBERS, f"$.{key}")
        for index, entry in enumerate(entries.values()):
            branch = f"$.{key}[{index}]"
            _check(type(entry) is dict, branch)
            references.add(_member_ref(entry.get("schema"), section, branch + ".schema", names))
    rules = body["rules"]
    _check(type(rules) is list and 0 < len(rules) <= _MAX_MEMBERS, "$.rules")
    for index, name in enumerate(rules):
        references.add(_member_ref(name, "rules", f"$.rules[{index}]", names))
    _check(references == set(names), "$.files", "FILE_SET_MISMATCH")


def _authority(body, documents):
    path = "$.authority"
    name = body["authority"]
    _check(name == _AUTHORITY and name in documents, path, "REFERENCE_UNKNOWN")
    policy = documents[name]
    _keys(policy, {"scopes", "roles"}, path)
    scopes = _unique_ids(policy["scopes"], path + ".scopes")
    roles = policy["roles"]
    _check(type(roles) is dict and roles and roles.keys() <= ROLE_OPERATIONS.keys(), path + ".roles")
    policies = {}
    for role, entry in roles.items():
        branch = path + ".roles." + role
        _keys(entry, {"operations", "scopes"}, branch)
        operations = _unique_ids(entry["operations"], branch + ".operations")
        _check(operations <= ROLE_OPERATIONS[role], branch + ".operations", "AUTHORITY_OPERATION_FORBIDDEN")
        permitted = _unique_ids(entry["scopes"], branch + ".scopes")
        _check(permitted <= scopes, branch + ".scopes", "REFERENCE_UNKNOWN")
        policies[role] = (operations, permitted)
    return scopes, policies


def _check_limits(field, minimum, maximum, positive, path):
    default = 0 if positive else -_MAX_INT - 1
    upper = field[maximum] if positive else field.get(maximum, _MAX_INT)
    lower = field.get(minimum, default)
    _check(_integer(lower) and _integer(upper) and default <= lower <= upper, path, "SCHEMA_INVALID")


def _fields(field, path):
    code = "SCHEMA_INVALID"
    _keys(field, {"type", "properties", "required", "additionalProperties"}, path, code=code)
    _check(field["type"] == "object" and field["additionalProperties"] is False, path, code)
    properties = field["properties"]
    _check(type(properties) is dict and 0 < len(properties) <= _MAX_MEMBERS, path + ".properties", code)
    _check(all(map(_id, properties)), path + ".properties", code)
    required = _unique_ids(field["required"], path + ".required", allow_empty=True, code=code)
    _check(required <= properties.keys(), path + ".required", code)
    for index, item in enumerate(properties.values()):
        _schema_field(item, f"{path}.properties[{index}]")
    return properties, required


def _schema_field(field, path):
    code = "SCHEMA_INVALID"
    _check(type(field) is dict, path, code)
    kind = field.get("type")
    if kind == "object":
        _fields(field, path)
    elif kind == "array":
        _keys(field, {"type", "items", "maxItems"}, path, optional={"minItems"}, code=code)
        _check_limits(field, "minItems", "maxItems", True, path)
        _check(0 < field["maxItems"] <= 1024, path, code)
        _schema_field(field["items"], path + ".items")
    elif kind == "integer":
        _keys(field, {"type", "unit"}, path, optional={"minimum", "maximum"}, code=code)
        _check(field["unit"] in tuple(UNITS), path + ".unit", code)
        _check_limits(field, "minimum", "maximum", False, path)
    elif kind == "string":
        _keys(field, {"type"}, path, optional={"format", "enum"}, code=code)
        if "format" in field:
            _check(field["format"] in tuple(FORMATS), path + ".format", code)
        if "enum" in field:
            _unique_ids(field["enum"], path + ".enum", code=code)
    else:
        _check(kind == "boolean", path, code)
        _keys(field, {"type"}, path, code=code)


def _schema(document, path, *, action):
    code = "SCHEMA_INVALID"
    metadata = {"material_fields"} if action else {"origins", "bindings"}
    required_keys = {"schema_id", "schema_version", "resource_key", "payload"} | metadata
    _keys(document, required_keys, path, optional=() if action else {"selection"}, code=code)
    _check(_id(document["schema_id"]) and _positive(document["schema_version"]), path, code)
    fields, required = _fields(document["payload"], path + ".payload")
    members = "material_fields" if action else "bindings"
    _check(_unique_ids(document["resource_key"], path + ".resource_key", code=code) <= required, path, code)
    declared = _unique_ids(document[members], path + "." + members, code=code)
    _check(declared <= (fields.keys() if action else required), path + "." + members, code)
    if not action:
        origins = _unique_ids(document["origins"], path + ".origins", code=code)
        _check(origins <= ORIGINS, path + ".origins", code)
    return fields


def _types(manifest, key, documents, scopes, *, action):
    path = "$." + key
    entries = manifest[key]
    _check(type(entries) is dict and 0 < len(entries) <= _MAX_MEMBERS and all(map(_id, entries)), path)
    result, references = {}, []
    for index, (identity, entry) in enumerate(entries.items()):
        branch = f"{path}[{index}]"
        keys = {"schema", "scopes", "adapter"} if action else {"schema", "scopes"}
        _keys(entry, keys, branch)
        if action:
            adapter = _version_ref(entry["adapter"], branch + ".adapter")
            _check(adapter in ADAPTERS, branch + ".adapter", "ADAPTER_UNKNOWN")
        scope = _unique_ids(entry["scopes"], branch + ".scopes")
        _check(scope <= scopes, branch + ".scopes", "REFERENCE_UNKNOWN")
        section = "actions" if action else "evidence"
        document = _allowed_ref(entry["schema"], section, branch + ".schema", documents)
        fields = _schema(document, branch + ".schema", action=action)
        selection = _source_selection(document, branch + ".schema") if not action else None
        result[identity] = _Type(fields, scope, selection)
        references.append(entry["schema"])
    return result, references


def _source_selection(document, path):
    if "selection" not in document:
        return None
    raw = document["selection"]
    path += ".selection"
    _keys(raw, {"mode"}, path, optional={"field", "evidence_type", "sources"})
    mode = raw["mode"]
    if mode == "SCOPE_SOURCE":
        _keys(raw, {"mode", "sources"}, path)
        sources = raw["sources"]
        _check(type(sources) is dict and bool(sources) and all(map(_id, sources.values())), path + ".sources")
        return raw
    if mode == "EVIDENCE_SOURCE":
        _keys(raw, {"mode", "evidence_type", "field"}, path)
        _check(_id(raw["evidence_type"]), path + ".evidence_type")
    else:
        _check(mode in ("ACTION_SOURCE", "ACTION_VERSION"), path + ".mode", "REFERENCE_UNKNOWN")
        _keys(raw, {"mode", "field"}, path)
    _check(_id(raw["field"]), path + ".field")
    return raw


def _require_source_field(model, name, path):
    _check(model.fields.get(name, {}).get("type") == "string", path, "REFERENCE_UNKNOWN")


def _validate_evidence_selections(evidence):
    links = {}
    for index, (name, model) in enumerate(evidence.items()):
        selected = model.selection
        if selected is None:
            continue
        path = f"$.evidence_types[{index}].schema.selection"
        if selected["mode"] == "SCOPE_SOURCE":
            _check(selected["sources"].keys() == model.scopes, path + ".sources", "REFERENCE_CONTEXT")
        elif selected["mode"] == "EVIDENCE_SOURCE":
            authority = selected["evidence_type"]
            _check(authority in evidence, path + ".evidence_type", "REFERENCE_UNKNOWN")
            upstream = evidence[authority]
            _check(model.scopes <= upstream.scopes, path, "REFERENCE_CONTEXT")
            _require_source_field(upstream, selected["field"], path + ".field")
            links[name] = authority
    for source in links:
        seen = set()
        while source in links:
            _check(source not in seen, "$.evidence_types.selection", "SELECTION_CYCLE")
            seen.add(source)
            source = links[source]


def _selection_for_action(model, action, evidence, path):
    selected = model.selection
    while selected and selected["mode"] == "EVIDENCE_SOURCE":
        selected = evidence[selected["evidence_type"]].selection
    if selected and selected["mode"] in ("ACTION_SOURCE", "ACTION_VERSION"):
        _require_source_field(action, selected["field"], path)


def _selector(raw, path, actions):
    _keys(raw, {"action_type", "scopes"}, path, optional={"environment"})
    action = raw["action_type"]
    _check(_id(action) and action in actions, path + ".action_type", "REFERENCE_UNKNOWN")
    schema = actions[action]
    scopes = _unique_ids(raw["scopes"], path + ".scopes")
    _check(scopes <= schema.scopes, path + ".scopes", "REFERENCE_UNKNOWN")
    environment = raw.get("environment")
    if "environment" in raw:
        field = schema.fields.get("environment", {})
        _check(_id(environment) and field.get("type") == "string", path + ".environment", "REFERENCE_UNKNOWN")
        _check("enum" not in field or environment in field["enum"], path + ".environment", "REFERENCE_UNKNOWN")
    return action, scopes, environment


def _field_ref(raw, path, action, scopes, evidence):
    _check(type(raw) is dict, path)
    source = raw.get("source")
    if source == "action":
        _keys(raw, {"source", "field"}, path)
        model = action
    else:
        _check(source == "evidence", path + ".source", "REFERENCE_UNKNOWN")
        _keys(raw, {"source", "type", "field"}, path)
        identity = raw["type"]
        _check(_id(identity) and identity in evidence, path + ".type", "REFERENCE_UNKNOWN")
        model = evidence[identity]
        _check(scopes <= model.scopes, path, "REFERENCE_CONTEXT")
        _selection_for_action(model, action, evidence, path)
    name = raw["field"]
    _check(_id(name) and name in model.fields, path + ".field", "REFERENCE_UNKNOWN")
    return model.fields[name]


def _field_type(value):
    if value.get("format") == "utc_datetime":
        return "datetime"
    return value["type"]


def _type_key(field):
    kind = _field_type(field)
    if kind == "array":
        return kind, _type_key(field["items"])
    if kind == "object":
        return kind, tuple(sorted((key, _type_key(value)) for key, value in field["properties"].items()))
    return kind, field.get("unit"), field.get("format")


def _approval_roles(values, roles, scopes, path):
    for role in values:
        _check(role in roles, path, "REFERENCE_UNKNOWN")
        operations, permitted = roles[role]
        _check("APPROVE" in operations, path, "AUTHORITY_OPERATION_FORBIDDEN")
        _check(scopes <= permitted, path, "REFERENCE_CONTEXT")


def _params(raw, descriptor, path, roles, scopes, *, optional=()):
    _keys(raw, {key for key, _ in descriptor}, path, optional=optional)
    for key, kind in descriptor:
        value = raw[key]
        location = path + "." + key
        if kind in {"identifiers", "roles"}:
            values = _unique_ids(value, location)
            if kind == "roles":
                _approval_roles(values, roles, scopes, location)
        elif kind == "states":
            if type(value) is list and value and all(type(item) is bool for item in value):
                _check(len(set(value)) == len(value), location)
            else:
                _unique_ids(value, location)
        else:
            matcher = {"integer": _integer, "positive_integer": _positive,
                       "identifier": _id, "unit": lambda item: item in tuple(UNITS)}[kind]
            _check(matcher(value), location)


def _product_units(inputs, params, path):
    item = inputs["items"]["items"]
    _check(item["type"] == "object", path + ".inputs.items", "INPUT_TYPE_MISMATCH")
    fields = item["properties"]
    for param, unit in (("quantity_field", "count"), ("unit_price_field", params["unit"])):
        name = params[param]
        _check(name in fields, path + ".params." + param, "REFERENCE_UNKNOWN")
        field = fields[name]
        _check((field["type"], field.get("unit")) == ("integer", unit), path + ".params." + param,
               "INPUT_UNIT_MISMATCH")


def _inputs(raw, params, signature, path, context, catalogs):
    action, scopes, _ = context
    actions, evidence = catalogs
    _keys(raw, {key for key, _ in signature.inputs}, path + ".inputs")
    if signature is OPERATORS["distinct_approvals", 1]:
        approvals = raw["approvals"]
        if type(approvals) is dict and approvals.get("source") == "native_approvals":
            _keys(approvals, {"source"}, path + ".inputs.approvals")
            return
    shapes = {}
    for key, kind in signature.inputs:
        where = path + ".inputs." + key
        descriptor = _field_ref(raw[key], where, actions[action], scopes, evidence)
        actual_kind = _field_type(descriptor)
        if kind == "state":
            required_kind = "boolean" if type(params["allowed"][0]) is bool else "string"
            _check(actual_kind == required_kind, path + ".params.allowed", "INPUT_TYPE_MISMATCH")
        else:
            _check(kind == "any" or actual_kind == kind, where, "INPUT_TYPE_MISMATCH")
        shapes[key] = descriptor
    if signature.compare_types:
        first, second = shapes.values()
        _check(_type_key(first) == _type_key(second), path + ".inputs", "INPUT_TYPE_MISMATCH")
    if "unit" in params:
        measured = shapes["observed"] if "observed" in shapes else shapes["total"]
        _check(measured.get("unit") == params["unit"], path + ".params.unit", "INPUT_UNIT_MISMATCH")
    if "items" in shapes:
        _product_units(shapes, params, path)


def _approval_condition(params, context, catalogs, path):
    if "additional_above" not in params:
        return
    raw = params["additional_above"]
    path += ".additional_above"
    _keys(raw, {"field", "threshold", "unit", "additional"}, path)
    _check(_id(raw["field"]), path + ".field")
    _check(raw["unit"] in tuple(UNITS), path + ".unit")
    increment = raw["additional"]
    _check(_positive(increment) and params["minimum"] <= _MAX_INT - increment, path + ".additional")

    action, scopes, _ = context
    actions, evidence = catalogs
    action_schema = actions[action]
    observed = action_schema.fields.get(raw["field"], {})
    shape = "integer", raw["unit"]
    _check((observed.get("type"), observed.get("unit")) == shape, path + ".field", "INPUT_UNIT_MISMATCH")
    threshold = raw["threshold"]
    if type(threshold) is dict:
        _check(threshold.get("source") == "evidence", path + ".threshold.source", "REFERENCE_UNKNOWN")
        evidence_field = _field_ref(threshold, path + ".threshold", action_schema, scopes, evidence)
        _check((evidence_field.get("type"), evidence_field.get("unit")) == shape,
               path + ".threshold", "INPUT_UNIT_MISMATCH")
    else:
        _check(_integer(threshold) and threshold >= 0, path + ".threshold")


def _rule(raw, path, catalogs, roles):
    _keys(raw, {"rule_id", "version", "operator", "inputs", "params", "selector", "requires"}, path)
    _check(_id(raw["rule_id"]), path + ".rule_id")
    _check(_positive(raw["version"]), path + ".version")
    operator = _version_ref(raw["operator"], path + ".operator")
    _check(operator in OPERATORS, path + ".operator", "OPERATOR_UNKNOWN")
    signature = OPERATORS[operator]
    context = _selector(raw["selector"], path + ".selector", catalogs[0])
    optional = ("additional_above",) if operator == ("distinct_approvals", 1) else ()
    _params(raw["params"], signature.parameters, path + ".params", roles, context[1], optional=optional)
    _approval_condition(raw["params"], context, catalogs, path + ".params")
    _inputs(raw["inputs"], raw["params"], signature, path, context, catalogs)
    requires = raw["requires"]
    _check(type(requires) is list and len(requires) <= _MAX_MEMBERS, path + ".requires")
    references = tuple(_version_ref(value, f"{path}.requires[{index}]") for index, value in enumerate(requires))
    _check(len(set(references)) == len(references), path + ".requires")
    return _Rule((raw["rule_id"], raw["version"]), *context, references, path)


def _dependencies(rules):
    for rule in rules.values():
        for target in rule.requires:
            where = rule.path + ".requires"
            _check(target in rules, where, "REFERENCE_UNKNOWN")
            needed = rules[target]
            _check(needed.action == rule.action and rule.scopes <= needed.scopes, where, "REFERENCE_CONTEXT")
            _check(needed.environment is None or needed.environment == rule.environment, where, "REFERENCE_CONTEXT")


def _topology(rules):
    _dependencies(rules)
    pending = {key: set(rule.requires) for key, rule in rules.items()}
    order = []
    while pending:
        ready = sorted(key for key, required in pending.items() if not required)
        _check(ready, "$.rules", "RULE_CYCLE")
        order.extend(ready)
        for key in ready:
            del pending[key]
        for required in pending.values():
            required.difference_update(ready)
    return tuple(order)


def _rules(names, documents, catalogs, roles, *, collect_diagnostics=False):
    _check(type(names) is list and 0 < len(names) <= _MAX_MEMBERS, "$.rules")
    by_key, by_id = {}, set()
    diagnostics = []
    for index, name in enumerate(names):
        path = f"$.rules[{index}]"
        try:
            node = _rule(_allowed_ref(name, "rules", path, documents), path, catalogs, roles)
            _check(node.identity[0] not in by_id, path + ".rule_id", "RULE_ID_DUPLICATE")
        except PackValidationError as error:
            if not collect_diagnostics:
                raise
            diagnostics.append((error.code, error.path))
            continue
        by_id.add(node.identity[0])
        by_key[node.identity] = node
    if diagnostics:
        # A partial rule set cannot support prerequisite or cycle diagnostics.
        first, *remaining = diagnostics
        raise PackValidationError(*first, other_diagnostics=tuple(remaining))
    return _topology(by_key)


def validate_pack(
    manifest_bytes: bytes, files: Mapping[str, bytes], *, collect_rule_diagnostics: bool = False,
) -> ValidatedPack:
    """Validate config and store exact child bytes without resolving or granting authority."""
    body = _manifest(manifest_bytes)
    copied, documents = _file_documents(files, body["files"])
    scopes, roles = _authority(body, documents)
    actions, action_refs = _types(body, "action_types", documents, scopes, action=True)
    evidence, evidence_refs = _types(body, "evidence_types", documents, scopes, action=False)
    _validate_evidence_selections(evidence)
    schemas = [documents[name] for name in set(action_refs + evidence_refs)]
    schema_keys = {(entry["schema_id"], entry["schema_version"]) for entry in schemas}
    _check(len(schema_keys) == len(schemas), "$.files.schema_id", "SCHEMA_ID_DUPLICATE")
    order = _rules(body["rules"], documents, (actions, evidence), roles,
                   collect_diagnostics=collect_rule_diagnostics)
    references = {*action_refs, *evidence_refs, *body["rules"], _AUTHORITY}
    _check(references == documents.keys(), "$.files", "FILE_SET_MISMATCH")
    return ValidatedPack(body["pack_id"], body["version"], body[_DIGEST],
                         _encode(body), copied, order, tuple(sorted(scopes)))


def validate_publication(pack):
    """Require valid selector literals and native approval inputs for publication."""
    validate_draft_selector_formats(pack)
    documents = pack.documents
    for index, name in enumerate(pack.manifest["rules"]):
        rule = documents[name]
        if rule["operator"]["id"] == "distinct_approvals":
            _check(rule["inputs"]["approvals"] == {"source": "native_approvals"},
                   f"$.rules[{index}].inputs.approvals", "UNTRUSTED_APPROVAL_INPUT")


def validate_draft_selector_formats(pack: ValidatedPack) -> None:
    """Check rule literals in a structurally validated draft."""
    manifest, documents = pack.manifest, pack.documents
    for index, member in enumerate(manifest["rules"]):
        selector = documents[member]["selector"]
        if "environment" not in selector:
            continue
        action = manifest["action_types"][selector["action_type"]]
        shape = documents[action["schema"]]["payload"]["properties"]["environment"]
        _check(matches_string_format(selector["environment"], shape.get("format")),
               f"$.rules[{index}].selector.environment", "REFERENCE_UNKNOWN")


def _rule_members(manifest, documents):
    members = {}
    for path in manifest["rules"]:
        rule = documents[path]
        members[rule["rule_id"], rule["version"]] = rule, manifest["files"][path]
    return members


def _rule_version_change(previous, current):
    if previous is None:
        return "ADDED"
    if current is None:
        return "REMOVED"
    if previous["version"] != current["version"]:
        return "VERSION_CHANGED"
    # The catalog also hashes the canonical rule document, whose requires list
    # determines its exact RuleVersion references.
    if _encode(previous) != _encode(current):
        return "RULE_VERSION_CONTENT_CONFLICT"
    return "UNCHANGED"


def compare_rule_versions(baseline: ValidatedPack, draft: ValidatedPack) -> list[dict]:
    """Compare immutable rule identities in two validated versions of one pack."""
    _check(baseline.pack_id == draft.pack_id, "$.pack_id", "BASELINE_PACK_MISMATCH")
    _check(baseline.version < draft.version, "$.version", "BASELINE_NOT_OLDER")
    before = {identity[0]: rule for identity, (rule, _) in
              _rule_members(baseline.manifest, baseline.documents).items()}
    after = {identity[0]: rule for identity, (rule, _) in
             _rule_members(draft.manifest, draft.documents).items()}
    changes = []
    for rule_id in sorted(before.keys() | after.keys()):
        previous, current = before.get(rule_id), after.get(rule_id)
        changes.append({
            "rule_id": rule_id,
            "baseline_version": previous["version"] if previous is not None else None,
            "draft_version": current["version"] if current is not None else None,
            "change": _rule_version_change(previous, current),
        })
    return changes


def _read_member(directory, name, path, *, limit=_MAX_DOCUMENT):
    try:
        descriptor = os.open(name, _FILE_FLAGS, dir_fd=directory)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, path, "FILE_UNSAFE")
            _check(info.st_size <= limit, path, "PACK_LIMIT")
            raw = stream.read(limit + 1)
    except OSError:
        raise PackValidationError("FILE_UNSAFE", path) from None
    _check(len(raw) <= limit, path, "PACK_LIMIT")
    return raw


def _check_inventory(directory, expected, path):
    try:
        with os.scandir(directory) as entries:
            names = set()
            for entry in entries:
                _check(len(names) < _MAX_MEMBERS + 1, path, "PACK_LIMIT")
                names.add(entry.name)
    except OSError:
        raise PackValidationError("FILE_UNSAFE", path) from None
    _check(names == expected, path, "FILE_SET_MISMATCH")


def _subdirectory(directory, name):
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=directory)
    except OSError:
        raise PackValidationError("FILE_UNSAFE", "$.files") from None


def _read_files(directory, names):
    sections = {name.partition("/")[0] for name in names if "/" in name}
    _check_inventory(directory, sections | {_AUTHORITY, _MANIFEST}, "$.files")
    with ExitStack() as stack:
        folders = {"": directory}
        for section in sorted(sections):
            folder = _subdirectory(directory, section)
            stack.callback(os.close, folder)
            folders[section] = folder
            members = {name.partition("/")[2] for name in names if name.startswith(section + "/")}
            _check_inventory(folder, members, "$.files")

        files, remaining = {}, _MAX_TOTAL
        for index, name in enumerate(names):
            parent, _, leaf = name.rpartition("/")
            files[name] = _read_member(folders[parent], leaf, f"$.files[{index}]",
                                       limit=min(_MAX_DOCUMENT, remaining))
            remaining -= len(files[name])
        return files


def _open_root(path):
    direct = Path(os.path.abspath(path))
    directory = None
    try:
        directory = os.open(direct.anchor, _DIR_FLAGS)
        for part in direct.parts[1:]:
            child = os.open(part, _DIR_FLAGS, dir_fd=directory)
            os.close(directory)
            directory = child
    except (OSError, ValueError):
        if directory is not None:
            os.close(directory)
        raise PackValidationError("FILE_UNSAFE", "$") from None
    return directory


def load_pack(path: Path, *, collect_rule_diagnostics: bool = False) -> ValidatedPack:
    """Read an exact on-disk pack without following links or reading outside its root."""
    directory = _open_root(path)
    try:
        raw = _read_member(directory, _MANIFEST, "$")
        body = _manifest(raw)
        names = _file_names(body["files"])
        _check_member_references(body, names)
        return validate_pack(raw, _read_files(directory, names),
                             collect_rule_diagnostics=collect_rule_diagnostics)
    finally:
        os.close(directory)
