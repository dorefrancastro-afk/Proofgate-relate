"""Inspect declared pack selectors without a catalog, authority or runtime."""

from .manifest import ValidatedPack, _rule_members
from .registry import matches_string_format


def select_rules(
    pack: ValidatedPack, *, action_type: str, scope_id: str, environment: str | None = None,
    require_string_environment_schema: bool = False,
):
    manifest, documents = pack.manifest, pack.documents
    entry = manifest["action_types"].get(action_type)
    if entry is None or scope_id not in entry["scopes"]:
        return (), (), ("ACTION_TYPE_UNAVAILABLE",)
    schema = documents[entry["schema"]]["payload"]["properties"].get("environment")
    if environment is not None and (
        not isinstance(environment, str) or schema is None
        or (require_string_environment_schema and schema["type"] != "string")
        or (schema["type"] == "string" and not matches_string_format(environment, schema.get("format")))
        or ("enum" in schema and environment not in schema["enum"])
    ):
        return (), (), ("SELECTOR_INPUT_INVALID",)
    members = _rule_members(manifest, documents)
    applicable, rejected = [], []
    for rule_id, version in pack.rule_order:
        rule, _ = members[rule_id, version]
        selector = rule["selector"]
        if selector["action_type"] != action_type or scope_id not in selector["scopes"]:
            continue
        identity = {"rule_id": rule_id, "version": version}
        required_environment = selector.get("environment")
        if required_environment is None or required_environment == environment:
            applicable.append(identity)
        else:
            reason = "SELECTOR_INPUT_UNAVAILABLE" if environment is None else "ENVIRONMENT_MISMATCH"
            rejected.append(identity | {"reason": reason})
    if any(item["reason"] == "SELECTOR_INPUT_UNAVAILABLE" for item in rejected):
        reasons = ("SELECTOR_INPUT_UNAVAILABLE",)
    else:
        reasons = () if applicable else ("NO_APPLICABLE_RULES",)
    return tuple(applicable), tuple(rejected), reasons


def describe_draft_selection(pack: ValidatedPack, *, action_type: str, scope_id: str, environment: str | None = None):
    """Describe a structural match, including the exact files and declared prerequisites."""
    matches, rejected, reasons = select_rules(
        pack, action_type=action_type, scope_id=scope_id, environment=environment,
        require_string_environment_schema=True,
    )
    report = {"authority": "NOT_CHECKED", "publication": "NOT_CHECKED", "reasons": reasons}
    if reasons and reasons != ("NO_APPLICABLE_RULES",):
        return report | {"status": "DRAFT_SELECTION_INCOMPLETE", "applicable_rules": None,
                         "rejected_selectors": ()}

    members = _rule_members(pack.manifest, pack.documents)
    applicable = []
    for identity in matches:
        rule, digest = members[identity["rule_id"], identity["version"]]
        requires = [{"rule_id": item["id"], "version": item["version"]} for item in rule["requires"]]
        applicable.append(identity | {"sha256": digest, "requires": requires})
    status = "DRAFT_SELECTORS_MATCHED" if matches else "DRAFT_NO_APPLICABLE_RULES"
    return report | {"status": status, "applicable_rules": applicable, "rejected_selectors": rejected}
