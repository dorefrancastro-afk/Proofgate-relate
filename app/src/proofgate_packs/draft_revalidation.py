"""Prepare recheck candidates from two validated drafts without evaluation or store access."""

from unicodedata import normalize

from .manifest import ValidatedPack
from .selection import describe_draft_selection


def _incomplete(reason):
    return {
        "status": "DRAFT_RECHECK_INCOMPLETE", "reuse": "NOT_EVALUATED",
        "recompute_checks": None, "removed_checks": None, "reasons": [reason],
    }


def _non_rule_contract(pack):
    manifest = pack.manifest
    rules = set(manifest.pop("rules"))
    for key in ("version", "manifest_sha256", "files"):
        manifest.pop(key)
    return manifest, {path: raw for path, raw in pack.files if path not in rules}


def _has_exact_environment(pack, action_type, environment):
    action = pack.manifest["action_types"].get(action_type)
    if action is None:
        return False
    payload = pack.documents[action["schema"]]["payload"]
    if environment is None:
        return "environment" not in payload["required"]
    # The shared selector checks schema type, format, and enum for both drafts.
    # Planning additionally requires the exact input, without NFC coercion.
    return type(environment) is str and environment == normalize("NFC", environment)


def _key(row):
    return row["rule_id"], row["version"]


def _closed_selection(rules):
    seen = set()
    for rule in rules:
        if any(_key(required) not in seen for required in rule["requires"]):
            return False
        seen.add(_key(rule))
    return True


def _schedule(before, after):
    previous = {rule["rule_id"]: rule for rule in before}
    retained = {rule["rule_id"] for rule in after}
    affected, recompute = set(), []
    for rule in after:
        prior = previous.get(rule["rule_id"])
        prerequisites = [required for required in rule["requires"] if _key(required) in affected]
        if prior is None:
            reason = "RULE_ADDED_TO_SELECTION"
        elif prior["version"] != rule["version"]:
            reason = "RULE_VERSION_CHANGED"
        else:
            continue
        affected.add(_key(rule))
        recompute.append(rule | {
            "previous_version": prior["version"] if prior is not None else None,
            "reason": reason, "affected_prerequisites": prerequisites,
        })
    removed = [rule for rule in before if rule["rule_id"] not in retained]
    return recompute, removed


def prepare_draft_revalidation(
    baseline: ValidatedPack | None, draft: ValidatedPack, comparison: dict,
    *, action_type: str, scope_id: str, environment: str | None,
) -> dict:
    """Project applicability from the CLI comparison of this exact validated draft pair."""
    if baseline is None:
        return _incomplete("BASELINE_UNAVAILABLE")
    if comparison["status"] == "DRAFT_RULE_VERSION_CONFLICT":
        return _incomplete("RULE_VERSION_CONTENT_CONFLICT")
    if any(rule["change"] == "VERSION_CHANGED" and rule["draft_version"] < rule["baseline_version"]
           for rule in comparison["rules"]):
        return _incomplete("RULE_VERSION_REGRESSED")
    if _non_rule_contract(baseline) != _non_rule_contract(draft):
        return _incomplete("NON_RULE_CONTRACT_CHANGED")
    if not _has_exact_environment(draft, action_type, environment):
        return _incomplete("SELECTOR_CONTEXT_UNPROVEN")

    context = {"action_type": action_type, "scope_id": scope_id, "environment": environment}
    before = describe_draft_selection(baseline, **context)["applicable_rules"]
    after = describe_draft_selection(draft, **context)["applicable_rules"]
    if before is None or after is None:
        return _incomplete("SELECTOR_CONTEXT_UNPROVEN")
    if not _closed_selection(before) or not _closed_selection(after):
        return _incomplete("RULE_PREREQUISITE_SELECTION_UNPROVEN")
    recompute, removed = _schedule(before, after)
    return {
        "status": "DRAFT_RECHECK_PLAN", "reuse": "NOT_EVALUATED",
        "recompute_checks": recompute, "removed_checks": removed, "reasons": [],
    }
