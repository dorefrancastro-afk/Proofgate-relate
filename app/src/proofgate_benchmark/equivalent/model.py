"""Generated equivalent-engine fixtures; no external tools or production authority."""

from hashlib import sha256
import json

GROUPS = 8
KINDS = ("ATTESTED_BY", "DERIVED_FROM", "SUPPLIED_BY")
TYPES = ("Assertion", "Artifact", "Supplier")
OPEN_END = 2**31 - 1
POLICY = {1: 650, 2: 650, 3: 500}


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def lane(group):
    route = [(f"{kind}-{group}", kind) for kind in TYPES[: (group + 3) % 4]]
    return [*route, (f"source-{group}", "Source")]


def action_count(node_count):
    # Initial groups contain one source, one version and zero through three path intermediates.
    # A policy and an execution grant are the two remaining shared records.
    return node_count - sum(len(lane(g)) + 1 for g in range(GROUPS)) - 2


def binding(action):
    return digest(["fictional-purchase", action, amount(action), action % GROUPS])


def amount(action):
    return action * 37 % 1000


def accepted(price, valid, threshold):
    return bool(valid) and price <= threshold


def expected(action, cut):
    return accepted(amount(action), cut != 2 or action % GROUPS != 0, POLICY[cut])


def version_at(group, cut):
    return f"v-{group}-{cut if group == 0 else 1}"


def trace_oracle(action, cut):
    route = lane(action % GROUPS)
    return {
        "action": action,
        "cut": cut,
        "path": [str(action), *(v for v, _ in route)],
        "kinds": ["REQUIRES", *KINDS[: len(route) - 1]],
        "version": version_at(action % GROUPS, cut),
        "policy": "p2" if cut == 3 else "p1",
        "allow": expected(action, cut),
    }


def journal_rows(cut, mode, outcomes):
    for action, witness, allowed in outcomes:
        yield {"action": action, "cut": cut, "mode": mode, "version": witness, "allow": bool(allowed)}
