"""Closed configuration contracts shared with the later policy compiler.

This registry describes inputs and parameters without executing an operator.
"""

from dataclasses import dataclass
from functools import partial
from types import MappingProxyType

from proofgate.value_formats import hex_digest, utc_time


CORE_CONTRACT_VERSION = 1
OPERATOR_REGISTRY_VERSION = 1
SIMULATION_ADAPTERS = frozenset({("simulated_purchase", 1), ("simulated_deployment", 1)})
# This catalog entry supports validation and verification only. It has no executor.
ADAPTERS = SIMULATION_ADAPTERS | {("verification_only", 1)}
UNITS = frozenset({"count", "usd_cents", "percent"})
_FORMAT_VALIDATORS = {
    "sha256": partial(hex_digest, size=64),
    "git_sha": partial(hex_digest, size=40),
    "utc_datetime": utc_time,
}
FORMATS = frozenset(_FORMAT_VALIDATORS)
ORIGINS = frozenset({"fictional_fixture", "project_owned"})

ROLE_OPERATIONS = MappingProxyType({
    "agent": frozenset({"READ", "PROPOSE", "VERIFY"}),
    "operator": frozenset({"PROPOSE", "VERIFY", "REVALIDATE", "CANCEL", "EXECUTE"}),
    "approver": frozenset({"APPROVE", "REVOKE_APPROVAL"}),
    "engineering": frozenset({"APPROVE", "REVOKE_APPROVAL"}),
    "security": frozenset({"APPROVE", "REVOKE_APPROVAL"}),
    "publisher": frozenset({"PUBLISH_SOURCE", "REVOKE_SOURCE", "PUBLISH_PACK", "PUBLISH_POLICY"}),
    "reviewer": frozenset({"READ", "EXPORT"}),
})


def matches_string_format(value: str, name: str | None) -> bool:
    if name is None:
        return True
    validator = _FORMAT_VALIDATORS.get(name)
    if validator is None:
        return False
    try:
        validator(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class OperatorSignature:
    inputs: tuple[tuple[str, str], ...]
    parameters: tuple[tuple[str, str], ...] = ()
    compare_types: bool = False


OPERATORS = MappingProxyType({
    ("exists", 1): OperatorSignature((("value", "any"),)),
    ("equals", 1): OperatorSignature((("left", "any"), ("right", "any")), compare_types=True),
    ("gt_int", 1): OperatorSignature((("observed", "integer"),), (("threshold", "integer"), ("unit", "unit"))),
    ("gte_int", 1): OperatorSignature((("observed", "integer"),), (("minimum", "integer"), ("unit", "unit"))),
    ("lte_int", 1): OperatorSignature((("observed", "integer"),), (("maximum", "integer"), ("unit", "unit"))),
    ("sum_products_int", 1): OperatorSignature(
        (("items", "array"), ("total", "integer")),
        (("quantity_field", "identifier"), ("unit_price_field", "identifier"), ("unit", "unit")),
    ),
    ("valid_at", 1): OperatorSignature((("valid_from", "datetime"), ("valid_to", "datetime"))),
    ("state_in", 1): OperatorSignature((("observed", "state"),), (("allowed", "states"),)),
    ("binding_matches", 1): OperatorSignature(
        (("observed", "any"), ("required", "any")), compare_types=True,
    ),
    ("distinct_approvals", 1): OperatorSignature(
        (("approvals", "array"),), (("minimum", "positive_integer"), ("roles", "roles")),
    ),
    ("required_dependency", 1): OperatorSignature((("value", "any"),)),
})
