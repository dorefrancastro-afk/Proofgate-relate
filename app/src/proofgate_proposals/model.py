"""Typed PG-08 inputs, with full validation at the mapping boundary."""

from collections.abc import Mapping
from dataclasses import dataclass

from proofgate_graph.procurement import PurchaseLine, PurchaseProposal, canonical_purchase


_PURCHASE_FIELDS = {"order_id", "scope_id", "supplier_id", "quote_version_id", "currency", "lines"}
_LINE_FIELDS = {"line_id", "description", "quantity", "unit_price_cents"}


def _exact_mapping(value, fields: set[str]) -> Mapping:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError("Input fields do not match the purchase contract")
    return value


def _parse_lines(value) -> tuple[PurchaseLine, ...]:
    if not isinstance(value, list) or not value:
        raise ValueError("Purchase lines must be a nonempty list")
    return tuple(PurchaseLine(**_exact_mapping(line, _LINE_FIELDS)) for line in value)


@dataclass(frozen=True)
class PurchaseInput:
    order_id: str
    scope_id: str
    supplier_id: str
    quote_version_id: str
    currency: str
    lines: tuple[PurchaseLine, ...]

    @classmethod
    def from_mapping(cls, mapping: Mapping) -> "PurchaseInput":
        """Parse user fields and reject invalid values before a command is submitted."""
        fields = dict(_exact_mapping(mapping, _PURCHASE_FIELDS))
        fields["lines"] = _parse_lines(fields["lines"])
        purchase = cls(**fields)
        _canonical_input(purchase)
        return purchase

    def to_proposal(self, proposal_id: str, action_revision: int, run_id: str) -> PurchaseProposal:
        return PurchaseProposal(
            proposal_id=proposal_id, action_revision=action_revision, run_id=run_id,
            order_id=self.order_id, scope_id=self.scope_id, supplier_id=self.supplier_id,
            quote_version_id=self.quote_version_id, currency=self.currency, lines=self.lines,
        )


def _canonical_input(purchase: PurchaseInput):
    # The canonical bytes exclude proposal ID, revision and run. None of these
    # temporary metadata values is returned to a caller or persisted.
    return canonical_purchase(purchase.to_proposal("", 1, ""))


@dataclass(frozen=True)
class CreateProposal:
    purchase: PurchaseInput


@dataclass(frozen=True)
class ReplaceProposal:
    proposal_id: str
    expected_revision: int
    expected_payload_hash: str
    purchase: PurchaseInput


@dataclass(frozen=True)
class CancelAction:
    action_id: str


@dataclass(frozen=True)
class ReadProposalChange:
    request_id: str
