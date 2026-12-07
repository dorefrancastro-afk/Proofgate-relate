"""Reconcile an exact quote using the same canonicalizer as persisted revisions."""

from dataclasses import replace
import json

from proofgate.commands import CommandRejected
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.procurement import CanonicalPurchase

from .model import PurchaseInput, _canonical_input, _exact_mapping, _parse_lines


_QUOTE_FIELDS = {"supplier_id", "currency", "lines", "amount_cents"}


def canonicalize_purchase(purchase: PurchaseInput) -> CanonicalPurchase:
    if not isinstance(purchase, PurchaseInput):
        raise ValueError("Expected a typed purchase")
    return _canonical_input(purchase)


def _unique_json_fields(pairs: list[tuple[str, object]]) -> dict:
    decoded = dict(pairs)
    if len(decoded) != len(pairs):
        raise ValueError("Duplicate fields in quote")
    return decoded


def _canonical_quote(raw_content: str, purchase: PurchaseInput) -> CanonicalPurchase:
    try:
        quote = _exact_mapping(json.loads(raw_content, object_pairs_hook=_unique_json_fields), _QUOTE_FIELDS)
        quoted_input = replace(
            purchase, supplier_id=quote["supplier_id"], currency=quote["currency"],
            lines=_parse_lines(quote["lines"]),
        )
        canonical = canonicalize_purchase(quoted_input)
        amount = quote["amount_cents"]
        if type(amount) is not int or amount != canonical.amount_cents:
            raise ValueError("Stored quote amount does not reconcile")
        return canonical
    except (TypeError, ValueError) as error:
        raise CommandRejected("QUOTE_INVALID") from error


def _supplier_version(history: History, ref: Ref, supplier: Ref, scope_id: str) -> bool:
    version = history.require(ref)
    if version.get("source_id") != supplier.id:
        raise CommandRejected("INTEGRITY_ERROR")
    return version.get("kind") == "SUPPLIER" and version.get("scope_id") in (None, scope_id)


def _require_supplier(history: History, supplier_id: str, scope_id: str) -> None:
    supplier = Ref("Source", supplier_id)
    history.require(supplier)
    versions = history.links(supplier, "HAS_VERSION")
    if not any(_supplier_version(history, link.target, supplier, scope_id) for link in versions):
        raise CommandRejected("REFERENCE_MISSING")


def _linked_quote(history: History, quote_id: str, scope_id: str) -> dict:
    quote_ref = Ref("SourceVersion", quote_id)
    quote = history.require(quote_ref)
    if quote.get("kind") != "QUOTE" or quote.get("scope_id") not in (None, scope_id):
        raise CommandRejected("REFERENCE_MISSING")
    source_id = quote.get("source_id")
    if not isinstance(source_id, str) or not source_id:
        raise CommandRejected("INTEGRITY_ERROR")
    owner = Ref("Source", source_id)
    if Link("HAS_VERSION", quote_ref) not in history.links(owner, "HAS_VERSION"):
        raise CommandRejected("INTEGRITY_ERROR")
    return quote


def reconcile_quote(history: History, purchase: PurchaseInput) -> CanonicalPurchase:
    """Check referenced evidence and content in the legacy scope registry."""
    return _reconcile_quote(history, purchase, None)


def reconcile_quote_in_scope(history: History, purchase: PurchaseInput, scope_id: str) -> CanonicalPurchase:
    """Compare stored quote bytes after the caller has established the active scope."""
    return _reconcile_quote(history, purchase, scope_id)


def _reconcile_quote(history, purchase, catalog_scope):
    canonical = canonicalize_purchase(purchase)
    payload = json.loads(canonical.canonical_payload)
    scope_id = payload["scope_id"]
    if catalog_scope is None:
        if not history.find("ScopeRegistry", {"scope_id": scope_id}):
            raise CommandRejected("REFERENCE_MISSING")
    elif catalog_scope != scope_id:
        raise CommandRejected("REFERENCE_MISSING")
    _require_supplier(history, payload["supplier_id"], scope_id)
    quote = _linked_quote(history, payload["quote_version_id"], scope_id)
    quoted = _canonical_quote(quote.get("raw_content"), purchase)
    if quoted.canonical_payload != canonical.canonical_payload:
        raise CommandRejected("QUOTE_MISMATCH")
    return canonical
