"""Validate a pack action at intake, before any decision or effect."""

from dataclasses import dataclass
import json

from proofgate.commands import CommandRejected
from proofgate_packs import PackValidationError
from proofgate_resolution.model import ResolveSource

from .canonical import reconcile_quote_in_scope
from .model import PurchaseInput, _PURCHASE_FIELDS
from .pack_payload import _action_schema, canonicalize_pack_payload


@dataclass(frozen=True)
class ActivePackExpectation:
    """Server-side publication selected when the offline tools were compiled."""

    version: int
    digest: str
    publication_id: str


@dataclass(frozen=True)
class ProposePackAction:
    pack_id: str
    scope_id: str
    action_type: str
    payload: bytes
    catalog_expectation: ActivePackExpectation | None = None


@dataclass(frozen=True)
class ReplacePackAction:
    action_id: str
    scope_id: str
    expected_revision: int
    expected_hash: str
    payload: bytes


def require_action_contract(pack, action):
    """Resolve the exact typed action contract for an already-bound revision."""
    try:
        adapter, schema = _action_schema(pack, action.action_type, action.scope_id)
    except PackValidationError as error:
        raise CommandRejected("ACTION_SCHEMA_MISMATCH") from error
    if (pack.pack_id, schema["schema_id"], schema["schema_version"]) != (
        action.pack_id, action.schema_id, action.schema_version,
    ):
        raise CommandRejected("ACTION_SCHEMA_MISMATCH")
    return schema, adapter


def _require_version(resolution, source_id, scope_id, kind, pinned=None):
    bundle = resolution.run(ResolveSource(source_id, scope_id, kind, pinned))
    if bundle.requirements[0].resolution.status != "RESOLVED":
        raise CommandRejected("REFERENCE_MISSING")


def _reconcile_purchase(body, scope_id, reader, resolution):
    purchase = PurchaseInput.from_mapping({name: body[name] for name in _PURCHASE_FIELDS})
    pinned = reader.version(purchase.quote_version_id)
    if pinned is None or pinned.kind != "QUOTE":
        raise CommandRejected("REFERENCE_MISSING")
    _require_version(resolution, pinned.source_id, purchase.scope_id, "QUOTE", purchase.quote_version_id)
    _require_version(resolution, purchase.supplier_id, purchase.scope_id, "SUPPLIER")
    quote = reconcile_quote_in_scope(reader.history, purchase, scope_id)
    if json.loads(quote.canonical_payload) != body:
        raise CommandRejected("QUOTE_MISMATCH")


def prepare_pack_action(pack, *, action_type, scope_id, payload, reader, resolution):
    try:
        record = canonicalize_pack_payload(pack, action_type=action_type, scope_id=scope_id, payload=payload)
    except PackValidationError as error:
        raise CommandRejected(error.code) from error
    if (record.schema_id, record.schema_version) == ("proofgate.purchase.v1", 1):
        _reconcile_purchase(json.loads(record.canonical_payload)["payload"], scope_id, reader, resolution)
    return record
