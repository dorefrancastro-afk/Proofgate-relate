"""Deterministic checks over explicit purchase and source-version evidence."""

from dataclasses import dataclass
import json

from proofgate_graph.commands import SourceVersionRecord
from proofgate_graph.history import Ref
from proofgate_graph.procurement import _int64
from proofgate_graph.repository import _content_hash
from proofgate_proposals.canonical import _canonical_quote, _unique_json_fields, canonicalize_purchase
from proofgate_proposals.model import PurchaseInput, _PURCHASE_FIELDS
from proofgate_provenance.contracts import _source_ref
from proofgate_resolution.model import SourceResolution


_CANONICAL_FIELDS = _PURCHASE_FIELDS | {"schema_version", "amount_cents"}
_PURCHASE_SCHEMA = "proofgate.purchase.v1"
_SOURCE_STATES = {"RESOLVED", "REVOKED", "EXPIRED"}


@dataclass(frozen=True)
class RuleCheck:
    outcome: str
    observed_value: object = None
    required_value: object = None
    input_refs: tuple[Ref, ...] = ()
    reason_codes: tuple[str, ...] = ()


def _check(outcome: str, observed=None, required=None, *, ref=None, reasons=()) -> RuleCheck:
    return RuleCheck(
        outcome, observed, required, (ref,) if ref is not None else (),
        tuple(sorted(set(reasons))),
    )


def _unknown(reason, *, ref=None) -> RuleCheck:
    return _check("UNKNOWN", ref=ref, reasons=(reason,))


def _purchase(payload: dict) -> PurchaseInput:
    if not isinstance(payload, dict) or payload.keys() != _CANONICAL_FIELDS:
        raise ValueError("Invalid persisted purchase fields")
    if payload["schema_version"] != _PURCHASE_SCHEMA:
        raise ValueError("Unknown persisted purchase schema")
    _int64(payload["amount_cents"])
    return PurchaseInput.from_mapping({field: payload[field] for field in _PURCHASE_FIELDS})


def _same_canonical(payload: dict, canonical) -> bool:
    return json.loads(canonical.canonical_payload) == payload


def check_amount(payload: dict, stored_amount: int) -> RuleCheck:
    """Recompute centavos using the shared canonical purchase contract."""
    try:
        stored_amount = _int64(stored_amount)
        canonical = canonicalize_purchase(_purchase(payload))
    except (KeyError, TypeError, ValueError):
        return _unknown("PAYLOAD_INVALID")
    if canonical.amount_cents != stored_amount or not _same_canonical(payload, canonical):
        return _check("UNKNOWN", stored_amount, canonical.amount_cents, reasons=("PAYLOAD_CHANGED",))
    return _check("PASS", stored_amount, canonical.amount_cents)


def required_approvals(amount_cents: int, threshold_cents: int) -> int:
    """Apply the strict threshold of the resolved policy."""
    return 2 if _int64(amount_cents) > _int64(threshold_cents, minimum=0) else 1


def _source_unknown(resolution: SourceResolution | None) -> RuleCheck:
    if resolution is None:
        return _unknown("EVIDENCE_MISSING")
    fallback = {
        "CONFLICT": "SOURCE_CONFLICT", "MISSING": "EVIDENCE_MISSING",
        "UNAUTHORIZED": "SOURCE_UNAUTHORIZED", "UNKNOWN": "COVERAGE_INCOMPLETE",
    }
    reasons = resolution.reasons or (fallback.get(resolution.status, "EVIDENCE_MISSING"),)
    return _check("UNKNOWN", resolution.status, reasons=reasons)


def _matches_resolution(version: SourceVersionRecord, resolution: SourceResolution, ref: Ref) -> bool:
    if version.source_version_id != ref.id:
        return False
    if resolution.source_id is not None:
        return version.source_id == resolution.source_id
    alternatives = resolution.logical_source_ids
    return not alternatives or version.source_id in alternatives


def _matches_requested(version, kind, source_id, version_id):
    return (
        version.kind == kind
        and source_id in (None, version.source_id)
        and version_id in (None, version.source_version_id)
    )


def _content_matches(version):
    content = version.raw_content
    return isinstance(content, str) and _content_hash(content) == version.content_hash


def _content_problem(payload, version):
    if version.scope_id not in (None, payload.get("scope_id")):
        return "SOURCE_SCOPE_MISMATCH"
    if not _content_matches(version):
        return "EVIDENCE_INTEGRITY"
    return None


def _bound_version(
    payload: dict, resolution: SourceResolution | None, version: SourceVersionRecord | None,
    kind: str, *, source_id: str | None = None, version_id: str | None = None,
) -> Ref | RuleCheck:
    if resolution is None or resolution.status not in _SOURCE_STATES:
        return _source_unknown(resolution)
    ref = _source_ref(resolution)
    if ref is None or version is None:
        return _unknown("EVIDENCE_MISSING")
    if not _matches_resolution(version, resolution, ref) or not _matches_requested(version, kind, source_id, version_id):
        return _unknown("EVIDENCE_INTEGRITY")
    problem = _content_problem(payload, version)
    return _unknown(problem) if problem is not None else ref


def _terminal_check(resolution: SourceResolution, ref: Ref, *, revoked: str) -> RuleCheck | None:
    if resolution.status == "EXPIRED":
        return _check("FAIL", "EXPIRED", "RESOLVED", ref=ref, reasons=("SOURCE_EXPIRED",))
    if resolution.status == "REVOKED":
        return _check("FAIL", "REVOKED", "RESOLVED", ref=ref, reasons=(revoked,))
    return None


def _document(version: SourceVersionRecord) -> dict:
    data = json.loads(version.raw_content, object_pairs_hook=_unique_json_fields)
    if not isinstance(data, dict):
        raise ValueError("Expected structured source data")
    return data


def check_policy(
    payload: dict, resolution: SourceResolution | None, version: SourceVersionRecord | None,
) -> RuleCheck:
    ref = _bound_version(payload, resolution, version, "POLICY")
    if isinstance(ref, RuleCheck):
        return ref
    if resolution.status != "RESOLVED":
        return _check("UNKNOWN", resolution.status, ref=ref, reasons=resolution.reasons or ("EVIDENCE_MISSING",))
    try:
        policy = _document(version)
        if policy["scope_id"] != payload["scope_id"]:
            return _unknown("SOURCE_SCOPE_MISMATCH", ref=ref)
        amount, threshold = payload["amount_cents"], policy["second_approval_above_cents"]
        required = required_approvals(amount, threshold)
    except (KeyError, TypeError, ValueError):
        return _unknown("POLICY_EVIDENCE_INVALID", ref=ref)
    observed = {"amount_cents": amount, "second_approval_above_cents": threshold}
    return _check("PASS", observed, required, ref=ref)


def check_quote(
    payload: dict, resolution: SourceResolution | None, version: SourceVersionRecord | None,
) -> RuleCheck:
    try:
        purchase = _purchase(payload)
        canonical = canonicalize_purchase(purchase)
    except (KeyError, TypeError, ValueError):
        return _unknown("PAYLOAD_INVALID")
    if not _same_canonical(payload, canonical):
        return _unknown("PAYLOAD_CHANGED")
    ref = _bound_version(payload, resolution, version, "QUOTE", version_id=purchase.quote_version_id)
    if isinstance(ref, RuleCheck):
        return ref
    terminal = _terminal_check(resolution, ref, revoked="QUOTE_REVOKED")
    if terminal is not None:
        return terminal
    try:
        quoted = _canonical_quote(version.raw_content, purchase)
    except (TypeError, ValueError):
        return _unknown("QUOTE_EVIDENCE_INVALID", ref=ref)
    if quoted.canonical_payload != canonical.canonical_payload:
        return _check("FAIL", quoted.payload_hash, canonical.payload_hash, ref=ref, reasons=("QUOTE_MISMATCH",))
    return _check("PASS", quoted.payload_hash, canonical.payload_hash, ref=ref)


def _supplier_id(payload):
    identity = payload.get("supplier_id") if isinstance(payload, dict) else None
    return identity if isinstance(identity, str) and identity else None


def _document_field(version, key):
    try:
        return _document(version).get(key)
    except (TypeError, ValueError):
        return None


def check_supplier(
    payload: dict, resolution: SourceResolution | None, version: SourceVersionRecord | None,
) -> RuleCheck:
    supplier = _supplier_id(payload)
    if supplier is None:
        return _unknown("PAYLOAD_INVALID")
    ref = _bound_version(payload, resolution, version, "SUPPLIER", source_id=supplier)
    if isinstance(ref, RuleCheck):
        return ref
    terminal = _terminal_check(resolution, ref, revoked="SUPPLIER_REVOKED")
    if terminal is not None:
        return terminal
    enabled = _document_field(version, "enabled")
    if type(enabled) is not bool:
        return _unknown("SUPPLIER_EVIDENCE_INVALID", ref=ref)
    if not enabled:
        return _check("FAIL", False, True, ref=ref, reasons=("SUPPLIER_DISABLED",))
    return _check("PASS", True, True, ref=ref)


def check_certificate(
    payload: dict, resolution: SourceResolution | None, version: SourceVersionRecord | None,
) -> RuleCheck:
    supplier = _supplier_id(payload)
    if supplier is None:
        return _unknown("PAYLOAD_INVALID")
    ref = _bound_version(payload, resolution, version, "CERTIFICATE")
    if isinstance(ref, RuleCheck):
        return ref
    terminal = _terminal_check(resolution, ref, revoked="CERTIFICATE_REVOKED")
    if terminal is not None:
        return terminal
    certified_supplier = _document_field(version, "supplier_id")
    if not isinstance(certified_supplier, str) or not certified_supplier:
        return _unknown("CERTIFICATE_EVIDENCE_INVALID", ref=ref)
    if certified_supplier != supplier:
        return _check(
            "FAIL", certified_supplier, supplier, ref=ref, reasons=("CERTIFICATE_SUPPLIER_MISMATCH",),
        )
    return _check("PASS", certified_supplier, supplier, ref=ref)
