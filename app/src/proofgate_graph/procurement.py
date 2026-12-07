"""Immutable purchase content, action targets and approval history."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from unicodedata import normalize

from proofgate.commands import CommandRejected

from .history import History, Link, Ref
from .validation import utc_time


_SCHEMA_VERSION = "proofgate.purchase.v1"
_MAX_INT64 = 2**63 - 1
_PAYLOAD_IDS = ("order_id", "scope_id", "supplier_id", "quote_version_id")
_HASH_CHARS = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class PurchaseLine:
    line_id: str
    description: str
    quantity: int
    unit_price_cents: int


@dataclass(frozen=True)
class PurchaseProposal:
    proposal_id: str
    action_revision: int
    order_id: str
    scope_id: str
    supplier_id: str
    quote_version_id: str
    currency: str
    lines: tuple[PurchaseLine, ...]
    run_id: str


@dataclass(frozen=True)
class CanonicalPurchase:
    canonical_payload: str
    payload_hash: str
    amount_cents: int


@dataclass(frozen=True)
class Action:
    action_id: str
    proposal_id: str
    action_revision: int
    scope_revision_id: str | None = None


@dataclass(frozen=True)
class Approval:
    approval_id: str
    proposal_id: str
    action_id: str
    action_revision: int
    payload_hash: str
    actor_id: str
    authority_version_id: str
    intent: str
    valid_from: str
    valid_to: str | None
    knowledge_cutoff_sequence: int


@dataclass(frozen=True)
class ProposalByRevision:
    proposal_id: str
    action_revision: int


@dataclass(frozen=True)
class ProposalRevisions:
    proposal_id: str


@dataclass(frozen=True)
class ApprovalsForAction:
    action_id: str


def _text(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("Expected a nonempty string")
    return value


def _int64(value: int, minimum: int = 1) -> int:
    if type(value) is not int or not minimum <= value <= _MAX_INT64:
        raise ValueError("Integer outside the permitted signed64 range")
    return value


def _json_text(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def proposal_ref(proposal_id: str, action_revision: int) -> Ref:
    """Identify exactly one revision while retaining the logical proposal ID."""
    identity = _json_text([_text(proposal_id), _int64(action_revision)]).encode("utf-8")
    return Ref("PurchaseProposal", sha256(identity).hexdigest())


def _canonical_line(line: PurchaseLine) -> PurchaseLine:
    if not isinstance(line, PurchaseLine) or not isinstance(line.description, str):
        raise ValueError("Expected a purchase line with a description")
    return PurchaseLine(
        normalize("NFC", _text(line.line_id)),
        normalize("NFC", line.description),
        _int64(line.quantity),
        _int64(line.unit_price_cents),
    )


def _canonical_lines(raw_lines: tuple[PurchaseLine, ...]) -> tuple[tuple[PurchaseLine, ...], int]:
    if not isinstance(raw_lines, tuple) or not raw_lines:
        raise ValueError("Purchase lines must be a nonempty tuple")
    lines = tuple(_canonical_line(line) for line in raw_lines)
    if len({line.line_id for line in lines}) != len(lines):
        raise ValueError("Purchase lines must have unique IDs")
    subtotals = (_int64(line.quantity * line.unit_price_cents) for line in lines)
    return lines, _int64(sum(subtotals))


def canonical_purchase(proposal: PurchaseProposal) -> CanonicalPurchase:
    """Calculate the total and hash the canonical business payload."""
    _int64(proposal.action_revision)
    if proposal.currency != "USD":
        raise ValueError("Purchase currency must be USD")
    lines, amount = _canonical_lines(proposal.lines)
    payload = {
        **{name: normalize("NFC", _text(getattr(proposal, name))) for name in _PAYLOAD_IDS},
        "schema_version": _SCHEMA_VERSION,
        "currency": proposal.currency,
        "lines": [asdict(line) for line in lines],
        "amount_cents": amount,
    }
    body = _json_text(payload)
    return CanonicalPurchase(body, sha256(body.encode("utf-8")).hexdigest(), amount)


def _insert_proposal(history: History, proposal: PurchaseProposal) -> dict:
    identity = proposal_ref(proposal.proposal_id, proposal.action_revision)
    canonical = canonical_purchase(proposal)
    payload = json.loads(canonical.canonical_payload)
    fields = {
        **{name: payload[name] for name in _PAYLOAD_IDS},
        **asdict(canonical),
        "schema_version": _SCHEMA_VERSION,
        "currency": proposal.currency,
        "proposal_id": proposal.proposal_id,
        "action_revision": proposal.action_revision,
        "run_id": _text(proposal.run_id),
    }
    with history.transaction():
        _require_proposal_inputs(history, fields)
        links = (Link("PREPARED_BY", Ref("AgentRun", proposal.run_id)),)
        return history.insert(identity, fields, links)


def _require_proposal_inputs(history: History, fields: dict) -> None:
    history.require(Ref("Source", fields["supplier_id"]))
    quote = history.require(Ref("SourceVersion", fields["quote_version_id"]))
    if quote.get("kind") != "QUOTE" or quote.get("scope_id") not in (None, fields["scope_id"]):
        raise CommandRejected("REFERENCE_MISSING")
    if not history.find("ScopeRegistry", {"scope_id": fields["scope_id"]}):
        raise CommandRejected("REFERENCE_MISSING")


def _verified_proposal(history: History, identity: Ref, record: dict) -> dict:
    try:
        payload = json.loads(record["canonical_payload"])
        proposal = PurchaseProposal(
            proposal_id=record["proposal_id"], action_revision=record["action_revision"],
            **{name: record[name] for name in _PAYLOAD_IDS},
            currency=record["currency"],
            lines=tuple(PurchaseLine(**line) for line in payload["lines"]),
            run_id=_text(record["run_id"]),
        )
        canonical = canonical_purchase(proposal)
        if proposal_ref(proposal.proposal_id, proposal.action_revision) != identity:
            raise ValueError("Revision identity mismatch")
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    if record.get("schema_version") != _SCHEMA_VERSION or any(
        record.get(name) != value for name, value in asdict(canonical).items()
    ):
        raise CommandRejected("INTEGRITY_ERROR")
    prepared = (Link("PREPARED_BY", Ref("AgentRun", proposal.run_id)),)
    if history.links(identity, "PREPARED_BY") != prepared:
        raise CommandRejected("INTEGRITY_ERROR")
    return record


def _read_proposal(history: History, query: ProposalByRevision) -> dict | None:
    identity = proposal_ref(query.proposal_id, query.action_revision)
    with history.read():
        record = history.get(identity)
        if record is None:
            return None
        return _verified_proposal(history, identity, record)


def _proposal_history(history: History, query: ProposalRevisions) -> tuple[dict, ...]:
    identity = _text(query.proposal_id)
    with history.read():
        records = history.find("PurchaseProposal", {"proposal_id": identity}, order_by="action_revision")
        results = []
        for record in records:
            revision_id = record.get("proposal_revision_id")
            if not isinstance(revision_id, str) or not revision_id:
                raise CommandRejected("INTEGRITY_ERROR")
            results.append(_verified_proposal(history, Ref("PurchaseProposal", revision_id), record))
        return tuple(results)


def _insert_action(history: History, action: Action) -> dict:
    identity = Ref("Action", _text(action.action_id))
    target = proposal_ref(action.proposal_id, action.action_revision)
    with history.transaction():
        proposal = _verified_proposal(history, target, history.require(target))
        fields = {
            "proposal_id": action.proposal_id, "action_revision": action.action_revision,
            "payload_hash": proposal["payload_hash"], "state": "PROPOSED",
        }
        links = (Link("EXECUTES", target),)
        if action.scope_revision_id is not None:
            scope = Ref("ScopeRegistry", _text(action.scope_revision_id))
            if history.require(scope).get("scope_id") != proposal["scope_id"]:
                raise CommandRejected("REFERENCE_MISSING")
            fields["scope_revision_id"] = action.scope_revision_id
            links += (Link("USES_SCOPE", scope),)
        return history.insert(
            identity, fields, links, mutable=("state", "current_decision_id"),
            mutable_links=("VERIFIED_BY", "HAS_RECEIPT"),
        )


def _approval_fields(approval: Approval) -> dict:
    _text(approval.actor_id)
    _text(approval.authority_version_id)
    _int64(approval.knowledge_cutoff_sequence, 0)
    content_hash = _text(approval.payload_hash)
    if len(content_hash) != 64 or not set(content_hash) <= _HASH_CHARS:
        raise ValueError("Approval payload hash must be lowercase SHA-256")
    if approval.intent != "APPROVE":
        raise ValueError("Approval must record APPROVE intent")
    start = utc_time(approval.valid_from)
    if approval.valid_to is not None and utc_time(approval.valid_to) <= start:
        raise ValueError("Approval validity interval must be increasing")
    return {name: value for name, value in asdict(approval).items()
            if name != "approval_id" and value is not None}


def _binding(fields: dict) -> tuple:
    return fields.get("proposal_id"), fields.get("action_revision"), fields.get("payload_hash")


def _action_target(history: History, action: Ref) -> tuple[dict, Ref]:
    fields = history.require(action)
    try:
        target = proposal_ref(fields["proposal_id"], fields["action_revision"])
    except (KeyError, ValueError) as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    if history.links(action, "EXECUTES") != (Link("EXECUTES", target),):
        raise CommandRejected("INTEGRITY_ERROR")
    proposal = history.get(target)
    if proposal is None or fields.get("payload_hash") != _verified_proposal(
        history, target, proposal
    )["payload_hash"]:
        raise CommandRejected("INTEGRITY_ERROR")
    return fields, target


def _insert_approval(history: History, approval: Approval) -> dict:
    identity = Ref("Approval", _text(approval.approval_id))
    action = Ref("Action", _text(approval.action_id))
    _text(approval.proposal_id)
    _int64(approval.action_revision)
    fields = _approval_fields(approval)
    with history.transaction():
        action_fields, target = _action_target(history, action)
        if _binding(action_fields) != _binding(fields):
            raise CommandRejected("PAYLOAD_CHANGED")
        if not _has_historical_authority(history, approval.authority_version_id):
            raise CommandRejected("REFERENCE_MISSING")
        return history.insert(identity, fields, (Link("APPROVES", target),))


def _has_historical_authority(history: History, authority_id: str) -> bool:
    if not isinstance(authority_id, str) or not authority_id:
        return False
    authority = history.get(Ref("SourceVersion", authority_id))
    return authority is not None and authority.get("kind") == "AUTHORITY"


def _read_approvals(history: History, query: ApprovalsForAction) -> tuple[dict, ...]:
    action = Ref("Action", _text(query.action_id))
    with history.read():
        action_fields, target = _action_target(history, action)
        records = history.find("Approval", {"action_id": query.action_id}, order_by="approval_id")
        for record in records:
            identity = Ref("Approval", record["approval_id"])
            if _binding(record) != _binding(action_fields) or history.links(
                identity, "APPROVES"
            ) != (Link("APPROVES", target),):
                raise CommandRejected("INTEGRITY_ERROR")
            if not _has_historical_authority(history, record.get("authority_version_id")):
                raise CommandRejected("INTEGRITY_ERROR")
        return tuple(records)


HANDLERS = {
    PurchaseProposal: _insert_proposal,
    Action: _insert_action,
    Approval: _insert_approval,
    ProposalByRevision: _read_proposal,
    ProposalRevisions: _proposal_history,
    ApprovalsForAction: _read_approvals,
}
