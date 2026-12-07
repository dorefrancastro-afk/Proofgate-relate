"""Persist evaluation results, decision history and receipts without evaluating policy."""

from dataclasses import dataclass
import json
from uuid import uuid4

from proofgate.commands import CommandRejected

from .history import History, Link, Ref
from .validation import utc_time as _utc


_DEPENDENCY_LABELS = {"Source", "SourceVersion", "CheckResult", "PurchaseProposal", "Approval", "ScopeRegistry"}
_ACTION_STATES_WITHOUT_HISTORY = {"PROPOSED", "CANCELLED"}
_CHECK_FIELDS = (
    "check_id", "rule_id", "rule_revision", "evaluator_version", "outcome",
    "evaluated_at", "effective_at", "knowledge_cutoff_sequence",
)
_DECISION_FIELDS = (
    "decision_id", "action_id", "action_revision", "payload_hash", "status", "evaluator_version",
    "evaluated_at", "effective_at", "knowledge_cutoff_sequence", "evaluation_principal_id",
    "evaluation_operation", "coverage_status",
)
_RECEIPT_FIELDS = ("receipt_id", "action_id", "decision_id", "recorded_sequence", "effective_at")


@dataclass(frozen=True)
class RecordCheckResult:
    check_id: str
    rule_id: str
    rule_revision: str
    evaluator_version: str
    outcome: str
    evaluated_at: str
    effective_at: str
    knowledge_cutoff_sequence: int
    dependencies: tuple[Ref, ...] = ()
    reason_codes: tuple[str, ...] = ()
    observed_value: object = None
    required_value: object = None


@dataclass(frozen=True, kw_only=True)
class CheckResultRecord(RecordCheckResult):
    session_id: str


@dataclass(frozen=True)
class ReadCheckResult:
    check_id: str


@dataclass(frozen=True)
class RecordDecision:
    decision_id: str
    action_id: str
    action_revision: int
    payload_hash: str
    status: str
    evaluator_version: str
    evaluated_at: str
    effective_at: str
    knowledge_cutoff_sequence: int
    evaluation_principal_id: str
    evaluation_operation: str
    evaluation_authority_refs: tuple[str, ...]
    dependencies: tuple[Ref, ...] = ()
    scope_revision_ids: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    coverage_status: str = "COMPLETE"


@dataclass(frozen=True, kw_only=True)
class DecisionRecord(RecordDecision):
    session_id: str
    decision_sequence: int


@dataclass(frozen=True)
class ReadDecisionHistory:
    action_id: str


@dataclass(frozen=True)
class ReadCurrentDecision:
    action_id: str


@dataclass(frozen=True)
class RepairDecisionIndex:
    action_id: str
    actor_id: str
    recorded_at: str


@dataclass(frozen=True)
class RecordExecutionReceipt:
    receipt_id: str
    action_id: str
    decision_id: str
    recorded_sequence: int
    effective_at: str
    commit_observed_at: str | None = None


@dataclass(frozen=True, kw_only=True)
class ExecutionReceiptRecord(RecordExecutionReceipt):
    session_id: str
    action_revision: int
    payload_hash: str


@dataclass(frozen=True)
class ReadExecutionReceipt:
    action_id: str


def _reject_integrity() -> None:
    raise CommandRejected("INTEGRITY_ERROR")


def _text(*values: str) -> None:
    if any(not isinstance(value, str) or not value for value in values):
        raise ValueError("Evaluation fields require nonempty strings")


def _sequence(value: int, minimum: int = 1) -> None:
    if type(value) is not int or not minimum <= value < 2**63:
        raise ValueError("A sequence or revision must be a signed 64-bit integer")


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _packed_refs(refs: tuple[Ref, ...]) -> str:
    return _json(sorted((ref.label, ref.id) for ref in refs))


def _dependent_refs(dependencies: tuple[Ref, ...], consumer: Ref) -> tuple[Ref, ...]:
    for ref in dependencies:
        if ref.label not in _DEPENDENCY_LABELS or ref == consumer:
            raise ValueError("Unsupported evaluation dependency")
        _text(ref.id)
    return tuple(sorted(set(dependencies), key=lambda ref: (ref.label, ref.id)))


def _linked_inputs(history: History, ref: Ref, relation: str, expected_refs: str) -> tuple[Ref, ...]:
    links = history.links(ref, relation)
    inputs = tuple(item.target for item in links)
    if _packed_refs(inputs) != expected_refs:
        _reject_integrity()
    return inputs


def _check_record(history: History, ref: Ref, row: dict) -> CheckResultRecord:
    return CheckResultRecord(
        **{name: row[name] for name in _CHECK_FIELDS},
        session_id=history.session_id,
        dependencies=_linked_inputs(history, ref, "DEPENDS_ON", row["input_refs_json"]),
        reason_codes=tuple(json.loads(row["reason_codes_json"])),
        observed_value=json.loads(row["observed_json"]),
        required_value=json.loads(row["required_json"]),
    )


def record_check(history: History, command: RecordCheckResult) -> CheckResultRecord:
    _text(command.check_id, command.rule_id, command.rule_revision, command.evaluator_version, *command.reason_codes)
    _utc(command.evaluated_at)
    _utc(command.effective_at)
    _sequence(command.knowledge_cutoff_sequence, 0)
    if command.outcome not in {"PASS", "FAIL", "UNKNOWN"}:
        raise ValueError("Unsupported check outcome")
    ref = Ref("CheckResult", command.check_id)
    dependencies = _dependent_refs(command.dependencies, ref)
    links = tuple(Link("DEPENDS_ON", dependency) for dependency in dependencies)
    fields = {
        **{name: getattr(command, name) for name in _CHECK_FIELDS if name != "check_id"},
        "input_refs_json": _packed_refs(dependencies),
        "reason_codes_json": _json(command.reason_codes),
        "observed_json": _json(command.observed_value),
        "required_json": _json(command.required_value),
    }
    with history.transaction():
        row = history.insert(ref, fields, links)
        return _check_record(history, ref, row)


def read_check(history: History, command: ReadCheckResult) -> CheckResultRecord:
    ref = Ref("CheckResult", command.check_id)
    with history.read():
        return _check_record(history, ref, history.require(ref))


def _content_identity(row: dict) -> tuple[int, str]:
    return row["action_revision"], row["payload_hash"]


def _history_rows(history: History, action: dict) -> list[dict]:
    action_id = action["action_id"]
    rows = history.find("Decision", {"action_id": action_id}, order_by="decision_sequence")
    links = history.links(Ref("Action", action_id), "VERIFIED_BY")
    if sorted(link.target.id for link in links) != sorted(row["decision_id"] for row in rows):
        _reject_integrity()
    if [row.get("decision_sequence") for row in rows] != list(range(1, len(rows) + 1)):
        _reject_integrity()
    expected = _content_identity(action)
    if any(_content_identity(row) != expected for row in rows):
        _reject_integrity()
    return rows


def _expected_index(action: dict, rows: list[dict]) -> str | None:
    if rows:
        return rows[-1]["decision_id"]
    if action.get("state") not in _ACTION_STATES_WITHOUT_HISTORY:
        _reject_integrity()
    return None


def _check_index(action: dict, rows: list[dict]) -> None:
    if action.get("current_decision_id") != _expected_index(action, rows):
        _reject_integrity()


def _decision_record(history: History, row: dict) -> DecisionRecord:
    ref = Ref("Decision", row["decision_id"])
    scopes = _linked_inputs(history, ref, "USES_SCOPE", row["scope_refs_json"])
    dependencies = _linked_inputs(history, ref, "DEPENDS_ON", row["dependency_refs_json"])
    return DecisionRecord(
        **{name: row[name] for name in _DECISION_FIELDS},
        session_id=history.session_id,
        decision_sequence=row["decision_sequence"],
        evaluation_authority_refs=tuple(json.loads(row["authority_refs_json"])),
        dependencies=dependencies,
        scope_revision_ids=tuple(scope.id for scope in scopes),
        reason_codes=tuple(json.loads(row["reason_codes_json"])),
    )


def _validate_decision(command: RecordDecision) -> None:
    _text(command.decision_id, command.action_id, command.evaluator_version, command.payload_hash,
          command.evaluation_principal_id, *command.evaluation_authority_refs, *command.scope_revision_ids,
          *command.reason_codes)
    _utc(command.evaluated_at)
    _utc(command.effective_at)
    _sequence(command.knowledge_cutoff_sequence, 0)
    _sequence(command.action_revision)
    if command.status not in {"VALIDATED", "BLOCKED", "REVIEW_REQUIRED"}:
        raise ValueError("Unsupported decision status")
    if command.evaluation_operation not in {"VERIFY", "EXECUTE"}:
        raise ValueError("Unsupported evaluation operation")
    if command.coverage_status not in {"COMPLETE", "INCOMPLETE", "UNKNOWN"}:
        raise ValueError("Unsupported coverage status")


def _decision_inputs(command: RecordDecision, ref: Ref) -> tuple[dict, tuple[Link, ...]]:
    authority = tuple(Ref("SourceVersion", identity) for identity in command.evaluation_authority_refs)
    dependencies = _dependent_refs(command.dependencies + authority, ref)
    scopes = tuple(Ref("ScopeRegistry", identity) for identity in sorted(set(command.scope_revision_ids)))
    fields = {
        **{name: getattr(command, name) for name in _DECISION_FIELDS if name != "decision_id"},
        "reason_codes_json": _json(command.reason_codes),
        "authority_refs_json": _json(command.evaluation_authority_refs),
        "dependency_refs_json": _packed_refs(dependencies),
        "scope_refs_json": _packed_refs(scopes),
    }
    links = tuple(Link("DEPENDS_ON", dependency) for dependency in dependencies)
    return fields, links + tuple(Link("USES_SCOPE", scope) for scope in scopes)


def record_decision(history: History, command: RecordDecision) -> DecisionRecord:
    _validate_decision(command)
    ref = Ref("Decision", command.decision_id)
    fields, links = _decision_inputs(command, ref)
    action = Ref("Action", command.action_id)
    with history.transaction():
        stored_action = history.require(action)
        if _content_identity(stored_action) != (command.action_revision, command.payload_hash):
            raise CommandRejected("VERSION_CONFLICT")
        rows = _history_rows(history, stored_action)
        _check_index(stored_action, rows)
        existing = history.get(ref)
        fields["decision_sequence"] = existing["decision_sequence"] if existing else len(rows) + 1
        written = history.insert(ref, fields, links)
        if existing is None:
            history.link(action, Link("VERIFIED_BY", ref))
            history.update(action, {"current_decision_id": ref.id})
        return _decision_record(history, written)


def read_decisions(history: History, command: ReadDecisionHistory) -> tuple[DecisionRecord, ...]:
    ref = Ref("Action", command.action_id)
    with history.read():
        action = history.require(ref)
        return tuple(_decision_record(history, row) for row in _history_rows(history, action))


def read_current(history: History, command: ReadCurrentDecision) -> DecisionRecord | None:
    ref = Ref("Action", command.action_id)
    with history.read():
        action = history.require(ref)
        rows = _history_rows(history, action)
        _check_index(action, rows)
        return _decision_record(history, rows[-1]) if rows else None


def repair_index(history: History, command: RepairDecisionIndex) -> DecisionRecord | None:
    _text(command.actor_id)
    _utc(command.recorded_at)
    ref = Ref("Action", command.action_id)
    with history.transaction():
        action = history.require(ref)
        rows = _history_rows(history, action)
        expected = _expected_index(action, rows)
        previous = action.get("current_decision_id")
        if previous != expected:
            history.update(ref, {"current_decision_id": expected})
            history.insert(Ref("DecisionIndexRepair", uuid4().hex), {
                "action_id": ref.id, "actor_id": command.actor_id, "recorded_at": command.recorded_at,
                "previous_decision_id": previous, "new_decision_id": expected,
            })
        return _decision_record(history, rows[-1]) if rows else None


def _receipt_for_action(history: History, action: Ref) -> dict | None:
    rows = history.find("ExecutionReceipt", {"action_id": action.id})
    linked = sorted(link.target.id for link in history.links(action, "HAS_RECEIPT"))
    if len(rows) > 1 or linked != sorted(row["receipt_id"] for row in rows):
        _reject_integrity()
    return rows[0] if rows else None


def _authorizing_decision(rows: list[dict], decision_id: str) -> dict:
    for row in rows:
        if row["decision_id"] == decision_id:
            requirements = ("evaluation_operation", "status", "coverage_status")
            if tuple(row.get(field) for field in requirements) == ("EXECUTE", "VALIDATED", "COMPLETE"):
                return row
            break
    raise CommandRejected("REFERENCE_MISSING")


def _receipt_record(history: History, row: dict, decisions: list[dict]) -> ExecutionReceiptRecord:
    ref = Ref("ExecutionReceipt", row["receipt_id"])
    target = Ref("Decision", row["decision_id"])
    if history.links(ref, "AUTHORIZED_BY") != (Link("AUTHORIZED_BY", target),):
        _reject_integrity()
    try:
        decision = _authorizing_decision(decisions, target.id)
    except CommandRejected as error:
        raise CommandRejected("INTEGRITY_ERROR") from error
    if _content_identity(row) != _content_identity(decision) or row["effective_at"] != decision["effective_at"]:
        _reject_integrity()
    return ExecutionReceiptRecord(
        **{name: row[name] for name in _RECEIPT_FIELDS}, session_id=history.session_id,
        action_revision=row["action_revision"], payload_hash=row["payload_hash"],
        commit_observed_at=row.get("commit_observed_at"),
    )


def record_receipt(history: History, command: RecordExecutionReceipt) -> ExecutionReceiptRecord:
    _text(command.receipt_id, command.action_id, command.decision_id)
    _sequence(command.recorded_sequence)
    _utc(command.effective_at)
    if command.commit_observed_at is not None:
        _utc(command.commit_observed_at)
    action = Ref("Action", command.action_id)
    ref = Ref("ExecutionReceipt", command.receipt_id)
    with history.transaction():
        stored_action = history.require(action)
        decisions = _history_rows(history, stored_action)
        decision = _authorizing_decision(decisions, command.decision_id)
        if _utc(decision["effective_at"]) != _utc(command.effective_at):
            raise CommandRejected("VERSION_CONFLICT")
        existing = _receipt_for_action(history, action)
        if existing is None:
            _check_index(stored_action, decisions)
        elif existing["receipt_id"] != ref.id:
            raise CommandRejected("VERSION_CONFLICT")
        row = history.insert(ref, {
            **{name: getattr(command, name) for name in _RECEIPT_FIELDS[1:]},
            "effective_at": decision["effective_at"],
            "action_revision": decision["action_revision"],
            "payload_hash": decision["payload_hash"],
            "commit_observed_at": command.commit_observed_at,
        }, (Link("AUTHORIZED_BY", Ref("Decision", command.decision_id)),))
        if existing is None:
            history.link(action, Link("HAS_RECEIPT", ref))
        return _receipt_record(history, row, decisions)


def read_receipt(history: History, command: ReadExecutionReceipt) -> ExecutionReceiptRecord | None:
    action = Ref("Action", command.action_id)
    with history.read():
        stored_action = history.require(action)
        row = _receipt_for_action(history, action)
        if row is None:
            return None
        return _receipt_record(history, row, _history_rows(history, stored_action))


HANDLERS = {
    RecordCheckResult: record_check,
    ReadCheckResult: read_check,
    RecordDecision: record_decision,
    ReadDecisionHistory: read_decisions,
    ReadCurrentDecision: read_current,
    RepairDecisionIndex: repair_index,
    RecordExecutionReceipt: record_receipt,
    ReadExecutionReceipt: read_receipt,
}
