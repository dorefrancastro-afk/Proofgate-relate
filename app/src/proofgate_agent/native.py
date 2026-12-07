"""Bind the five agent tools to a single durable Relate owner."""

from dataclasses import dataclass, replace
from math import isfinite
import json
import re
from time import monotonic
from uuid import uuid4

from proofgate.commands import CommandContext, CommandEnvelope, CommandRejected, ResultStatus
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.persistence import EvaluationHistory, decision_identity, persist_evaluation
from proofgate_evaluation.planning import plan_evaluation
from proofgate_execution import ExecutionStore
from proofgate_graph import GraphCoordinator
from proofgate_graph.context import _text
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.procurement import (
    Action, _insert_action, _insert_proposal, _int64, _verified_proposal, proposal_ref,
)
from proofgate_proposals import CreateProposal, PurchaseInput
from proofgate_proposals.canonical import _unique_json_fields, reconcile_quote
from proofgate_proposals.operations import _event_ref, _fingerprint, _identity, _read_change, _result, _write_change
from proofgate_provenance import CaptureToolRead
from proofgate_provenance.capture import capture_tool_read
from proofgate_provenance.contracts import action_target
from proofgate_resolution.authority import select_scope
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .contracts import ReadPolicy, ReadQuote, ReadSupplier, RequestVerification


_AGENT = "agent"
_MODES = frozenset({"offline-double", "replay", "jury-provider", "jury-offline", "jury-mock"})
_END_STATES = frozenset({"COMPLETED", "FAILED", "TIMED_OUT"})
_CHECK_LIMITS = {"max_nodes": 2000, "max_edges": 6000}
_MAX_SOURCE_BYTES = 16_384
_FIELDS = {
    "POLICY": {"scope_id", "second_approval_above_cents"},
    "QUOTE": {"supplier_id", "currency", "lines", "amount_cents"},
    "SUPPLIER": {"display_name", "enabled", "certificate_source_id"},
}
_LINE_FIELDS = {"line_id", "description", "quantity", "unit_price_cents"}
_SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,79}")


@dataclass(frozen=True)
class BeginAgentRun:
    run_id: str
    scope_id: str
    deadline: float
    mode: str = "offline-double"


@dataclass(frozen=True)
class InvokeAgentTool:
    run_id: str
    name: str
    arguments: object


@dataclass(frozen=True)
class FinishAgentRun:
    run_id: str
    status: str
    error_code: str | None = None


@dataclass(frozen=True)
class _Settings:
    config: object
    clock: object
    anchors: tuple
    source: str
    allowed_scopes: frozenset[str] | None


@dataclass(frozen=True)
class _Bound:
    payload: object
    actor: str


@dataclass(frozen=True)
class _ToolState:
    reader: EvidenceReader
    run: dict
    settings: _Settings
    now: object
    cutoff: int
    request_id: str

    @property
    def history(self):
        return self.reader.history

    @property
    def scope(self):
        return self.run["scope_id"]

    def grant(self, operation):
        return _grant(self.reader, self.settings.source, _AGENT, operation,
                      self.scope, self.now, self.cutoff, self.settings.anchors)

    def resolution(self):
        return Resolution(self.reader, self.now, self.cutoff, self.settings.anchors, historical=False)


def _active_scope(resolution, scope_id):
    scopes = resolution.reader.scopes(scope_id, resolution.known_scopes)
    selected = select_scope(scope_id, scopes, resolution.events, resolution.at)
    if selected.status != "RESOLVED" or selected.revision is None:
        raise CommandRejected("REFERENCE_MISSING")
    return selected.revision


def _require_scope(state, scope_id):
    if state.scope != scope_id:
        raise CommandRejected("REFERENCE_MISSING")


def _check_policy_content(content, scope_id):
    if content["scope_id"] != scope_id:
        raise ValueError("Policy evidence is scoped elsewhere")
    _int64(content["second_approval_above_cents"], 0)


def _check_quote_content(content, _scope_id):
    if content["currency"] != "USD":
        raise ValueError("Unsupported quote currency")
    _text(content["supplier_id"])
    _int64(content["amount_cents"])
    lines = content["lines"]
    if not isinstance(lines, list) or not 1 <= len(lines) <= 100:
        raise ValueError("Unsupported quote lines")
    for row in lines:
        if not isinstance(row, dict) or set(row) != _LINE_FIELDS:
            raise ValueError("Unsupported public quote fields")
        _text(row["line_id"])
        _text(row["description"])
        _int64(row["quantity"])
        _int64(row["unit_price_cents"])


def _check_supplier_content(content, _scope_id):
    if type(content["enabled"]) is not bool:
        raise ValueError("Supplier status is not boolean")
    _text(content["display_name"])
    _text(content["certificate_source_id"])


_CONTENT_VALIDATORS = {
    "POLICY": _check_policy_content, "QUOTE": _check_quote_content, "SUPPLIER": _check_supplier_content,
}


def _public_version(version, scope_id):
    raw = version.raw_content
    if len(raw.encode("utf-8")) > _MAX_SOURCE_BYTES:
        raise CommandRejected("TOOL_SOURCE_TOO_LARGE")
    try:
        content = json.loads(raw, object_pairs_hook=_unique_json_fields)
        if not isinstance(content, dict) or set(content) != _FIELDS[version.kind]:
            raise ValueError("Unsupported public evidence fields")
        _CONTENT_VALIDATORS[version.kind](content, scope_id)
    except (KeyError, TypeError, ValueError) as error:
        raise CommandRejected("TOOL_SOURCE_INVALID") from error
    return {
        "source_id": version.source_id, "source_version_id": version.source_version_id,
        "kind": version.kind, "content": content,
    }


def _capture(state, name, source_id, pinned=None):
    command = CaptureToolRead(state.request_id, state.run["run_id"], name, source_id, state.scope, pinned)
    observed = capture_tool_read(state.reader, command, state.now, state.settings.anchors)
    if not observed.durable:
        raise CommandRejected("TOOL_READ_NOT_RECORDED")
    return {
        "outcome": observed.outcome, "read_id": observed.read_id,
        "source_version_ids": observed.returned_source_version_ids,
        "reason_codes": observed.reasons,
        "evidence": tuple(_public_version(version, state.scope) for version in observed.returned_versions),
    }


def _read_policy(state, arguments):
    _require_scope(state, arguments.scope_id)
    state.grant("READ")
    evidence = state.resolution()
    revision = _active_scope(evidence, state.scope)
    policy = next((rule for rule in revision.requirements if rule.rule_id == "policy"), None)
    if policy is None or (policy.kind, policy.binding) != ("POLICY", "SOURCE"):
        raise CommandRejected("REFERENCE_MISSING")
    selected = evidence._resolve_rule(policy, {}, state.scope)
    if selected.selected_version_id is None or selected.status != "RESOLVED":
        raise CommandRejected("TOOL_EVIDENCE_UNAVAILABLE")
    version = state.reader.version(selected.selected_version_id)
    if version is None:
        raise CommandRejected("INTEGRITY_ERROR")
    read = _capture(state, "read_policy", version.source_id, version.source_version_id)
    return {**read, "scope_revision_id": revision.scope_revision_id}


def _has_scoped_proposal(state, **filters):
    # The original fixture quotes have no explicit scope field. A canonical
    # proposal linked to its real run supplies an independent scope binding.
    records = state.history.find("PurchaseProposal", {**filters, "scope_id": state.scope})
    for record in records:
        ref = Ref("PurchaseProposal", record["proposal_revision_id"])
        verified = _verified_proposal(state.history, ref, state.history.require(ref))
        if verified["scope_id"] == state.scope and all(verified[key] == value for key, value in filters.items()):
            return True
    return False


def _quote_in_scope(state, identity):
    version = state.reader.version(_text(identity))
    if version is None or version.kind != "QUOTE" or version.scope_id not in (None, state.scope):
        raise CommandRejected("REFERENCE_MISSING")
    if version.scope_id is None and not _has_scoped_proposal(state, quote_version_id=identity):
        raise CommandRejected("REFERENCE_MISSING")
    return version


def _read_quote(state, arguments):
    state.grant("READ")
    version = _quote_in_scope(state, arguments.quote_version_id)
    return _capture(state, "read_quote", version.source_id, version.source_version_id)


def _read_supplier(state, arguments):
    state.grant("READ")
    identity = _text(arguments.supplier_id)
    if not _has_scoped_proposal(state, supplier_id=identity):
        selected = state.resolution()._source(identity, state.scope, "SUPPLIER")
        version = state.reader.version(selected.selected_version_id) if selected.status == "RESOLVED" else None
        if version is None or version.scope_id != state.scope:
            raise CommandRejected("REFERENCE_MISSING")
    return _capture(state, "read_supplier", identity)


def _bound_proposal(history, proposal_ref, run_id):
    if history.links(proposal_ref, "PREPARED_BY") != (Link("PREPARED_BY", Ref("AgentRun", run_id)),):
        raise CommandRejected("REFERENCE_MISSING")


def _new_proposal(state, purchase, request_id, event, fingerprint):
    history = state.history
    reconcile_quote(history, purchase)
    proposal_id = _identity("proposal", history.session_id, request_id)
    action_id = _identity("action", history.session_id, proposal_id, 1)
    proposal = _insert_proposal(history, purchase.to_proposal(proposal_id, 1, state.run["run_id"]))
    action = _insert_action(history, Action(action_id, proposal_id, 1))
    result = _result(proposal, action)
    _write_change(history, event, request_id, _AGENT, _iso(state.now), fingerprint, "CREATED", result)
    return result


def _propose(state, purchase):
    _require_scope(state, purchase.scope_id)
    state.grant("PROPOSE")
    _quote_in_scope(state, purchase.quote_version_id)
    history = state.history
    run_id = state.run["run_id"]
    request_id = _identity("agent-proposal-request", history.session_id, run_id)
    event = _event_ref(history, request_id)
    fingerprint = _fingerprint(CreateProposal(purchase))
    existing = _read_change(history, event, request_id, _AGENT)
    if existing is None:
        result = _new_proposal(state, purchase, request_id, event, fingerprint)
    else:
        previous, result = existing
        if previous != fingerprint:
            raise CommandRejected("VERSION_CONFLICT")
    _, reference, _ = action_target(
        history, result["action_id"], result["action_revision"], result["payload_hash"],
    )
    _bound_proposal(history, reference, run_id)
    return {**result, "run_id": run_id}


def _verify(state, arguments):
    history = state.history
    current = history.require(Ref("Action", arguments.action_id))
    reference = proposal_ref(current["proposal_id"], current["action_revision"])
    _bound_proposal(history, reference, state.run["run_id"])
    action, _, proposal = action_target(
        history, arguments.action_id, arguments.action_revision, arguments.payload_hash,
    )
    _require_scope(state, proposal["scope_id"])
    if action["state"] in {"CANCELLED", "EXECUTED"}:
        raise CommandRejected("TERMINAL_ACTION")
    authority = state.grant("VERIFY")
    decision_id = decision_identity(history.session_id, state.request_id)
    plan = plan_evaluation(
        state.reader, arguments.action_id, arguments.action_revision, arguments.payload_hash,
        state.now, state.cutoff, state.settings.anchors, authority, decision_id,
    )
    result = persist_evaluation(history, plan, action, decision_id, _AGENT, "VERIFY", authority, _CHECK_LIMITS)
    record = result.decision
    return {
        "decision_id": record.decision_id, "status": result.status, "reason_codes": record.reason_codes,
        "action_id": record.action_id, "action_revision": record.action_revision, "payload_hash": record.payload_hash,
        "evaluation_operation": record.evaluation_operation, "evaluation_principal_id": record.evaluation_principal_id,
        "source_version_ids": result.evidence_version_ids,
    }


_DISPATCH = {
    "read_policy": (ReadPolicy, _read_policy),
    "read_quote": (ReadQuote, _read_quote),
    "read_supplier": (ReadSupplier, _read_supplier),
    "propose_purchase": (PurchaseInput, _propose),
    "request_verification": (RequestVerification, _verify),
}


def _handler(command):
    target = _DISPATCH.get(command.name)
    if target is None:
        raise CommandRejected("TOOL_FORBIDDEN")
    expected, handler = target
    if type(command.arguments) is not expected:
        raise CommandRejected("INVALID_TOOL_ARGUMENTS")
    return handler


def _require_deadline(deadline):
    if type(deadline) not in (int, float) or not isfinite(deadline) or monotonic() >= deadline:
        raise CommandRejected("RUN_DEADLINE")


def _begin(reader, command, settings, cut):
    scope = _text(command.scope_id)
    if settings.allowed_scopes is not None and scope not in settings.allowed_scopes:
        raise CommandRejected("REFERENCE_MISSING")
    if command.mode not in _MODES:
        raise CommandRejected("INVALID_COMMAND")
    _require_deadline(command.deadline)
    evidence = Resolution(reader, cut.effective_at, cut.recorded_sequence, settings.anchors, historical=False)
    _active_scope(evidence, scope)
    _grant(reader, settings.source, _AGENT, "READ", scope,
           cut.effective_at, cut.recorded_sequence, settings.anchors)
    return reader.history.insert(Ref("AgentRun", _text(command.run_id)), {
        "mode": command.mode, "provider": command.mode, "principal_id": _AGENT,
        "scope_id": scope, "status": "RUNNING", "started_at": _iso(cut.effective_at),
    })


def _finish(history, run, command, now):
    if command.status not in _END_STATES:
        raise CommandRejected("INVALID_COMMAND")
    error = command.error_code
    if error is not None and (not isinstance(error, str) or not _SAFE_CODE.fullmatch(error)):
        error = "RUN_FAILED"
    fields = {"status": command.status, "finished_at": _iso(now)}
    if error is not None:
        fields["error_code"] = error
    result = history.query(
        "MATCH (r:AgentRun {session_id:$session,run_id:$run_id,status:'RUNNING'}) "
        "SET r += $fields RETURN properties(r) AS record",
        {"session": history.session_id, "run_id": run["run_id"], "fields": fields},
    )
    if len(result) != 1:
        raise CommandRejected("INTEGRITY_ERROR")
    return result[0]["record"]


class NativeAgentCoordinator(GraphCoordinator):
    """Use PG05 queues, store lease, response and commit handling unchanged."""

    def __init__(self, settings, store_factory):
        super().__init__(settings.config, store_factory)
        self._agent = settings
        self._active_deadlines = {}

    @classmethod
    def start_fixture(cls, config, *, clock, anchors, authority_sources,
                      allowed_scopes=None, store_factory=ExecutionStore):
        source = dict(authority_sources).get(_AGENT)
        if not isinstance(source, str) or not source:
            raise ValueError("A configured agent authority source is required")
        scopes = None if allowed_scopes is None else frozenset(allowed_scopes)
        return super().start(_Settings(config, clock, tuple(anchors), source, scopes), store_factory=store_factory)

    def submit(self, command, context):
        return super().submit(replace(command, payload=_Bound(command.payload, context.principal_id)), context)

    def _dispatch(self, runtime, envelope):
        request = envelope.payload
        if type(request) is not _Bound or request.actor != _AGENT:
            raise CommandRejected("UNAUTHORIZED")
        reader = EvidenceReader(runtime.store)
        reader.history = EvaluationHistory(runtime.store)
        command = request.payload
        if type(command) is BeginAgentRun:
            return self._start_run(runtime.store, reader, command)
        if type(command) is FinishAgentRun:
            return self._finish_run(runtime.store, reader, command)
        if type(command) is not InvokeAgentTool:
            raise CommandRejected("INVALID_COMMAND")
        return self._tool(runtime.store, reader, command, envelope.request_id)

    def _start_run(self, store, reader, command):
        if command.run_id in self._active_deadlines:
            raise CommandRejected("VERSION_CONFLICT")
        with History(store).transaction():
            if reader.history.get(Ref("AgentRun", _text(command.run_id))) is not None:
                raise CommandRejected("VERSION_CONFLICT")
            result = _begin(reader, command, self._agent, owner_cut(reader, self._agent.clock))
            _require_deadline(command.deadline)
        self._active_deadlines[command.run_id] = command.deadline
        return result

    def _active(self, history, run_id):
        run = history.require(Ref("AgentRun", _text(run_id)))
        if run_id not in self._active_deadlines or run["status"] != "RUNNING" or run["principal_id"] != _AGENT:
            raise CommandRejected("RUN_NOT_ACTIVE")
        return run

    def _tool(self, store, reader, command, request_id):
        handle = _handler(command)
        with History(store).transaction():
            run = self._active(reader.history, command.run_id)
            deadline = self._active_deadlines[command.run_id]
            _require_deadline(deadline)
            cut = owner_cut(reader, self._agent.clock)
            state = _ToolState(reader, run, self._agent, cut.effective_at, cut.recorded_sequence, request_id)
            result = handle(state, command.arguments)
            _require_deadline(deadline)
            return result

    def _finish_run(self, store, reader, command):
        with History(store).transaction():
            run = self._active(reader.history, command.run_id)
            cut = owner_cut(reader, self._agent.clock)
            result = _finish(reader.history, run, command, cut.effective_at)
        self._active_deadlines.pop(command.run_id)
        return result


class NativeAgentTools:
    """Use only the trusted agent principal and immutable local session."""

    def __init__(self, coordinator, session_id, *, mode="offline-double"):
        if mode not in _MODES:
            raise ValueError("Unsupported agent mode")
        self._owner = coordinator
        self._session = session_id
        self._mode = mode

    def _send(self, payload, deadline=None):
        if deadline is not None:
            _require_deadline(deadline)
        remaining = 5 if deadline is None else max(0, deadline - monotonic())
        command = CommandEnvelope(uuid4().hex, self._session, payload, deadline)
        result = self._owner.submit(command, CommandContext(_AGENT)).result(timeout=remaining)
        if result.status != ResultStatus.SUCCEEDED:
            code = "RUN_DEADLINE" if result.code in {"DEADLINE_EXPIRED", "WAIT_TIMEOUT"} else result.code
            raise CommandRejected(code or "OWNER_UNAVAILABLE")
        return result.value

    def begin(self, run_id, scope_id, deadline):
        return self._send(BeginAgentRun(run_id, scope_id, deadline, self._mode), deadline)

    def invoke(self, run_id, name, typed_arguments, deadline):
        return self._send(InvokeAgentTool(run_id, name, typed_arguments), deadline)

    def finish(self, run_id, status, error_code=None):
        return self._send(FinishAgentRun(run_id, status.upper(), error_code))
