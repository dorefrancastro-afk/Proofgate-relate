"""Run HTTP mutation commands on the existing native owner transaction."""

from dataclasses import asdict, dataclass
from datetime import datetime
from hashlib import sha256
import json

from proofgate.api_protocol import ApiRequest, ApiSettings
from proofgate.api_reads import action_scope, require_scope
from proofgate.commands import CommandRejected
from proofgate_approvals import Approve, RevokeApproval, RevokeAuthority
from proofgate_approvals.coordinator import _scope as approval_scope
from proofgate_evaluation.coordinator import _grant, _same_request
from proofgate_evaluation.model import VerifyAction
from proofgate_evaluation.persistence import EvaluationHistory, decision_identity, persist_evaluation, read_evaluation
from proofgate_evaluation.planning import plan_evaluation
from proofgate_execution import ExecuteActionCommand, ExecutionOutcome, PublishChange, RevokeSource
from proofgate_execution.changes import apply_change
from proofgate_execution.service import ExecutionContext, execute
from proofgate_graph import PublishSourceVersion, SourceVersionRecord
from proofgate_graph.history import History, Ref
from proofgate_graph.repository import _validate_source_version
from proofgate_impact import persistence as impact_persistence
from proofgate_impact.analysis import analyze_change
from proofgate_impact.changes import load_change
from proofgate_proposals import CancelAction, CreateProposal, ReplaceProposal
from proofgate_proposals.coordinator import _scope_ids
from proofgate_proposals.operations import _identity, process as process_proposal
from proofgate_provenance.contracts import action_target
from proofgate_resolution.coordinator import _iso
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut


def register_source(store, command: PublishSourceVersion) -> SourceVersionRecord:
    """Register a typed draft in the caller's transaction using native source checks."""
    _validate_source_version(command)
    record = SourceVersionRecord(**asdict(command), session_id=store._session_id)
    existing = store._find_version(record.source_version_id)
    if existing is not None:
        if existing != record:
            raise CommandRejected("VERSION_CONFLICT")
        return existing
    store._validate_predecessor(record)
    store._create_version(record)
    return record


@dataclass(frozen=True)
class _Admission:
    anchors: tuple
    sources: dict


@dataclass(frozen=True)
class _Mutation:
    reader: EvidenceReader
    request: ApiRequest
    settings: ApiSettings
    source: str
    now: datetime
    cutoff: int

    @property
    def history(self):
        return self.reader.history

    def grant(self, operation, scope):
        require_scope(self.request, scope)
        return _grant(
            self.reader, self.source, self.request.alias, operation, scope,
            self.now, self.cutoff, self.settings.anchors,
        )

    def change(self, payload):
        admission = _Admission(self.settings.anchors, self.settings.authority_sources)
        return apply_change(
            self.reader, payload, self.request.request_id, self.request.alias,
            self.now, self.cutoff, admission,
        )


def _proposal(state, command, operation):
    for scope in _scope_ids(state.history, command):
        state.grant(operation, scope)
    return process_proposal(
        state.history, command, state.request.request_id, state.request.alias, _iso(state.now),
    )


def _verify(state, payload):
    require_scope(state.request, action_scope(state.history, payload.action_id))
    action, _, proposal = action_target(state.history, payload.action_id, payload.action_revision, payload.payload_hash)
    authority = state.grant("VERIFY", proposal["scope_id"])
    decision_id = decision_identity(state.history.session_id, state.request.request_id)
    previous = state.history.get(Ref("Decision", decision_id))
    if previous is not None:
        _same_request(previous, payload, state.request.alias, "VERIFY")
        return read_evaluation(state.history, previous, state.settings.budgets)
    if action["state"] in {"CANCELLED", "EXECUTED"}:
        raise CommandRejected("TERMINAL_ACTION")
    plan = plan_evaluation(
        state.reader, payload.action_id, payload.action_revision, payload.payload_hash,
        state.now, state.cutoff, state.settings.anchors, authority, decision_id,
    )
    return persist_evaluation(
        state.history, plan, action, decision_id, state.request.alias, "VERIFY", authority, state.settings.budgets,
    )


def _cancel(state, payload):
    require_scope(state.request, action_scope(state.history, payload.action_id))
    action_target(state.history, payload.action_id, payload.action_revision, payload.payload_hash)
    return state.change(CancelAction(payload.action_id))


def _execute(state, payload):
    require_scope(state.request, action_scope(state.history, payload.action_id))
    return execute(state.reader, payload, ExecutionContext(
        state.request.alias, state.source, state.settings.anchors,
        state.now, state.cutoff, state.settings.budgets,
    ))


def _approval(state, payload):
    require_scope(state.request, approval_scope(state.reader, payload))
    return state.change(payload)


def _source_scopes(state, operation, scope):
    if scope is not None:
        require_scope(state.request, scope)
        return
    if not state.settings.scope_universe:
        raise CommandRejected("REFERENCE_MISSING")
    for identity in sorted(state.settings.scope_universe):
        state.grant(operation, identity)


def _revocable_source(state, version_id):
    target = state.reader.version(version_id)
    if target is None or target.source_id != state.request.resource:
        raise CommandRejected("REFERENCE_MISSING")
    return target


def _revoke_logical_source(state):
    source_id = state.request.resource
    state.history.require(Ref("Source", source_id))
    versions = state.history.find("SourceVersion", {"source_id": source_id})
    if not versions:
        raise CommandRejected("REFERENCE_MISSING")
    for version in versions:
        _source_scopes(state, "REVOKE_SOURCE", version.get("scope_id"))
    return _affected_change(state, RevokeSource(Ref("Source", source_id)))


def _persist_impact(state, event_id):
    history = state.history
    report_id = impact_persistence.impact_identity(
        history.session_id, state.request.alias, f"api:{state.request.request_id}",
    )
    if impact_persistence.existing_report(history, report_id, event_id) is not None:
        return
    change = load_change(state.reader, event_id, state.now, state.settings.anchors)
    if not change.applicable:
        if change.limitations == ("CHANGE_NOT_EFFECTIVE",):
            return
        raise CommandRejected("IMPACT_EVIDENCE_INTEGRITY")
    report = analyze_change(history, change, state.now, max_actions=100, max_paths=6000,
                            budgets=state.settings.budgets)
    impact_persistence.record_report(history, report, change, report_id, state.request.alias)


def _affected_change(state, command):
    result = state.change(command)
    _persist_impact(state, result["event_id"])
    return result


def _create(state):
    purchase = state.request.payload.to_purchase()
    return _proposal(state, CreateProposal(purchase), "PROPOSE")


def _replace(state):
    payload = state.request.payload
    command = ReplaceProposal(
        state.request.resource, payload.expected_revision, payload.expected_payload_hash,
        payload.purchase.to_purchase(),
    )
    return _proposal(state, command, "REPLACE")


def _target(state):
    payload = state.request.payload
    return VerifyAction(state.request.resource, payload.action_revision, payload.payload_hash)


def _verify_action(state):
    return _verify(state, _target(state))


def _cancel_action(state):
    return _cancel(state, _target(state))


def _execute_action(state):
    target = _target(state)
    command = ExecuteActionCommand(
        target.action_id, target.action_revision, target.payload_hash, state.request.key,
    )
    return _execute(state, command)


def _source_origin(state, payload):
    # The draft may be created below. Do not cache the lookup in the evidence reader.
    existing = state.reader.store._find_version(payload.source_version_id)
    if existing is None:
        return "proofgate:local-api"
    _source_scopes(state, "PUBLISH_SOURCE", existing.scope_id)
    if existing.source_id != state.request.resource:
        raise CommandRejected("VERSION_CONFLICT")
    return existing.origin


def _publish_source(state):
    payload = state.request.payload
    _source_scopes(state, "PUBLISH_SOURCE", payload.scope_id)
    if payload.supersedes_version_id is not None:
        prior = _revocable_source(state, payload.supersedes_version_id)
        _source_scopes(state, "PUBLISH_SOURCE", prior.scope_id)
        if (prior.kind, prior.scope_id) != (payload.kind, payload.scope_id):
            raise CommandRejected("VERSION_CONFLICT")
    if payload.scope_revision_id is not None:
        scope = state.history.require(Ref("ScopeRegistry", payload.scope_revision_id))
        require_scope(state.request, scope["scope_id"])
    raw = json.dumps(payload.content.model_dump(mode="json", exclude_none=True), ensure_ascii=False,
                     sort_keys=True, separators=(",", ":"), allow_nan=False)
    command = PublishSourceVersion(
        state.request.resource, payload.source_version_id, raw, sha256(raw.encode("utf-8")).hexdigest(),
        payload.kind, payload.scope_id, payload.valid_from, payload.valid_to, _source_origin(state, payload),
        payload.supersedes_version_id,
    )
    register_source(state.history._store, command)
    return _affected_change(state, PublishChange(command.source_version_id, payload.scope_revision_id))


def _revoke_source_version(state, payload, version):
    operation = "REVOKE_AUTHORITY" if version.kind == "AUTHORITY" else "REVOKE_SOURCE"
    _source_scopes(state, operation, version.scope_id)
    if version.kind == "AUTHORITY":
        if type(payload.invalidate_prior_approvals) is not bool:
            raise CommandRejected("INVALID_COMMAND")
        return _affected_change(state, RevokeAuthority(
            version.source_version_id, version.scope_id, payload.invalidate_prior_approvals, payload.reason,
        ))
    if payload.invalidate_prior_approvals is not None or payload.reason is not None:
        raise CommandRejected("INVALID_COMMAND")
    return _affected_change(state, RevokeSource(Ref("SourceVersion", version.source_version_id)))


def _revoke_source(state):
    payload = state.request.payload
    if payload.source_version_id is not None:
        return _revoke_source_version(state, payload, _revocable_source(state, payload.source_version_id))
    if payload.invalidate_prior_approvals is not None or payload.reason is not None:
        raise CommandRejected("INVALID_COMMAND")
    return _revoke_logical_source(state)


def _approve(state):
    payload = state.request.payload
    command = Approve(
        payload.action_id, payload.proposal_id, payload.action_revision, payload.payload_hash, payload.valid_to,
    )
    result = _approval(state, command)
    event_id = _identity("approval-event", state.history.session_id, state.request.request_id)
    _persist_impact(state, event_id)
    return result


def _revoke_approval(state):
    command = RevokeApproval(state.request.resource, state.request.payload.reason)
    require_scope(state.request, approval_scope(state.reader, command))
    return _affected_change(state, command)


_HANDLERS = {
    "PROPOSE": (_create, frozenset({"operator", "agent"})),
    "REPLACE": (_replace, frozenset({"operator"})),
    "VERIFY": (_verify_action, frozenset({"operator", "agent"})),
    "CANCEL": (_cancel_action, frozenset({"operator"})),
    "EXECUTE": (_execute_action, frozenset({"operator"})),
    "PUBLISH_SOURCE": (_publish_source, frozenset({"publisher"})),
    "REVOKE_SOURCE": (_revoke_source, frozenset({"publisher"})),
    "APPROVE": (_approve, frozenset({"approver_a", "approver_b"})),
    "REVOKE_APPROVAL": (_revoke_approval, frozenset({"approver_a", "approver_b"})),
}


def _admit_mutation(request, settings):
    operation = _HANDLERS.get(request.operation)
    if operation is None:
        raise CommandRejected("INVALID_COMMAND")
    handler, actors = operation
    source = settings.authority_sources.get(request.alias)
    if request.alias not in actors or source is None:
        raise CommandRejected("UNAUTHORIZED")
    return handler, source


def mutate(runtime, request: ApiRequest, settings: ApiSettings):
    """Admit one typed command and execute it in the owner's native transaction."""
    handler, source = _admit_mutation(request, settings)
    reader = EvidenceReader(runtime.store)
    reader.history = EvaluationHistory(runtime.store)
    if reader.history.session_id != request.session_id:
        raise CommandRejected("SESSION_MISMATCH")
    try:
        with History(runtime.store).transaction():
            cut = owner_cut(reader, settings.clock)
            return handler(_Mutation(reader, request, settings, source, cut.effective_at, cut.recorded_sequence))
    except CommandRejected as error:
        if request.operation == "EXECUTE" and error.code in {"EXECUTION_LEDGER_INTEGRITY", "INTEGRITY_ERROR"}:
            return ExecutionOutcome("UNKNOWN", error="EXECUTION_LEDGER_INTEGRITY")
        raise
