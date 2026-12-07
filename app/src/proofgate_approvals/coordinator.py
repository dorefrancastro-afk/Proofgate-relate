"""Private approval service using trusted context and the single Relate queue."""
from dataclasses import dataclass
from datetime import datetime

from proofgate.commands import CommandEnvelope, CommandRejected, utc_now
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History, Ref
from proofgate_graph.repository import GraphStore
from proofgate_proposals.coordinator import _action_scope, _admission
from proofgate_resolution.coordinator import _cutoff, _iso, _trusted_time
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader

from .commands import Approve, RevokeApproval, RevokeAuthority
from .validation import ApprovalValidation, ValidateApprovals, validate_approvals


_MUTATIONS = {Approve: "APPROVE", RevokeApproval: "REVOKE_APPROVAL", RevokeAuthority: "REVOKE_AUTHORITY"}
_PUBLIC = frozenset(_MUTATIONS) | {ValidateApprovals}
_DEMO = {
    "approver_a": frozenset({"APPROVE", "REVOKE_APPROVAL"}),
    "approver_b": frozenset({"APPROVE", "REVOKE_APPROVAL"}),
    "publisher": frozenset({"REVOKE_AUTHORITY"}),
}
_VIEWERS = frozenset({"operator", "reviewer", "agent", *_DEMO})


@dataclass(frozen=True)
class _Options:
    admission: object
    cutoff: int | None = None


@dataclass(frozen=True)
class _Bound:
    payload: object
    actor_id: str


def _scope(reader, payload):
    match payload:
        case Approve():
            return _action_scope(reader.history, payload.action_id)
        case RevokeApproval(approval_id, _):
            saved = reader.history.require(Ref("Approval", approval_id))
            return _action_scope(reader.history, saved["action_id"])
        case RevokeAuthority():
            target = reader.version(payload.authority_version_id)
            if target is None or target.kind != "AUTHORITY":
                raise CommandRejected("REFERENCE_MISSING")
            return target.scope_id
    raise CommandRejected("INVALID_COMMAND")


def _require_grant(reader, command, now, source_id, anchors):
    operation = _MUTATIONS[type(command.payload)]
    scope = _scope(reader, command.payload)
    evidence = Resolution(reader, now, reader.cutoff(), anchors, historical=False)
    result = evidence.authority(ResolveAuthority(source_id, command.actor_id, operation, scope))
    if result.status != "RESOLVED":
        raise CommandRejected("UNAUTHORIZED")
    return result.selected_version_id


class ApprovalCoordinator(GraphCoordinator):
    def __init__(self, options, store_factory):
        super().__init__(options.admission.config, store_factory)
        self._approval_options = options

    @classmethod
    def start(cls, config, *, anchors=(), authority_sources=(), store_factory=GraphStore):
        options = _Options(_admission(config, utc_now, anchors, authority_sources))
        return super().start(options, store_factory=store_factory)

    @classmethod
    def start_fixture(cls, config, *, clock, anchors=(), authority_sources=(), store_factory=GraphStore):
        options = _Options(_admission(config, clock, anchors, authority_sources))
        return super().start(options, store_factory=store_factory)

    @classmethod
    def start_replay(cls, config, *, clock, cutoff_sequence, anchors=(), authority_sources=(), store_factory=GraphStore):
        if type(cutoff_sequence) is not int or cutoff_sequence < 0:
            raise ValueError("Replay requires an explicit nonnegative durable cutoff")
        options = _Options(_admission(config, clock, anchors, authority_sources), cutoff_sequence)
        return super().start(options, store_factory=store_factory)

    def submit(self, command, context):
        payload = _Bound(command.payload, context.principal_id) if type(command.payload) in _PUBLIC else None
        return super().submit(CommandEnvelope(command.request_id, command.session_id, payload, command.deadline), context)

    def _dispatch(self, runtime, command):
        work = command.payload
        if type(work) is not _Bound:
            raise CommandRejected("INVALID_COMMAND")
        options = self._approval_options
        try:
            now = _trusted_time(options.admission.clock)
        except Exception as error:
            raise CommandRejected("CLOCK_UNAVAILABLE") from error
        if isinstance(work.payload, ValidateApprovals):
            return self._validate(runtime.store, work, now)
        return self._write(runtime.store, work, command.request_id, now)

    def _validate(self, store, work, now):
        if work.actor_id not in _VIEWERS:
            raise CommandRejected("UNAUTHORIZED")
        options = self._approval_options
        reader = EvidenceReader(store)
        cutoff = None
        try:
            with reader.history.read():
                cutoff = _cutoff(options.cutoff, reader.cutoff())
                return validate_approvals(reader, work.payload, now, cutoff, options.admission.anchors)
        except CommandRejected:
            raise
        except Exception:
            return ApprovalValidation(work.payload.required_count, reasons=("EVIDENCE_UNAVAILABLE",),
                                      effective_at=_iso(now), knowledge_cutoff_sequence=cutoff)

    def _write(self, store, work, request_id, now: datetime):
        from .operations import process

        options = self._approval_options
        if options.cutoff is not None:
            raise CommandRejected("REPLAY_READ_ONLY")
        if _MUTATIONS[type(work.payload)] not in _DEMO.get(work.actor_id, ()):
            raise CommandRejected("UNAUTHORIZED")
        source_id = options.admission.sources.get(work.actor_id)
        if source_id is None:
            raise CommandRejected("UNAUTHORIZED")
        reader = EvidenceReader(store)
        with reader.history.read():
            grant = _require_grant(reader, work, now, source_id, options.admission.anchors)
        return process(History(store), work.payload, request_id, work.actor_id, _iso(now), grant)
