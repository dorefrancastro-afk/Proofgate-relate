"""Private typed purchase admission on the single Relate worker."""
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from proofgate.commands import CommandEnvelope, CommandRejected, utc_now
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History, Link, Ref
from proofgate_graph.procurement import proposal_ref
from proofgate_graph.repository import GraphStore
from proofgate_resolution.coordinator import _iso, _trusted_time
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader

from .model import CancelAction, CreateProposal, ReadProposalChange, ReplaceProposal


_OPERATIONS = {CreateProposal: "PROPOSE", ReplaceProposal: "REPLACE", CancelAction: "CANCEL"}
_PUBLIC_COMMANDS = frozenset(_OPERATIONS) | {ReadProposalChange}


@dataclass(frozen=True)
class _Admission:
    config: object
    clock: Callable[[], datetime]
    anchors: tuple
    sources: dict[str, str]


@dataclass(frozen=True)
class _Work:
    payload: CreateProposal | ReplaceProposal | CancelAction | ReadProposalChange
    actor_id: str


def _admission(config, clock, anchors, authority_sources):
    pairs = tuple(authority_sources)
    sources = dict(pairs)
    if len(sources) != len(pairs):
        raise ValueError("Principal mappings must be unique")
    if not all(isinstance(value, str) and value.strip() for pair in pairs for value in pair):
        raise ValueError("Invalid principal or authority source mapping")
    return _Admission(config, clock, tuple(anchors), sources)


def _current_scope(history, proposal_id):
    rows = history.find("PurchaseProposal", {"proposal_id": proposal_id}, order_by="action_revision")
    if not rows:
        raise CommandRejected("REFERENCE_MISSING")
    return rows[-1]["scope_id"]


def _action_scope(history, action_id):
    ref = Ref("Action", action_id)
    action = history.require(ref)
    target = proposal_ref(action["proposal_id"], action["action_revision"])
    if history.links(ref, "EXECUTES") != (Link("EXECUTES", target),):
        raise CommandRejected("INTEGRITY_ERROR")
    return history.require(target)["scope_id"]


def _scope_ids(history, payload):
    match payload:
        case CreateProposal(purchase):
            return (purchase.scope_id,)
        case ReplaceProposal(proposal_id, _, _, purchase):
            return tuple(sorted({_current_scope(history, proposal_id), purchase.scope_id}))
        case CancelAction(action_id):
            return (_action_scope(history, action_id),)
    raise CommandRejected("INVALID_COMMAND")


class ProposalCoordinator(GraphCoordinator):
    """Bind actor identity at admission and retain only the approved command surface."""

    def __init__(self, options, store_factory):
        super().__init__(options.config, store_factory)
        self._proposal_options = options

    @classmethod
    def start(cls, config, *, anchors=(), authority_sources=(), store_factory=GraphStore):
        options = _admission(config, utc_now, anchors, authority_sources)
        return super().start(options, store_factory=store_factory)

    @classmethod
    def start_fixture(cls, config, *, clock, anchors=(), authority_sources=(), store_factory=GraphStore):
        options = _admission(config, clock, anchors, authority_sources)
        return super().start(options, store_factory=store_factory)

    def submit(self, command, context):
        payload = command.payload
        work = _Work(payload, context.principal_id) if type(payload) in _PUBLIC_COMMANDS else None
        envelope = CommandEnvelope(command.request_id, command.session_id, work, command.deadline)
        return super().submit(envelope, context)

    def _dispatch(self, runtime, command):
        from .operations import process

        work = command.payload
        if type(work) is not _Work:
            raise CommandRejected("INVALID_COMMAND")
        history = History(runtime.store)
        if isinstance(work.payload, ReadProposalChange):
            return process(history, work.payload, command.request_id, work.actor_id, None)
        options = self._proposal_options
        try:
            now = _trusted_time(options.clock)
        except Exception as error:
            raise CommandRejected("CLOCK_UNAVAILABLE") from error
        self._require_authority(runtime.store, work, now)
        return process(history, work.payload, command.request_id, work.actor_id, _iso(now))

    def _require_authority(self, store, work, now):
        options = self._proposal_options
        source_id = options.sources.get(work.actor_id)
        if source_id is None:
            raise CommandRejected("UNAUTHORIZED")
        operation = _OPERATIONS[type(work.payload)]
        reader = EvidenceReader(store)
        with reader.history.read():
            evidence = Resolution(reader, now, reader.cutoff(), options.anchors, historical=False)
            for scope_id in _scope_ids(reader.history, work.payload):
                checked = evidence.authority(ResolveAuthority(source_id, work.actor_id, operation, scope_id))
                if checked.status != "RESOLVED":
                    raise CommandRejected("UNAUTHORIZED")
