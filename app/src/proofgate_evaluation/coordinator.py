"""Admit private evaluation commands and bind identity, operation, and clock server-side."""
from dataclasses import dataclass

from proofgate.commands import CommandEnvelope, CommandRejected, utc_now
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History, Ref
from proofgate_graph.repository import GraphStore
from proofgate_proposals.coordinator import _admission
from proofgate_provenance.contracts import action_target
from proofgate_resolution.model import ResolveAuthority
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .model import EvaluateExecutionContext, ReadEvaluation, VerifyAction
from .persistence import EvaluationHistory, decision_identity, persist_evaluation, read_evaluation


_OPERATIONS = {VerifyAction: "VERIFY", EvaluateExecutionContext: "EXECUTE"}
_ACTORS = {"VERIFY": frozenset({"agent", "operator"}), "EXECUTE": frozenset({"operator"})}
_VIEWERS = frozenset({"agent", "operator", "reviewer"})
_TERMINAL = {"EXECUTED", "CANCELLED"}


@dataclass(frozen=True)
class _Options:
    admission: object
    max_nodes: int
    max_edges: int

    @property
    def budgets(self):
        return {"max_nodes": self.max_nodes, "max_edges": self.max_edges}


@dataclass(frozen=True)
class _Work:
    payload: VerifyAction | EvaluateExecutionContext | ReadEvaluation
    actor: str


def _options(config, clock, anchors, authority_sources, max_nodes, max_edges):
    for limit in (max_nodes, max_edges):
        if type(limit) is not int or not 1 <= limit < 2**63 - 1:
            raise ValueError("Coverage budgets must be positive bounded integers")
    return _Options(_admission(config, clock, anchors, authority_sources), max_nodes, max_edges)


def _grant(reader, source, actor, operation, scope, now, cutoff, anchors):
    resolution = Resolution(reader, now, cutoff, anchors, historical=False)
    result = resolution.authority(ResolveAuthority(source, actor, operation, scope))
    if result.status != "RESOLVED" or not result.selected_version_id:
        raise CommandRejected("UNAUTHORIZED")
    return tuple(sorted(set((result.selected_version_id, *result.authority_version_ids))))


def _same_request(row, payload, actor, operation):
    expected = (payload.action_id, payload.action_revision, payload.payload_hash, actor, operation)
    fields = ("action_id", "action_revision", "payload_hash", "evaluation_principal_id", "evaluation_operation")
    if tuple(row[name] for name in fields) != expected:
        raise CommandRejected("VERSION_CONFLICT")


class EvaluationCoordinator(GraphCoordinator):
    def __init__(self, options, store_factory):
        super().__init__(options.admission.config, store_factory)
        self._evaluation = options

    @classmethod
    def start(cls, config, *, anchors=(), authority_sources=(), max_nodes=2000, max_edges=6000,
              store_factory=GraphStore):
        return cls.start_fixture(
            config, clock=utc_now, anchors=anchors, authority_sources=authority_sources,
            max_nodes=max_nodes, max_edges=max_edges, store_factory=store_factory,
        )

    @classmethod
    def start_fixture(cls, config, *, clock, anchors=(), authority_sources=(), max_nodes=2000, max_edges=6000,
                      store_factory=GraphStore):
        settings = _options(config, clock, anchors, authority_sources, max_nodes, max_edges)
        return super().start(settings, store_factory=store_factory)

    def submit(self, command, context):
        payload = command.payload
        accepted = type(payload) in _OPERATIONS or type(payload) is ReadEvaluation
        work = _Work(payload, context.principal_id) if accepted else None
        return super().submit(CommandEnvelope(command.request_id, command.session_id, work, command.deadline), context)

    def _dispatch(self, runtime, command):
        work = command.payload
        if type(work) is not _Work:
            raise CommandRejected("INVALID_COMMAND")
        if isinstance(work.payload, ReadEvaluation):
            return self._read(runtime.store, work)
        return self._evaluate(runtime.store, work, command.request_id)

    def _read(self, store, work):
        if work.actor not in _VIEWERS:
            raise CommandRejected("UNAUTHORIZED")
        history = History(store)
        with history.read():
            row = history.require(Ref("Decision", work.payload.decision_id))
            if work.actor == "agent" and work.actor != row["evaluation_principal_id"]:
                raise CommandRejected("UNAUTHORIZED")
            return read_evaluation(EvaluationHistory(store), row, self._evaluation.budgets)

    def _evaluate(self, store, work, request_id):
        operation = _OPERATIONS[type(work.payload)]
        admission = self._evaluation.admission
        source = admission.sources.get(work.actor)
        if work.actor not in _ACTORS[operation] or source is None:
            raise CommandRejected("UNAUTHORIZED")
        reader = EvidenceReader(store)
        reader.history = EvaluationHistory(store)
        with History(store).transaction():
            cut = owner_cut(reader, admission.clock)
            return self._verify(reader, work, request_id, operation, source, cut)

    def _verify(self, reader, work, request_id, operation, source, cut):
        from .planning import plan_evaluation

        history = reader.history
        payload = work.payload
        action, _, proposal = action_target(history, payload.action_id, payload.action_revision, payload.payload_hash)
        now, cutoff = cut.effective_at, cut.recorded_sequence
        anchors = self._evaluation.admission.anchors
        evidence = _grant(reader, source, work.actor, operation, proposal["scope_id"], now, cutoff, anchors)
        decision_id = decision_identity(history.session_id, request_id)
        previous = history.get(Ref("Decision", decision_id))
        if previous is not None:
            _same_request(previous, payload, work.actor, operation)
            return read_evaluation(history, previous, self._evaluation.budgets)
        if action["state"] in _TERMINAL:
            raise CommandRejected("TERMINAL_ACTION")
        plan = plan_evaluation(
            reader, payload.action_id, payload.action_revision, payload.payload_hash, now, cutoff,
            anchors, evidence, decision_id,
        )
        return persist_evaluation(
            history, plan, action, decision_id, work.actor, operation, evidence, self._evaluation.budgets,
        )
