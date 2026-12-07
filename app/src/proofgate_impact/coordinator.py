"""Run impact analysis and review markers on the same owner-thread transaction."""
from dataclasses import dataclass

from proofgate.commands import CommandEnvelope, CommandRejected, utc_now
from proofgate_evaluation.persistence import EvaluationHistory
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History
from proofgate_graph.repository import GraphStore
from proofgate_resolution.coordinator import _trusted_time
from proofgate_resolution.storage import EvidenceReader

from . import persistence
from .analysis import analyze_change
from .changes import load_change
from .model import AssessImpact, ReadImpact


_WRITERS = {"operator", "publisher"}
_READERS = _WRITERS | {"reviewer"}


@dataclass(frozen=True)
class _Settings:
    config: object
    clock: object
    anchors: tuple
    max_actions: int
    max_paths: int
    max_nodes: int
    max_edges: int

    @property
    def budgets(self):
        return {"max_nodes": self.max_nodes, "max_edges": self.max_edges}


@dataclass(frozen=True)
class _Bound:
    payload: AssessImpact | ReadImpact
    actor: str


def _settings(config, clock, anchors, max_actions, max_paths, max_nodes, max_edges):
    for limit in (max_actions, max_paths, max_nodes, max_edges):
        if type(limit) is not int or not 1 <= limit < 2**63 - 1:
            raise ValueError("Impact bounds must be positive integers")
    return _Settings(config, clock, tuple(anchors), max_actions, max_paths, max_nodes, max_edges)


class ImpactCoordinator(GraphCoordinator):
    def __init__(self, settings, store_factory):
        super().__init__(settings.config, store_factory)
        self._impact = settings

    @classmethod
    def start(cls, config, *, anchors=(), max_actions=100, max_paths=6000, max_nodes=2000,
              max_edges=6000, store_factory=GraphStore):
        return cls.start_fixture(
            config, clock=utc_now, anchors=anchors, max_actions=max_actions,
            max_paths=max_paths, max_nodes=max_nodes, max_edges=max_edges, store_factory=store_factory,
        )

    @classmethod
    def start_fixture(cls, config, *, clock, anchors=(), max_actions=100, max_paths=6000,
                      max_nodes=2000, max_edges=6000, store_factory=GraphStore):
        settings = _settings(config, clock, anchors, max_actions, max_paths, max_nodes, max_edges)
        return super().start(settings, store_factory=store_factory)

    def submit(self, command, context):
        payload = command.payload
        bound = _Bound(payload, context.principal_id) if type(payload) in {AssessImpact, ReadImpact} else None
        return super().submit(CommandEnvelope(command.request_id, command.session_id, bound, command.deadline), context)

    def _dispatch(self, runtime, command):
        work = command.payload
        if type(work) is not _Bound:
            raise CommandRejected("INVALID_COMMAND")
        if isinstance(work.payload, ReadImpact):
            if work.actor not in _READERS:
                raise CommandRejected("UNAUTHORIZED")
            history = History(runtime.store)
            with history.read():
                return persistence.latest_report(history, work.payload.change_id)
        if work.actor not in _WRITERS:
            raise CommandRejected("UNAUTHORIZED")
        return self._assess(runtime.store, work, command.request_id)

    def _assess(self, store, work, request_id):
        settings = self._impact
        try:
            now = _trusted_time(settings.clock)
        except Exception as error:
            raise CommandRejected("CLOCK_UNAVAILABLE") from error
        reader = EvidenceReader(store)
        reader.history = EvaluationHistory(store)
        with History(store).transaction():
            return self._run(reader, work, request_id, now)

    def _run(self, reader, work, request_id, now):
        history = reader.history
        report_id = persistence.impact_identity(history.session_id, work.actor, request_id)
        change_id = work.payload.change_id
        cached = persistence.existing_report(history, report_id, change_id)
        if cached is not None:
            return cached
        settings = self._impact
        change = load_change(reader, change_id, now, settings.anchors)
        report = analyze_change(
            history, change, now, max_actions=settings.max_actions,
            max_paths=settings.max_paths, budgets=settings.budgets,
        )
        if not change.applicable:
            return report
        return persistence.record_report(history, report, change, report_id, work.actor)
