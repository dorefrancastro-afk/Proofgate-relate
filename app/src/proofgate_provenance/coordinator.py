"""Read and instrument proof only through the single owner-thread worker."""
from dataclasses import dataclass

from proofgate.commands import CommandEnvelope, CommandRejected, utc_now
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History
from proofgate_graph.repository import GraphStore
from proofgate_resolution.coordinator import _iso, _trusted_time
from proofgate_resolution.resolution import Resolution
from proofgate_resolution.storage import EvidenceReader

from .capture import capture_check, capture_tool_read
from .contracts import build_plan, contract_table
from .coverage import compare
from .model import AssessCoverage, CaptureToolRead, CoverageReport, InstrumentCheck


_PUBLIC = {AssessCoverage, CaptureToolRead, InstrumentCheck}
_TRACE_ACTORS = frozenset({"agent", "operator", "reviewer"})


@dataclass(frozen=True)
class _Options:
    config: object
    clock: object
    anchors: tuple
    contracts: dict
    max_nodes: int
    max_edges: int


@dataclass(frozen=True)
class _Bound:
    payload: object
    actor_id: str


def _settings(config, clock, anchors, contracts, max_nodes, max_edges):
    for budget in (max_nodes, max_edges):
        if type(budget) is not int or budget < 1:
            raise ValueError("Graph budgets must be positive integers")
    return _Options(config, clock, tuple(anchors), contract_table(contracts), max_nodes, max_edges)


def _incomplete(command, session_id, now, cutoff, cause):
    return CoverageReport(
        action_id=command.action_id, action_revision=command.action_revision, payload_hash=command.payload_hash,
        session_id=session_id, effective_at=_iso(now) if now is not None else None,
        knowledge_cutoff_sequence=cutoff, scope_revisions=(), expected_edges=(), observed_edges=(),
        missing_edges=(), mismatched_refs=(), validated_paths=(), limitations=(cause,), complete=False,
    )


class ProvenanceCoordinator(GraphCoordinator):
    def __init__(self, options, store_factory):
        super().__init__(options.config, store_factory)
        self._trace = options

    @classmethod
    def start(cls, config, *, anchors=(), contracts=(), max_nodes=2000, max_edges=6000, store_factory=GraphStore):
        options = _settings(config, utc_now, anchors, contracts, max_nodes, max_edges)
        return super().start(options, store_factory=store_factory)

    @classmethod
    def start_fixture(cls, config, *, clock, anchors=(), contracts=(), max_nodes=2000, max_edges=6000, store_factory=GraphStore):
        options = _settings(config, clock, anchors, contracts, max_nodes, max_edges)
        return super().start(options, store_factory=store_factory)

    def submit(self, command, context):
        work = _Bound(command.payload, context.principal_id) if type(command.payload) in _PUBLIC else None
        return super().submit(CommandEnvelope(command.request_id, command.session_id, work, command.deadline), context)

    def _dispatch(self, runtime, command):
        work = command.payload
        if type(work) is not _Bound:
            raise CommandRejected("INVALID_COMMAND")
        if work.actor_id not in _TRACE_ACTORS:
            raise CommandRejected("UNAUTHORIZED")
        reader = EvidenceReader(runtime.store)
        now = _trusted_time(self._trace.clock)
        if isinstance(work.payload, AssessCoverage):
            return self._assess(reader, work.payload, now)
        if isinstance(work.payload, CaptureToolRead):
            return capture_tool_read(reader, work.payload, now, self._trace.anchors)
        return self._instrument(reader, work, now)

    def _instrument(self, reader, work, now):
        if work.actor_id != "operator":
            raise CommandRejected("UNAUTHORIZED")
        with reader.history.read():
            cutoff = reader.cutoff()
        return capture_check(History(reader.store), work.payload, _iso(now), cutoff)

    def _assess(self, reader, command, now):
        options = self._trace
        history = reader.history
        cutoff = None
        try:
            with history.read():
                cutoff = reader.cutoff()
                resolution = Resolution(reader, now, cutoff, options.anchors, historical=False)
                plan = build_plan(history, command, resolution, options.contracts, now, cutoff)
                return compare(history, plan, max_nodes=options.max_nodes, max_edges=options.max_edges)
        except TimeoutError:
            return _incomplete(command, history.session_id, now, cutoff, "QUERY_TIMEOUT")
        except CommandRejected as error:
            return _incomplete(command, history.session_id, now, cutoff, error.code)
        except Exception:
            return _incomplete(command, history.session_id, now, cutoff, "QUERY_ERROR")
