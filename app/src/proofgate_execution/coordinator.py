"""Serialize execution, recovery, and authoritative changes on one owner queue."""
from dataclasses import dataclass, replace
from functools import partialmethod

from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus, utc_now
from proofgate_evaluation.coordinator import _options
from proofgate_evaluation.persistence import EvaluationHistory
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from .changes import CHANGE_COMMANDS, apply_change
from .ledger import ExecutionStore
from .model import ExecuteActionCommand, ExecutionOutcome, RecoverExecution
from .service import ExecutionContext, execute


_EXECUTION = {ExecuteActionCommand, RecoverExecution}
_COMMANDS = _EXECUTION | CHANGE_COMMANDS
_OTHER_DEMO_ACTORS = {"agent", "approver_a", "approver_b", "reviewer", "publisher"}


@dataclass(frozen=True)
class _Settings:
    evaluation: object
    operators: frozenset[str]


@dataclass(frozen=True)
class _Bound:
    payload: object
    actor: str


def _transport(result):
    if result is None or result.status not in {ResultStatus.OUTCOME_UNKNOWN, ResultStatus.FAILED}:
        return result
    return replace(result, value=ExecutionOutcome("UNKNOWN", error=result.code))


class _ExecutionHandle:
    def __init__(self, handle, request_id):
        self._handle = handle
        self.request_id = request_id

    def result(self, timeout=None):
        return _transport(self._handle.result(timeout))


def _settings(config, clock, anchors, authority_sources, operators, max_nodes, max_edges):
    admission = _options(config, clock, anchors, authority_sources, max_nodes, max_edges)
    actors = frozenset(operators)
    if not actors or any(not isinstance(actor, str) or not actor.strip() for actor in actors):
        raise ValueError("Execution requires trusted operator identities")
    if actors & _OTHER_DEMO_ACTORS:
        raise ValueError("Reserved demo identities cannot execute")
    return _Settings(admission, actors)


class _ExecutionEvidenceReader(EvidenceReader):
    """Reuse validated event topology only within one owner's execution transaction."""

    def __init__(self, store):
        super().__init__(store)
        self._events_by_cutoff = {}

    def events(self, cutoff):
        if cutoff not in self._events_by_cutoff:
            self._events_by_cutoff[cutoff] = super().events(cutoff)
        return self._events_by_cutoff[cutoff]


class ExecutionCoordinator(GraphCoordinator):
    def __init__(self, settings, store_factory):
        super().__init__(settings.evaluation.admission.config, store_factory)
        self._execution = settings

    @classmethod
    def _open_worker(cls, clock, /, config, *, anchors=(), authority_sources=(), operators=("operator",),
                     max_nodes=2000, max_edges=6000, store_factory=ExecutionStore):
        return super().start(
            _settings(config, clock, anchors, authority_sources, operators, max_nodes, max_edges),
            store_factory=store_factory,
        )

    start = partialmethod(_open_worker, utc_now)

    @classmethod
    def start_fixture(cls, config, *, clock, **options):
        return cls._open_worker(clock, config, **options)

    def submit(self, command, context):
        payload = command.payload
        kind = type(payload)
        bound = _Bound(payload, context.principal_id) if kind in _COMMANDS else None
        envelope = CommandEnvelope(command.request_id, command.session_id, bound, command.deadline)
        handle = super().submit(envelope, context)
        return _ExecutionHandle(handle, command.request_id) if kind in _EXECUTION else handle

    def status(self, request_id):
        return _transport(super().status(request_id))

    def _dispatch(self, runtime, command):
        work = command.payload
        if type(work) is not _Bound:
            raise CommandRejected("INVALID_COMMAND")
        return self._transaction(runtime.store, work, command.request_id)

    def _transaction(self, store, work, request_id):
        settings = self._execution
        options = settings.evaluation
        admission = options.admission
        evaluation = type(work.payload) in _EXECUTION
        source = admission.sources.get(work.actor)
        if evaluation and (work.actor not in settings.operators or source is None):
            raise CommandRejected("UNAUTHORIZED")
        try:
            return self._run_transaction(store, work, request_id, options, evaluation, source)
        except CommandRejected as error:
            if evaluation and error.code in {"EXECUTION_LEDGER_INTEGRITY", "INTEGRITY_ERROR"}:
                return ExecutionOutcome("UNKNOWN", error="EXECUTION_LEDGER_INTEGRITY")
            raise

    def _run_transaction(self, store, work, request_id, options, evaluation, source):
        admission = options.admission
        reader = _ExecutionEvidenceReader(store) if evaluation else EvidenceReader(store)
        reader.history = EvaluationHistory(store)
        with History(store).transaction():
            cut = owner_cut(reader, admission.clock)
            if not evaluation:
                return apply_change(
                    reader, work.payload, request_id, work.actor,
                    cut.effective_at, cut.recorded_sequence, admission,
                )
            return execute(reader, work.payload, ExecutionContext(
                work.actor, source, admission.anchors, cut.effective_at, cut.recorded_sequence, options.budgets,
            ))
