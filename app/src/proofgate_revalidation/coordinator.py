"""Admit a selected or complete revalidation on one native worker transaction."""
from dataclasses import dataclass
from functools import partialmethod

from proofgate.commands import CommandEnvelope, CommandRejected, utc_now
from proofgate_evaluation.coordinator import _grant, _options
from proofgate_evaluation.persistence import EvaluationHistory, _json, decision_identity
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import History, Ref
from proofgate_graph.outcomes import _receipt_for_action
from proofgate_graph.repository import GraphStore
from proofgate_graph.validation import utc_time
from proofgate_impact.persistence import latest_report
from proofgate_impact.queries import list_actions
from proofgate_provenance.contracts import action_target
from proofgate_resolution.coordinator import _iso, _trusted_time
from proofgate_resolution.storage import EvidenceReader

from . import persistence
from .model import BatchRevalidation, ReadRevalidation, RevalidateAction, RevalidateImpact
from .retention import retained_evaluation


_PUBLIC = {RevalidateAction, RevalidateImpact, ReadRevalidation}
_SINGLE_ACTORS = {"operator", "agent"}
_VIEWERS = _SINGLE_ACTORS | {"reviewer"}
_TERMINAL = {"EXECUTED", "CANCELLED"}


@dataclass(frozen=True)
class _Config:
    evaluation: object
    max_actions: int


@dataclass(frozen=True)
class _Work:
    payload: RevalidateAction | RevalidateImpact | ReadRevalidation
    actor: str


@dataclass(frozen=True)
class _Cut:
    now: object
    sequence: int
    anchors: tuple
    actor: str
    source: str
    budgets: dict


@dataclass(frozen=True)
class _Assignment:
    chosen: tuple
    independent: tuple = ()
    reasons: tuple[str, ...] = ()


def _terminal(history, action):
    return action["state"] in _TERMINAL or _receipt_for_action(history, Ref("Action", action["action_id"])) is not None


def _bound_target(history, payload):
    return action_target(history, payload.action_id, payload.action_revision, payload.payload_hash)


def _scope_authority(reader, scope, cut):
    return _grant(reader, cut.source, cut.actor, "VERIFY", scope, cut.now, cut.sequence, cut.anchors)


def _durable_impact(history, change_id, cut, universe):
    try:
        impact = latest_report(history, change_id)
    except CommandRejected:
        return None, ("IMPACT_UNAVAILABLE",)
    if impact.coverage_status != "COMPLETE" or not impact.durable:
        return None, ("IMPACT_INCOMPLETE",)
    if impact.report_recorded_sequence != cut.sequence or utc_time(impact.evaluated_at) > cut.now:
        return None, ("IMPACT_STALE",)
    if set(impact.analyzed_action_ids) != set(universe):
        return None, ("IMPACT_UNIVERSE_CHANGED",)
    return impact, ()


def _assignment(reader, impact, live, cut):
    candidates = set(impact.candidate_action_ids)
    independent = set(impact.independent_action_ids)
    live_ids = {row["action_id"] for row in live}
    if (candidates & independent) or not live_ids <= candidates | independent:
        return _Assignment(live, reasons=("IMPACT_CLASSIFICATION_INCOMPLETE",))
    results = []
    for row in live:
        if row["action_id"] in candidates:
            continue
        target = RevalidateAction(row["action_id"], row["action_revision"], row["payload_hash"])
        action, _, proposal = _bound_target(reader.history, target)
        scope = proposal["scope_id"]
        authority = _scope_authority(reader, scope, cut)
        prior = retained_evaluation(
            reader, action, scope, cut.now, cut.sequence, cut.anchors, cut.actor, authority, cut.budgets,
        )
        if prior is None:
            return _Assignment(live, reasons=("INDEPENDENCE_UNPROVEN_AT_CUT",))
        results.append(prior)
    return _Assignment(tuple(row for row in live if row["action_id"] in candidates), tuple(results))


def _decision_key(history, request_id, action_id, change_id):
    return decision_identity(history.session_id, _json(["revalidate", request_id, action_id, change_id]))


def _fresh_evaluation(reader, action, decision_id, cut, authority, allow_reuse):
    from .planning import plan_revalidation

    history = reader.history
    prior, previous = persistence.latest_evaluation(history, action, cut.budgets)
    try:
        fingerprints = persistence.known_fingerprints(prior) if allow_reuse else {}
    except CommandRejected:
        fingerprints = {}
        previous = None
    plan = plan_revalidation(
        reader, action["action_id"], action["action_revision"], action["payload_hash"],
        cut.now, cut.sequence, cut.anchors, authority, decision_id,
        previous if allow_reuse else None, fingerprints,
    )
    return persistence.persist_revalidation(
        history, plan, action, decision_id, cut.actor, authority, cut.budgets, prior, previous,
    )


def _evaluate_action(reader, target, cut, request_id, change_id=None, allow_reuse=True):
    history = reader.history
    action, _, proposal = _bound_target(history, target)
    authority = _scope_authority(reader, proposal["scope_id"], cut)
    if _terminal(history, action):
        raise CommandRejected("TERMINAL_ACTION")
    decision_id = _decision_key(history, request_id, action["action_id"], change_id)
    row = history.get(Ref("Decision", decision_id))
    if row is not None:
        if row["evaluation_principal_id"] != cut.actor:
            raise CommandRejected("VERSION_CONFLICT")
        if change_id is not None and (utc_time(row["effective_at"]), row["knowledge_cutoff_sequence"]) != (cut.now, cut.sequence):
            raise CommandRejected("REVALIDATION_RETRY_CUT_CHANGED")
        return persistence.read_revalidation(history, row, cut.budgets)
    return _fresh_evaluation(reader, action, decision_id, cut, authority, allow_reuse)


def _batch_report(change_id, choice, reports, terminals, cut):
    return BatchRevalidation(
        change_id, "FULL_FALLBACK" if choice.reasons else "SELECTIVE", reports, choice.independent,
        tuple(result.decision.action_id for result in choice.independent), terminals,
        _iso(cut.now), cut.sequence, choice.reasons,
    )


def _partition(history, rows):
    live, terminal = [], []
    for row in rows:
        if _terminal(history, row):
            terminal.append(row["action_id"])
        else:
            live.append(row)
    return tuple(live), tuple(terminal)


def _revalidate_impact(reader, payload, request_id, cut, max_actions):
    history = reader.history
    change_id = payload.change_id
    history.require(Ref("ChangeEvent", change_id))
    rows, truncated = list_actions(history, max_actions)
    if truncated:
        return _batch_report(change_id, _Assignment((), reasons=("ACTION_SCAN_TRUNCATED",)), (), (), cut)
    live, terminals = _partition(history, rows)
    impact, reasons = _durable_impact(history, change_id, cut, (row["action_id"] for row in rows))
    choice = _Assignment(live, reasons=reasons) if impact is None else _assignment(reader, impact, live, cut)
    reports = tuple(_evaluate_action(
        reader, RevalidateAction(row["action_id"], row["action_revision"], row["payload_hash"]),
        cut, request_id, change_id, allow_reuse=not bool(choice.reasons),
    ) for row in choice.chosen)
    return _batch_report(change_id, choice, reports, terminals, cut)


class RevalidationCoordinator(GraphCoordinator):
    def __init__(self, options, store_factory):
        super().__init__(options.evaluation.admission.config, store_factory)
        self._revalidation = options

    @classmethod
    def _start_with_clock(cls, clock, /, config, *, anchors=(), authority_sources=(), max_actions=100,
                          max_nodes=2000, max_edges=6000, store_factory=GraphStore):
        if type(max_actions) is not int or not 1 <= max_actions < 2**63 - 1:
            raise ValueError("Action bound must be a positive bounded integer")
        evaluation = _options(config, clock, anchors, authority_sources, max_nodes, max_edges)
        return super().start(_Config(evaluation, max_actions), store_factory=store_factory)

    start = partialmethod(_start_with_clock, utc_now)

    @classmethod
    def start_fixture(cls, config, *, clock, **options):
        return cls._start_with_clock(clock, config, **options)

    def submit(self, command, context):
        payload = command.payload
        bound = _Work(payload, context.principal_id) if type(payload) in _PUBLIC else None
        return super().submit(CommandEnvelope(command.request_id, command.session_id, bound, command.deadline), context)

    def _dispatch(self, runtime, command):
        work = command.payload
        if type(work) is not _Work:
            raise CommandRejected("INVALID_COMMAND")
        if isinstance(work.payload, ReadRevalidation):
            return self._read(runtime.store, work)
        return self._mutate(runtime.store, work, command.request_id)

    def _read(self, store, work):
        if work.actor not in _VIEWERS:
            raise CommandRejected("UNAUTHORIZED")
        history = EvaluationHistory(store)
        with History(store).read():
            row = history.require(Ref("Decision", work.payload.decision_id))
            if work.actor == "agent" and row["evaluation_principal_id"] != work.actor:
                raise CommandRejected("UNAUTHORIZED")
            return persistence.read_revalidation(history, row, self._revalidation.evaluation.budgets)

    def _mutate(self, store, work, request_id):
        options = self._revalidation.evaluation
        source = options.admission.sources.get(work.actor)
        actors = {"operator"} if isinstance(work.payload, RevalidateImpact) else _SINGLE_ACTORS
        if work.actor not in actors or source is None:
            raise CommandRejected("UNAUTHORIZED")
        try:
            now = _trusted_time(options.admission.clock)
        except Exception as error:
            raise CommandRejected("CLOCK_UNAVAILABLE") from error
        reader = EvidenceReader(store)
        reader.history = EvaluationHistory(store)
        with History(store).transaction():
            cut = _Cut(now, reader.cutoff(), options.admission.anchors, work.actor, source, options.budgets)
            if isinstance(work.payload, RevalidateImpact):
                return _revalidate_impact(reader, work.payload, request_id, cut, self._revalidation.max_actions)
            return _evaluate_action(reader, work.payload, cut, request_id)
