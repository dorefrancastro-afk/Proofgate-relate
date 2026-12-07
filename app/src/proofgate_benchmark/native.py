"""Run the same fictional workload under three native review policies."""

from contextlib import contextmanager
from dataclasses import asdict
import json
from pathlib import Path
from time import perf_counter_ns, process_time_ns

from proofgate.replay_inspect import _snapshot, _with_owner
from proofgate.replay_runtime import ReplayRuntime, create_session, replay_directory
from proofgate.replay_seed import _source, _sources, load_fixture, seed_replay, stage_change
from proofgate_evaluation import EvaluationCoordinator, VerifyAction
from proofgate_evaluation.model import EVALUATOR_VERSION
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, PublishChange
from proofgate_graph import GraphCoordinator
from proofgate_graph.history import Ref
from proofgate_impact import AssessImpact, ImpactCoordinator
from proofgate_revalidation import RevalidateImpact, RevalidationCoordinator

from .cases import case_bundle
from .counters import count_checks


STRATEGIES = ("B1", "B2", "P")
PHASES = ("preparation", "publication", "impact", "review", "final_control", "maintenance", "instrumentation")
CHECK_COUNT_BASIS = (
    "recalculated_checks counts native review-phase calls to seven shared rule predicates, "
    "including attempts to prove retention. checks_by_phase counts emitted native CheckResult "
    "records. Both exclude receipt replay validation as a new rule check. Timings include counter overhead."
)


@contextmanager
def _phase(sample, name):
    sample["active_phase"] = name
    started, cpu = perf_counter_ns(), process_time_ns()
    try:
        yield
    finally:
        sample["timings_ns"][name] += perf_counter_ns() - started
        sample["cpu_ns"][name] += process_time_ns() - cpu


def _binding(row):
    return row["action_id"], row["action_revision"], row["payload_hash"]


def _all_reviews(runtime, rows, purpose):
    with runtime.worker(EvaluationCoordinator) as worker:
        return {
            order: runtime.send(worker, VerifyAction(*_binding(row)), request_id=f"{purpose}-{index}")
            for index, (order, row) in enumerate(rows.items(), start=1)
        }


def _baseline(runtime, rows, sample):
    with _phase(sample, "instrumentation"):
        evaluations = _all_reviews(runtime, rows, "baseline")
        sample["baseline_statuses"] = {order: evaluation.status for order, evaluation in evaluations.items()}
        sample["checks_by_phase"]["baseline"] = sum(len(evaluation.checks) for evaluation in evaluations.values())


def _prepare_change(runtime, bundle, case):
    if case.edit in {"policy_v2", "revoke_alfa"}:
        return stage_change(runtime, bundle, case.fixture)
    if case.edit == "policy_conflict":
        source_id = "policy-operations-v2"
        draft = _source(_sources(bundle)[source_id], bundle.version)
        with runtime.worker(GraphCoordinator) as worker:
            runtime.send(worker, draft, actor="publisher", setup=True, request_id="conflicting-policy-draft")
        return PublishChange(source_id), bundle.base["clock"][case.effective_clock], "publisher"
    if case.edit is None:
        return None
    raise ValueError("Unknown benchmark edit")


def _publish(runtime, prepared, sample):
    payload, instant, actor = prepared
    runtime.set_time(instant)
    with _phase(sample, "publication"), runtime.worker(ExecutionCoordinator) as worker:
        return runtime.send(worker, payload, actor=actor, request_id="benchmark-publication")


def _full_review(runtime, rows, sample):
    with _phase(sample, "review"):
        evaluated = _all_reviews(runtime, rows, "full-review")
        sample["review_mode"] = "FULL"
        sample["found_affected"] = sorted(evaluated)
        sample["review_statuses"] = {order: evaluation.status for order, evaluation in evaluated.items()}
        sample["checks_by_phase"]["review"] = sum(len(evaluation.checks) for evaluation in evaluated.values())


def _selective_review(runtime, rows, change, sample):
    orders = {row["action_id"]: order for order, row in rows.items()}
    change_id = change["event_id"]
    with _phase(sample, "impact"), runtime.worker(ImpactCoordinator) as worker:
        impact = runtime.send(worker, AssessImpact(change_id), request_id="benchmark-impact")
        sample["found_affected"] = sorted(orders[identity] for identity in impact.candidate_action_ids)
        sample["impact_coverage"] = impact.coverage_status
        sample["impact_report_recorded_sequence"] = impact.report_recorded_sequence if impact.durable else None
        sample["impact_limitations"] = list(impact.limitations)
        sample["impact_uncertain"] = sorted(orders[identity] for identity in impact.uncertain_action_ids)
    with _phase(sample, "review"), runtime.worker(RevalidationCoordinator) as worker:
        batch = runtime.send(worker, RevalidateImpact(change_id), request_id="benchmark-selective")
        sample["review_mode"] = batch.mode
        sample["review_limitations"] = list(batch.fallback_reasons)
        sample["review_statuses"] = {orders[report.action_id]: report.status for report in batch.reports}
        sample["retained_orders"] = sorted(orders[identity] for identity in batch.independent_action_ids)
        sample["checks_by_phase"]["review"] = sum(len(report.recomputed_check_ids) for report in batch.reports)
        sample["reused_checks"] = sum(len(report.reused_check_ids) for report in batch.reports)


def _review(runtime, rows, strategy, change, sample):
    if change is None:
        return
    if strategy == "B1":
        _full_review(runtime, rows, sample)
    elif strategy == "P":
        _selective_review(runtime, rows, change, sample)


def _check_row(check):
    return {
        "rule_id": check.rule_id, "rule_revision": check.rule_revision, "outcome": check.outcome,
        "observed_value": check.observed_value, "required_value": check.required_value,
        "reason_codes": list(check.reason_codes),
    }


def _attempt_row(attempt, result, clock):
    evaluation = result.decision
    decision = evaluation.decision if evaluation else None
    row = {
        "order_id": attempt.order_id, "key_group": attempt.key_group, "attempt_effective_at": clock,
        "decision_status": evaluation.status if evaluation else None,
        "action_state": result.action_state, "effect_outcome": result.effect_outcome,
        "reason_codes": list(decision.reason_codes) if decision else [],
        "checks": [_check_row(check) for check in evaluation.checks] if evaluation else [],
        "receipt_id": result.receipt.receipt_id if result.receipt else None,
        "effective_at": decision.effective_at if decision else None, "error": result.error,
        "policy_versions": list(evaluation.policy_versions) if evaluation else [],
        "evidence_version_ids": list(evaluation.evidence_version_ids) if evaluation else [],
    }

    if decision is not None:
        fields = ("knowledge_cutoff_sequence", "payload_hash", "action_revision", "evaluation_operation",
                  "evaluation_principal_id", "coverage_status")
        row.update({key: getattr(decision, key) for key in fields}, scope_revision_ids=list(decision.scope_revision_ids))
    return row


def _project_attempts(completed, clock, sample):
    with _phase(sample, "instrumentation"):
        for attempt, result in completed:
            observed = _attempt_row(attempt, result, clock)
            sample["attempts"].append(observed)
            if result.effect_outcome != "EXISTING":
                sample["checks_by_phase"]["final_control"] += len(observed["checks"])
            if result.effect_outcome == "UNKNOWN":
                sample["errors"].append(result.error or "EXECUTION_UNKNOWN")


def _final_attempts(runtime, rows, attempts, clock, sample):
    runtime.set_time(clock)
    completed = []
    try:
        with _phase(sample, "final_control"), runtime.worker(ExecutionCoordinator) as worker:
            for index, attempt in enumerate(attempts, start=1):
                command = ExecuteActionCommand(*_binding(rows[attempt.order_id]), attempt.key_group)
                result = runtime.send(worker, command, request_id=f"benchmark-attempt-{index}")
                completed.append((attempt, result))
    finally:
        _project_attempts(completed, clock, sample)
        sample["active_phase"] = "final_control"


def _read_back(history, event_id):
    data = _snapshot(history)
    if event_id is None:
        return data | {"event_sequence": []}
    event = history.require(Ref("ChangeEvent", event_id))
    details = json.loads(event["details"])
    links = history.links(Ref("ChangeEvent", event_id), "TARGETS")
    (target,) = links
    change = {
        key: event[key] for key in ("event_type", "actor_id", "effective_at", "recorded_at", "recorded_sequence")
    }
    change.update(target=asdict(target.target), authority_version_id=details["authority_version_id"])
    for name in ("supersedes_version_id", "scope_revision_id", "supersedes_scope_revision_id"):
        if name in details:
            change[name] = details[name]
    return data | {"event_sequence": [change]}


def _reopen(directory, session, change, sample):
    event_id = change["event_id"] if change else None
    with _phase(sample, "maintenance"):
        data = _with_owner(directory, session.session_id, _read_back, event_id)
    with _phase(sample, "instrumentation"):
        orders = {row["action_id"]: order for order, row in data["actions"].items()}
        sample.update({
            key: data[key] for key in ("store_sha256", "receipt_count", "simulated_effect_count", "event_sequence")
        })
        sample["receipts"] = sorted(
            (dict(receipt, order_id=orders[receipt["action_id"]]) for receipt in data["receipts"]),
            key=lambda row: row["order_id"],
        )


def _initialize_sample(sample, strategy, case):
    affected = case.expected_affected
    sample.update(
        strategy=strategy, case_id=case.case_id,
        evaluator_version=EVALUATOR_VERSION, expected_affected=list(affected) if affected is not None else None,
        found_affected=[], retained_orders=[], impact_coverage=None, review_mode="NONE",
        impact_report_recorded_sequence=None,
        attempts=[], timings_ns=dict.fromkeys(PHASES, 0), cpu_ns=dict.fromkeys(PHASES, 0),
        checks_by_phase={"baseline": 0, "review": 0, "final_control": 0},
        recalculated_checks=0, reused_checks=0, errors=[], baseline_statuses={}, review_statuses={},
        check_count_basis=CHECK_COUNT_BASIS,
    )


def run_native(directory, strategy, case, bundle=None, *, sample=None):
    """Run from a new store and return native observations, optionally enriching a partial sample."""
    if strategy not in STRATEGIES:
        raise ValueError("Unknown benchmark strategy")
    sample = {} if sample is None else sample
    _initialize_sample(sample, strategy, case)
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    with count_checks(sample), replay_directory(directory, create=True):
        with _phase(sample, "preparation"):
            bundle = case_bundle(case, bundle or load_fixture())
            _, session = create_session(directory)
            runtime = ReplayRuntime(directory, session.session_id, bundle)
            rows = seed_replay(runtime, bundle, case.fixture)
            prepared = _prepare_change(runtime, bundle, case)
            sample.update(n_actions=len(rows), relate_durability=session.durability, fixture_version=bundle.version)
        if strategy != "B2":
            _baseline(runtime, rows, sample)
        change = _publish(runtime, prepared, sample) if prepared else None
        _review(runtime, rows, strategy, change, sample)
        _final_attempts(runtime, rows, case.attempts, bundle.base["clock"][case.effective_clock], sample)
        _reopen(directory, session, change, sample)
    sample.pop("active_phase")
    return sample
