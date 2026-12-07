"""Run the fictional four-order scenarios through the existing Relate services."""
from dataclasses import asdict, dataclass
import os
from uuid import uuid4

from proofgate_evaluation import EvaluationCoordinator, VerifyAction
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator
from proofgate_graph.history import Ref
from proofgate_impact import AssessImpact, ImpactCoordinator
from proofgate_revalidation import RevalidateImpact, RevalidationCoordinator

from .replay_inspect import scenario_snapshot
from .replay_oracle import compare_phase
from .replay_runtime import ReplayFailure, ReplayRuntime
from .replay_seed import seed_replay, stage_change


@dataclass(frozen=True)
class _Scenario:
    pending: str
    refreshed: str
    exercise_receipt: bool


SCENARIOS = {
    "policy-change": _Scenario("v2-pending", "v2-revalidated", exercise_receipt=True),
    "certificate-revocation": _Scenario("alfa-pending", "alfa-revalidated", exercise_receipt=False),
}
MODE = "replay"


def _require(condition, code, message):
    if not condition:
        raise ReplayFailure(code, message)


def _target(row):
    return row["action_id"], row["action_revision"], row["payload_hash"]


def _states(snapshot):
    return {order: action["state"] for order, action in snapshot["actions"].items()}


def _decisions(snapshot):
    return {order: action["current_decision_id"] for order, action in snapshot["actions"].items()}


def _matches_certificate_path(path, rule_names, version):
    chain = [rule_names.get(edge.target.id) for edge in path.edges if edge.target.label == "CheckResult"]
    return (
        bool(path.edges)
        and path.edges[0].relation == "VERIFIED_BY"
        and path.edges[-1].target == Ref("SourceVersion", version)
        and chain == ["quote", "supplier", "certificate"]
    )


def _certificate_routes(impact, evaluations, version):
    rule_names = {check.check_id: check.rule_id for item in evaluations.values() for check in item.checks}
    supported = {
        path.action_id for path in impact.path_records
        if _matches_certificate_path(path, rule_names, version)
    }
    return set(impact.candidate_action_ids) <= supported and bool(supported)


def new_report(session, bundle, scenario, prior):
    return {
        "schema": "proofgate.scenario-replay.v1", "status": "running", "scenario": scenario,
        "mode": MODE, "fictional": bundle.base["fictional"], "organization": bundle.base["organization"],
        "fixture_version": bundle.version, "clock": bundle.base["clock"],
        "run_id": uuid4().hex, "process_id": os.getpid(), "session_id": session.session_id,
        "created_session": True, "previous_session_id": prior, "store_path": session.store_path.name,
        "durability": session.durability, "stages": {}, "attempts": [],
    }


class ScenarioReplay:
    def __init__(self, root, bundle, report):
        self.root = root
        self.bundle = bundle
        self.report = report
        self.name = report["scenario"]
        self.plan = SCENARIOS[self.name]
        self.runtime = ReplayRuntime(root, report["session_id"], bundle)

    def _snapshot(self):
        return scenario_snapshot(self.root, self.runtime.session_id)

    def _baseline(self, rows):
        with self.runtime.worker(EvaluationCoordinator) as worker:
            evaluations = {
                order: self.runtime.send(worker, VerifyAction(*_target(row)))
                for order, row in rows.items()
            }
        snapshot = self._snapshot()
        statuses = _states(snapshot)
        comparison = compare_phase(self.bundle.oracle, "baseline", statuses=statuses)
        self.report["stages"]["baseline"] = {
            "statuses": statuses, "decision_ids": _decisions(snapshot), "comparison": comparison,
            "evaluations": {order: asdict(item) for order, item in evaluations.items()},
        }
        return evaluations

    def _publish(self):
        payload, instant, actor = stage_change(self.runtime, self.bundle, self.name)
        self.runtime.set_time(instant)
        with self.runtime.worker(ExecutionCoordinator) as worker:
            return self.runtime.send(worker, payload, actor=actor)

    def _impact(self, change, rows, evaluations):
        with self.runtime.worker(ImpactCoordinator) as worker:
            impact = self.runtime.send(worker, AssessImpact(change["event_id"]))
        snapshot = self._snapshot()
        orders = {row["action_id"]: order for order, row in rows.items()}
        matched = sorted(orders[identity] for identity in impact.candidate_action_ids)
        independent = sorted(orders[identity] for identity in impact.independent_action_ids)
        pending = self.report["stages"][self.plan.pending] = {
            "statuses": _states(snapshot), "decision_ids": _decisions(snapshot),
            "change_event": change, "impact": asdict(impact),
            "candidate_orders": matched, "independent_orders": independent,
        }
        _require(impact.coverage_status == "COMPLETE", "IMPACT_INCOMPLETE", "El impacto es incompleto.")
        pending["comparison"] = compare_phase(
            self.bundle.oracle, self.plan.pending, statuses=pending["statuses"],
            impact_orders=matched, coverage=impact.coverage_status,
        )
        if self.name == "certificate-revocation":
            event, = self.bundle.scenario(self.name)["events"]
            proven = _certificate_routes(impact, evaluations, event["source_version_id"])
            _require(proven, "ROUTE_MISSING", "Falta la ruta nativa por cotización, proveedor y certificado.")
            pending["certificate_paths_verified"] = True
        return impact

    def _revalidate(self, change, impact, rows):
        with self.runtime.worker(RevalidationCoordinator) as worker:
            result = self.runtime.send(worker, RevalidateImpact(change["event_id"]))
        snapshot = self._snapshot()
        orders = {row["action_id"]: order for order, row in rows.items()}
        independent = sorted(orders[identity] for identity in result.independent_action_ids)
        _require(
            result.mode == "SELECTIVE" and set(result.independent_action_ids) == set(impact.independent_action_ids),
            "INDEPENDENCE_UNPROVEN_AT_CUT", "La prueba del corte no confirmó todas las decisiones conservadas.",
        )
        decisions = _decisions(snapshot)
        baseline = self.report["stages"]["baseline"]["decision_ids"]
        _require(all(decisions[order] == baseline[order] for order in independent),
                 "INDEPENDENT_HISTORY_CHANGED", "Cambió una decisión que se había conservado.")
        reasons = {orders[entry.action_id]: entry.evaluation.decision.reason_codes for entry in result.reports}
        comparison = compare_phase(
            self.bundle.oracle, self.plan.refreshed, statuses=_states(snapshot), reason_codes=reasons,
        )
        self.report["stages"][self.plan.refreshed] = {
            "statuses": _states(snapshot), "decision_ids": decisions, "comparison": comparison,
            "mode": result.mode, "independent_orders": independent,
            "effective_at": result.effective_at, "knowledge_cutoff_sequence": result.knowledge_cutoff_sequence,
            "revalidations": {orders[entry.action_id]: asdict(entry) for entry in result.reports},
        }

    def _execute(self, worker, rows, order):
        key = f"fixture-replay-{self.report['run_id']}-{order}"
        outcome = self.runtime.send(worker, ExecuteActionCommand(*_target(rows[order]), key))
        item = {**asdict(outcome), "order_id": order}
        self.report["attempts"].append(item)
        return outcome

    def _execution_targets(self, rows):
        expected = self.bundle.oracle["observations"][self.plan.refreshed]["statuses"]
        denied = tuple(order for order in rows if expected[order] == "BLOCKED")
        approved = None
        if self.plan.exercise_receipt:
            candidates = self.report["stages"][self.plan.pending]["candidate_orders"]
            approved = next((order for order in rows if order in candidates and expected[order] == "VALIDATED"), None)
            _require(approved is not None, "ORACLE_SCENARIO_INCOMPLETE", "Falta una orden candidata favorable.")
        _require(bool(denied), "ORACLE_SCENARIO_INCOMPLETE", "Faltan intentos retenidos en el oráculo.")
        return denied, approved

    def _check_denials(self, worker, rows, denied):
        for order in denied:
            outcome = self._execute(worker, rows, order)
            _require(
                outcome.effect_outcome == "NONE" and outcome.action_state == "BLOCKED" and outcome.receipt is None,
                "UNEXPECTED_EFFECT", f"El intento final de {order} debía quedar retenido.",
            )

    def _confirm_receipt(self, worker, rows, order):
        created = self._execute(worker, rows, order)
        replayed = self._execute(worker, rows, order)
        _require(
            created.effect_outcome == "CREATED" and replayed.effect_outcome == "EXISTING"
            and created.receipt is not None and replayed.receipt == created.receipt,
            "RECEIPT_MISMATCH", "La ejecución y el reintento no acreditaron el mismo recibo único.",
        )
        return created.receipt.receipt_id

    def _execution(self, rows):
        denied, approved = self._execution_targets(rows)
        receipt = None
        with self.runtime.worker(ExecutionCoordinator) as worker:
            self._check_denials(worker, rows, denied)
            if approved is not None:
                receipt = self._confirm_receipt(worker, rows, approved)
        snapshot = self._snapshot()
        expected = [] if receipt is None else [receipt]
        found = [row["receipt_id"] for row in snapshot["receipts"]]
        _require(found == expected and snapshot["simulated_effect_count"] == len(expected),
                 "EFFECT_CARDINALITY_MISMATCH", "La cardinalidad nativa de efectos y recibos no coincide.")
        self.report.update(
            states=_states(snapshot), orders=snapshot["actions"], receipts=snapshot["receipts"],
            receipt_count=len(found), simulated_effect_count=snapshot["simulated_effect_count"],
            store_sha256=snapshot["store_sha256"],
        )

    def _step(self, name, command, *args):
        self.report["active_step"] = name
        return command(*args)

    def run(self):
        rows = self._step("seed", seed_replay, self.runtime, self.bundle, self.name)
        self.report["orders"] = rows
        evaluations = self._step("baseline", self._baseline, rows)
        change = self._step("change", self._publish)
        impact = self._step("impact", self._impact, change, rows, evaluations)
        self._step("revalidation", self._revalidate, change, impact, rows)
        self._step("execution", self._execution, rows)
        self.report["status"] = "passed"
        self.report.pop("active_step")
        return self.report
