"""Validate and summarize documentary benchmark observations without collecting them."""

from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import Annotated, Literal, get_args

from pydantic import Field, TypeAdapter

from proofgate_evidence.integrity import EvidenceError, _MAX_JSON, decode_json, reject_sensitive

from .checks import STRATEGIES
from .metrics import _count_summary, _timing, ratio
from .v2_comparability import (
    CommonInputs, ComparableInputs, Count, Digest, Identity, Positive, StrictRecord, Timestamp, TrialInputs,
)


class TrialPosition(StrictRecord):
    n_actions: Positive
    n_affected: Positive
    repetition: Positive
    warmup: bool
    strategy: Literal["B1", "B2", "P"]
    arm_position: Annotated[int, Field(ge=1, le=3)]


class PhaseObservation(StrictRecord):
    wall_ns: Count
    cpu_ns: Count
    queries: Count
    predicate_calls: Count


class TrialMeasurements(StrictRecord):
    preparation: PhaseObservation
    ingest_index: PhaseObservation
    publication: PhaseObservation
    advance_impact: PhaseObservation | None
    review: PhaseObservation | None
    final_control: PhaseObservation
    maintenance: PhaseObservation
    instrumentation: PhaseObservation
    total: PhaseObservation
    time_to_complete_impact_ns: Count | None
    checks_recomputed: Count
    checks_reused: Count
    store_bytes: Count
    peak_memory_bytes: Count | None


class AttemptObservation(StrictRecord):
    attempt_id: Identity
    decision_status: Literal["VALIDATED", "BLOCKED", "REVIEW_REQUIRED"] | None
    effect_outcome: Literal["NONE", "CREATED", "EXISTING", "UNKNOWN"]
    receipt_id: Identity | None


class TrialObservation(StrictRecord):
    attempts: Annotated[list[AttemptObservation], Field(max_length=300)]
    impact_coverage: Literal["COMPLETE", "INCOMPLETE"] | None
    affected_ids: Annotated[list[Identity], Field(max_length=100)] | None
    receipt_count: Count | None
    simulated_effect_count: Count | None


class ObservedInputs(TrialInputs):
    effective_at: Timestamp
    knowledge_cutoff_sequence: Count


class _TrialRecord(StrictRecord):
    schema_version: Literal["proofgate.benchmark.trial.v2.1"]
    input_manifest_sha256: Digest
    position: TrialPosition


class PendingTrial(_TrialRecord):
    state: Literal["PENDING"]
    reason_code: Identity


class MeasuredTrial(_TrialRecord):
    state: Literal["MEASURED"]
    observed_inputs: ObservedInputs
    observed: TrialObservation
    measurements: TrialMeasurements


PhaseName = Literal["preparation", "ingest_index", "publication", "advance_impact", "review",
                    "final_control", "maintenance", "instrumentation", "total"]


class FailedTrial(_TrialRecord):
    state: Literal["ERROR", "UNKNOWN"]
    error_code: Identity
    observed_inputs: ObservedInputs | None
    observed: TrialObservation | None
    observed_phases: dict[PhaseName, PhaseObservation]


TrialRecord = Annotated[PendingTrial | MeasuredTrial | FailedTrial, Field(discriminator="state")]
_TRIAL = TypeAdapter(TrialRecord)


@dataclass(frozen=True)
class ImpactCounts:
    correct: int
    expected: int
    reported: int

    @property
    def matches(self) -> bool:
        return self.correct == self.expected == self.reported


@dataclass(frozen=True)
class BoundTrial:
    record: TrialRecord
    expected: tuple[tuple[str, str, str], ...]
    missing_attempt_ids: tuple[str, ...]
    uncertain_attempt_ids: tuple[str, ...]
    differing_attempt_ids: tuple[str, ...]
    inputs_match: bool | None
    ledger_matches: bool | None
    impact_counts: ImpactCounts | None

    @property
    def impact_matches(self) -> bool | None:
        return None if self.impact_counts is None else self.impact_counts.matches


@dataclass(frozen=True)
class TrialCoordinate:
    n_actions: int
    n_affected: int
    repetition: int
    warmup: bool
    strategy: str
    arm_position: int


@dataclass(frozen=True)
class TrialSlotReview:
    coordinate: TrialCoordinate
    observations: tuple["CapturedTrialRow", ...]


@dataclass(frozen=True)
class CapturedTrialRow:
    index: int
    raw_sha256: str
    observation: BoundTrial | None


@dataclass(frozen=True)
class TrialPopulation:
    slots: tuple[TrialSlotReview, ...]
    unbound: tuple[CapturedTrialRow, ...]
    pending_cells: tuple[tuple[int, int, str], ...]


@dataclass(frozen=True)
class TrialArmAssessment:
    slot: TrialSlotReview
    final_control_issues: tuple[str, ...]
    advance_impact: Literal["N/A", "UNPROVEN", "DIFFERENT", "OBSERVED_COMPLETE"]
    advance_time_observed: bool = False
    review_predicates_observed: bool = False


@dataclass(frozen=True)
class TrialBlockAssessment:
    arms: tuple[TrialArmAssessment, ...]

    @property
    def final_comparison_eligible(self) -> bool:
        return (
            len(self.arms) == len(STRATEGIES)
            and {arm.slot.coordinate.strategy for arm in self.arms} == set(STRATEGIES)
            and all(not arm.slot.coordinate.warmup and not arm.final_control_issues for arm in self.arms)
        )


    def advance_comparison_eligible(
        self, metric: Literal["time_to_complete_impact", "review_predicate_calls"]
    ) -> bool:
        if metric not in ("time_to_complete_impact", "review_predicate_calls"):
            raise ValueError("INVALID_ADVANCE_METRIC")
        return self.final_comparison_eligible and all(
            arm.advance_impact == "OBSERVED_COMPLETE"
            and (arm.advance_time_observed if metric == "time_to_complete_impact"
                 else arm.review_predicates_observed)
            for arm in self.arms if arm.slot.coordinate.strategy != "B2"
        )


def _assess_arm(slot: TrialSlotReview) -> TrialArmAssessment:
    supports_advance = slot.coordinate.strategy != "B2"
    impact = "UNPROVEN" if supports_advance else "N/A"
    if len(slot.observations) != 1:
        issue = "DUPLICATE_ROWS" if slot.observations else "MISSING_ROW"
        return TrialArmAssessment(slot, (issue,), impact)

    trial = slot.observations[0].observation
    if trial is None:
        return TrialArmAssessment(slot, ("INVALID_ROW",), impact)
    row = trial.record
    if type(row) is PendingTrial:
        return TrialArmAssessment(slot, (row.state,), impact)

    measured = type(row) is MeasuredTrial
    issues = [] if measured else [row.state]
    if trial.inputs_match is not True:
        issues.append("INPUTS_UNPROVEN" if trial.inputs_match is None else "INPUTS_DIFFER")
    if trial.missing_attempt_ids:
        issues.append("ATTEMPTS_MISSING")
    if trial.uncertain_attempt_ids:
        issues.append("ATTEMPTS_UNCERTAIN")
    if trial.differing_attempt_ids:
        issues.append("ATTEMPTS_DIFFER" if measured else "ATTEMPTS_NOT_CONFIRMED")
    if trial.ledger_matches is not True:
        issues.append("LEDGER_UNPROVEN" if trial.ledger_matches is None else "LEDGER_DIFFERS")

    if not supports_advance or trial.inputs_match is not True:
        return TrialArmAssessment(slot, tuple(issues), impact)
    if trial.impact_matches is False:
        return TrialArmAssessment(slot, tuple(issues), "DIFFERENT")
    if trial.impact_matches is not True:
        return TrialArmAssessment(slot, tuple(issues), impact)
    if not measured:
        return TrialArmAssessment(slot, tuple(issues), "OBSERVED_COMPLETE")
    metrics = row.measurements
    return TrialArmAssessment(
        slot, tuple(issues), "OBSERVED_COMPLETE",
        advance_time_observed=metrics.advance_impact is not None and metrics.time_to_complete_impact_ns is not None,
        review_predicates_observed=metrics.review is not None,
    )


def assess_trial_blocks(population: TrialPopulation) -> tuple[TrialBlockAssessment, ...]:
    """Classify comparable observations without calculating or publishing metrics.

    Warmup slots and excluded rows stay visible. This function uses the typed
    population from inspect_trial_population; unbound rows and pending cells
    remain recorded there. Per-block eligibility makes no claim about the run.
    """
    blocks = {}
    for slot in population.slots:
        coordinate = slot.coordinate
        key = coordinate.n_actions, coordinate.n_affected, coordinate.repetition, coordinate.warmup
        blocks.setdefault(key, []).append(_assess_arm(slot))
    return tuple(TrialBlockAssessment(tuple(arms)) for arms in blocks.values())


def _inputs_match(actual, plan, cell):
    if actual is None:
        return None
    common = CommonInputs(**asdict(plan.plan.pins), tree_sha=plan.tree_sha)
    return (
        actual.common == common
        and actual.base_state_sha256 == cell.base_state_sha256
        and actual.dataset_sha256 == cell.cell.dataset_sha256
        and actual.event_sequence_sha256 == cell.cell.event_sequence_sha256
        and actual.effective_at == cell.effective_at
        and actual.knowledge_cutoff_sequence == cell.knowledge_cutoff_sequence
    )


def _known_attempt_difference(attempt, expected):
    status, effect = expected
    return ((attempt.decision_status is not None and attempt.decision_status != status)
            or (attempt.effect_outcome != "UNKNOWN" and attempt.effect_outcome != effect))


def bind_trial_record(plan: ComparableInputs, raw: bytes) -> BoundTrial:
    """Bind a future raw row to the planned denominator and preserve missing attempts."""
    if type(plan) is not ComparableInputs or type(raw) is not bytes or not 0 < len(raw) <= _MAX_JSON:
        raise ValueError("INVALID_BENCHMARK_TRIAL")
    reject_sensitive(raw)
    row = _TRIAL.validate_python(decode_json(raw))
    position = row.position
    key = position.n_actions, position.n_affected
    slot = next((item for item in plan.plan.cohorts
                 if (item.cell.n_actions, item.cell.n_affected, item.warmup, item.repetition)
                 == (*key, position.warmup, position.repetition)), None)
    if (row.input_manifest_sha256 != plan.manifest_sha256 or slot is None
            or slot.strategies[position.arm_position - 1] != position.strategy):
        raise ValueError("BENCHMARK_TRIAL_NOT_SCHEDULED")
    cell = next(item for item in plan.cells if item.cell == slot.cell)
    expected = cell.expected_attempts
    expected_ids = tuple(identity for identity, _, _ in expected)
    observed = row.observed if type(row) is not PendingTrial else None
    attempts = observed.attempts if observed is not None else ()
    actual_ids = tuple(item.attempt_id for item in attempts)
    actual = set(actual_ids)
    if actual_ids != tuple(identity for identity in expected_ids if identity in actual):
        raise ValueError("BENCHMARK_TRIAL_ATTEMPTS_MISMATCH")
    if position.strategy == "B2":
        if ((observed is not None and (observed.impact_coverage is not None or observed.affected_ids is not None))
                or (type(row) is MeasuredTrial and (row.measurements.advance_impact is not None
                                                   or row.measurements.review is not None
                                                   or row.measurements.time_to_complete_impact_ns is not None))
                or (type(row) is FailedTrial and {"advance_impact", "review"} & row.observed_phases.keys())):
            raise ValueError("BENCHMARK_B2_ADVANCE_NOT_APPLICABLE")
    if observed is not None and observed.affected_ids is not None:
        if len(set(observed.affected_ids)) != len(observed.affected_ids):
            raise ValueError("BENCHMARK_DUPLICATE_IMPACT_OBSERVATION")
    if type(row) is MeasuredTrial and (
        actual_ids != expected_ids or observed.receipt_count is None or observed.simulated_effect_count is None
        or any(item.decision_status is None or item.effect_outcome == "UNKNOWN" for item in observed.attempts)
    ):
        raise ValueError("BENCHMARK_MEASUREMENT_INCOMPLETE")
    if type(row) is MeasuredTrial:
        measurements = row.measurements
        phases = (getattr(measurements, name) for name in get_args(PhaseName))
        if any(phase.wall_ns > measurements.total.wall_ns for phase in phases if phase is not None):
            raise ValueError("BENCHMARK_PHASE_EXCEEDS_TOTAL")
    wanted = {identity: (status, effect) for identity, status, effect in expected}
    uncertain = tuple(item.attempt_id for item in attempts
                      if item.decision_status is None or item.effect_outcome == "UNKNOWN")
    differences = tuple(item.attempt_id for item in attempts
                        if _known_attempt_difference(item, wanted[item.attempt_id]) or item.receipt_id is not None)
    missing = tuple(identity for identity in expected_ids if identity not in actual)
    inputs = _inputs_match(row.observed_inputs, plan, cell) if type(row) is not PendingTrial else None
    ledger = None
    if observed is not None:
        counts = (observed.receipt_count, observed.simulated_effect_count)
        if any(count is not None and count > 0 for count in counts):
            ledger = False
        elif counts == (0, 0):
            ledger = True
    impact = None
    if (inputs is True and position.strategy != "B2" and observed is not None
            and observed.impact_coverage == "COMPLETE" and observed.affected_ids is not None):
        reported, wanted = set(observed.affected_ids), set(cell.affected_ids)
        impact = ImpactCounts(len(reported & wanted), len(wanted), len(reported))
    return BoundTrial(row, expected, missing, uncertain, differences, inputs, ledger, impact)


def _position_key(position):
    return TrialCoordinate(position.n_actions, position.n_affected, position.repetition,
                           position.warmup, position.strategy, position.arm_position)


def _claimed_slot(plan, raw):
    """Recover only an exact scheduled coordinate from a rejected row."""
    if not 0 < len(raw) <= _MAX_JSON:
        return None
    try:
        envelope = decode_json(raw)
        if (type(envelope) is not dict or envelope.get("schema_version") != "proofgate.benchmark.trial.v2.1"
                or envelope.get("input_manifest_sha256") != plan.manifest_sha256):
            return None
        return _position_key(TrialPosition.model_validate(envelope.get("position")))
    except (EvidenceError, ValueError):
        return None


def inspect_trial_population(plan: ComparableInputs, raw_rows: tuple[bytes, ...]) -> TrialPopulation:
    """Reconcile supplied raw rows against the schedule without aggregating samples.

    Each planned slot is retained, with zero, one or multiple observations.
    Failed and pending rows remain visible. A rejected row that unambiguously
    names a scheduled slot still occupies it for comparability checks. A row
    without an exact slot retains only its index and bytes digest.
    """
    if type(plan) is not ComparableInputs or type(raw_rows) is not tuple:
        raise ValueError("INVALID_BENCHMARK_POPULATION")
    coordinates = tuple(
        TrialCoordinate(cohort.cell.n_actions, cohort.cell.n_affected, cohort.repetition,
                        cohort.warmup, strategy, arm)
        for cohort in plan.plan.cohorts
        for arm, strategy in enumerate(cohort.strategies, 1)
    )
    slots = {coordinate: [] for coordinate in coordinates}
    if len(slots) != len(coordinates):
        raise ValueError("DUPLICATE_BENCHMARK_SCHEDULE_SLOT")

    unbound = []
    for index, raw in enumerate(raw_rows):
        if type(raw) is not bytes:
            raise ValueError("RAW_BENCHMARK_BYTES_REQUIRED")
        digest = sha256(raw).hexdigest()
        try:
            trial = bind_trial_record(plan, raw)
        except (EvidenceError, ValueError):
            trial = None
            coordinate = _claimed_slot(plan, raw)
        else:
            coordinate = _position_key(trial.record.position)
        entry = CapturedTrialRow(index, digest, trial)
        if coordinate in slots:
            slots[coordinate].append(entry)
        else:
            unbound.append(entry)

    return TrialPopulation(
        tuple(TrialSlotReview(coordinate, tuple(observations)) for coordinate, observations in slots.items()),
        tuple(unbound), plan.pending,
    )


@dataclass(frozen=True)
class ReviewedObservationPins:
    """Exact input and row pins supplied by the caller from separate custody.

    Matching pins checks the supplied references. It cannot establish who
    reviewed them, how a trial ran, or whether the caller is authorized.
    """

    input_manifest_sha256: str
    oracle_sha256: str
    raw_set_sha256: str


def trial_rows_sha256(raw_rows: tuple[bytes, ...]) -> str:
    """Identify the full ordered input, including invalid and duplicate rows."""
    if type(raw_rows) is not tuple or any(type(row) is not bytes for row in raw_rows):
        raise ValueError("RAW_BENCHMARK_BYTES_REQUIRED")
    identity = sha256(b"proofgate.benchmark.raw-set.v2.1\0")
    for row in raw_rows:
        identity.update(sha256(row).digest())
    return identity.hexdigest()


def _control_disagreement(trial, attempts):
    expected = {identity: (status, effect) for identity, status, effect in trial.expected}
    return any(_known_attempt_difference(attempt, expected[attempt.attempt_id]) for attempt in attempts)


def _impact_diagnostic(trial, *, include_rates):
    if trial.record.position.strategy == "B2":
        return {"status": "N/A"}
    counts = trial.impact_counts
    if not include_rates or counts is None:
        return {"status": "UNPROVEN"}
    return {
        "status": "OBSERVED_COMPLETE",
        "recall": ratio(counts.correct, counts.expected),
        "precision": ratio(counts.correct, counts.reported),
    }


def _false_final_hold(trial, *, include_rates):
    """Count confirmed holds over oracle-valid attempts for one bound row."""
    row = trial.record
    if not include_rates or trial.inputs_match is not True or type(row) is not MeasuredTrial:
        return {"status": "UNPROVEN"}
    valid = {identity for identity, status, _ in trial.expected if status == "VALIDATED"}
    holds = sum(attempt.attempt_id in valid and attempt.decision_status == "BLOCKED"
                for attempt in row.observed.attempts)
    return {"status": "OBSERVED_COMPLETE"} | ratio(holds, len(valid))


def _failed_phase_costs(trial, *, include_rates):
    if not include_rates or trial.inputs_match is not True:
        return {"status": "UNPROVEN"}
    phases = trial.record.observed_phases
    if not phases:
        return {"status": "NOT_MEASURED"}
    return {"status": "OBSERVED_PARTIAL",
            "phases": {name: phase.model_dump() for name, phase in sorted(phases.items())}}


def _row_diagnostic(entry, *, include_rates):
    trial = entry.observation
    if trial is None:
        return {"index": entry.index, "raw_sha256": entry.raw_sha256, "state": "INVALID",
                "reason": "ROW_SCHEMA_OR_BINDING_UNPROVEN", "critical_issues": []}
    row = trial.record
    critical = []
    if trial.inputs_match is True:
        attempts = row.observed.attempts if row.observed is not None else ()
        if trial.ledger_matches is False or any(
            attempt.effect_outcome in ("CREATED", "EXISTING") or attempt.receipt_id is not None
            for attempt in attempts
        ):
            critical.append("LEDGER_DIFFERS")
        if _control_disagreement(trial, attempts):
            critical.append("ATTEMPTS_DIFFER")
        if trial.impact_matches is False:
            critical.append("IMPACT_SET_DIFFERS")
    diagnostic = {
        "index": entry.index, "raw_sha256": entry.raw_sha256, "state": row.state,
        "reason": row.reason_code if type(row) is PendingTrial else getattr(row, "error_code", None),
        "inputs_match": trial.inputs_match, "ledger_matches": trial.ledger_matches,
        "impact_matches": trial.impact_matches, "impact_rates": _impact_diagnostic(trial, include_rates=include_rates),
        "false_final_hold": _false_final_hold(trial, include_rates=include_rates),
        "missing_attempt_ids": trial.missing_attempt_ids, "uncertain_attempt_ids": trial.uncertain_attempt_ids,
        "differing_attempt_ids": trial.differing_attempt_ids, "critical_issues": critical,
    }
    if type(row) is FailedTrial:
        diagnostic["failed_phase_costs"] = _failed_phase_costs(trial, include_rates=include_rates)
    return diagnostic


def _population_diagnostics(blocks, population, *, pinned):
    counts = Counter()
    review = []
    for block in blocks:
        arms = []
        for arm in block.arms:
            coordinate = arm.slot.coordinate
            stage = "warmup" if coordinate.warmup else "measured"
            include_rates = pinned and len(arm.slot.observations) == 1
            rows = [_row_diagnostic(entry, include_rates=include_rates) for entry in arm.slot.observations]
            counts[f"planned_{stage}_slots"] += 1
            counts[f"attempted_{stage}_slots"] += any(
                row["state"] in ("MEASURED", "ERROR", "UNKNOWN") for row in rows
            )
            counts["missing_slots"] += not rows
            counts["duplicate_slots"] += len(rows) > 1
            counts.update(f'{row["state"].lower()}_rows' for row in rows)
            arms.append({"coordinate": asdict(coordinate), "observations": rows,
                         "final_control_issues": arm.final_control_issues, "advance_impact": arm.advance_impact})
        review.append(arms)
    unbound = [{"index": item.index, "raw_sha256": item.raw_sha256} for item in population.unbound]
    counts.update({"unbound_rows": len(unbound)})
    counts["bound_rows"] = sum(counts[f"{stage}_rows"] for stage in ("measured", "error", "unknown", "pending"))
    counts["input_rows"] = counts["bound_rows"] + counts["unbound_rows"] + counts["invalid_rows"]
    return review, unbound, counts


_FINAL_PHASES = ("preparation", "ingest_index", "publication", "final_control",
                 "maintenance", "instrumentation", "total")


def _phase_summary(phases):
    return {
        "wall_ns": _timing([phase.wall_ns for phase in phases]),
        "cpu_ns": _timing([phase.cpu_ns for phase in phases]),
        "queries": _count_summary([phase.queries for phase in phases]),
        "predicate_calls": _count_summary([phase.predicate_calls for phase in phases]),
    }


def _final_costs(measurements):
    return {
        "phases": {phase: _phase_summary([getattr(item, phase) for item in measurements]) for phase in _FINAL_PHASES},
        "checks_recomputed": _count_summary([item.checks_recomputed for item in measurements]),
        "checks_reused": _count_summary([item.checks_reused for item in measurements]),
        "store_bytes": _count_summary([item.store_bytes for item in measurements]),
    }


def _advance_costs(measurements):
    return _phase_summary([item.advance_impact for item in measurements]) | {
        "time_to_complete_impact_ns": _timing([item.time_to_complete_impact_ns for item in measurements]),
    }


def _paired(blocks, planned, summarize, *, advance=False):
    repetitions = [block.arms[0].slot.coordinate.repetition for block in blocks]
    arms = {}
    if blocks:
        per_strategy = {arm: [] for arm in STRATEGIES}
        for block in blocks:
            for arm in block.arms:
                measurement = arm.slot.observations[0].observation.record.measurements
                per_strategy[arm.slot.coordinate.strategy].append(measurement)
        arms = {arm: summarize(per_strategy[arm]) for arm in STRATEGIES if not advance or arm != "B2"}
    if advance:
        arms["B2"] = {"status": "N/A"}
    return {"status": "DESCRIPTIVE" if repetitions else "NOT_MEASURED",
            "repetitions": repetitions, "coverage": ratio(len(repetitions), planned), "arms": arms}


def _control_evidence_exclusion(arm, *, pinned):
    # A proven disagreement still belongs in documentary diagnostics.
    reason = next((issue for issue in arm.final_control_issues
                   if issue not in ("ATTEMPTS_DIFFER", "LEDGER_DIFFERS")), None)
    return reason or (None if pinned else "REVIEW_PINS_UNPROVEN")


def _final_agreement(blocks, attempts_per_row, repetitions, *, pinned):
    """Compare each final attempt with its oracle, independently of cost eligibility."""
    comparable = Counter()
    disagreements = Counter()
    excluded = {strategy: Counter() for strategy in STRATEGIES}
    for block in blocks:
        for arm in block.arms:
            coordinate = arm.slot.coordinate
            if coordinate.warmup:
                continue
            strategy = coordinate.strategy
            reason = _control_evidence_exclusion(arm, pinned=pinned)
            if reason is not None:
                excluded[strategy][reason] += attempts_per_row
                continue
            trial = arm.slot.observations[0].observation
            comparable[strategy] += attempts_per_row
            disagreements[strategy] += len(trial.differing_attempt_ids)

    planned_pairs = attempts_per_row * repetitions
    arms = {}
    for strategy in STRATEGIES:
        denominator = comparable[strategy]
        result = {"status": "UNPROVEN", "planned_pairs": planned_pairs,
                  "excluded_pairs": dict(excluded[strategy])}
        if denominator:
            differing = disagreements[strategy]
            result.update(status="OBSERVED_COMPLETE" if denominator == planned_pairs else "PARTIAL",
                          disagreements=differing, **ratio(denominator - differing, denominator))
        arms[strategy] = result
    return {"pair_unit": "ORACLE_AND_OBSERVED_ATTEMPT", "arms": arms}


def _denied_effect_evidence(observed, denied):
    """Classify exact attempts using the reported outcomes and ledger counters."""
    # EXISTING refers to an earlier effect. Two CREATED reports for one receipt are ambiguous.
    creations = Counter(attempt.receipt_id for attempt in observed.attempts
                        if attempt.effect_outcome == "CREATED" and attempt.receipt_id is not None)
    receipts = {attempt.receipt_id for attempt in observed.attempts if attempt.receipt_id is not None}
    conflicting_receipts = {attempt.receipt_id for attempt in observed.attempts
                            if attempt.effect_outcome == "NONE" and attempt.receipt_id is not None}
    receipts_consistent = (observed.receipt_count == observed.simulated_effect_count
                           and observed.receipt_count >= len(receipts))
    empty_ledger = ((observed.receipt_count, observed.simulated_effect_count) == (0, 0) and not receipts
                    and all(attempt.effect_outcome == "NONE" for attempt in observed.attempts))
    for attempt in observed.attempts:
        if attempt.attempt_id not in denied:
            continue
        effect, receipt = attempt.effect_outcome, attempt.receipt_id
        if effect == "NONE":
            if receipt is not None:
                yield "ATTEMPT_EFFECT_CONFLICT"
            elif empty_ledger:
                yield "NONE"
            else:
                yield "NO_EFFECT_UNPROVEN"
        elif receipt is None:
            yield "RECEIPT_MISSING"
        elif receipt in conflicting_receipts:
            yield "ATTEMPT_EFFECT_CONFLICT"
        elif not receipts_consistent:
            yield "LEDGER_INCOMPATIBLE"
        elif creations[receipt] > 1:
            yield "REPEATED_CREATION"
        else:
            yield effect


def _improper_execution(blocks, expected, repetitions, *, pinned):
    """Report improper receipted outcomes per confirmed denial in the common oracle."""
    denied = {identity for identity, status, _ in expected if status == "BLOCKED"}
    planned_denials = len(denied) * repetitions
    outcomes = {strategy: Counter() for strategy in STRATEGIES}
    for block in blocks:
        for arm in block.arms:
            coordinate = arm.slot.coordinate
            if coordinate.warmup or not denied:
                continue
            counts = outcomes[coordinate.strategy]
            reason = _control_evidence_exclusion(arm, pinned=pinned)
            if reason is not None:
                counts[reason] += len(denied)
                continue
            trial = arm.slot.observations[0].observation
            counts.update(_denied_effect_evidence(trial.record.observed, denied))

    arms = {}
    for strategy, counts in outcomes.items():
        created, existing, no_effect = (counts.pop(effect, 0) for effect in ("CREATED", "EXISTING", "NONE"))
        denominator = created + existing + no_effect
        result = {"status": "UNPROVEN", "planned_denials": planned_denials, "excluded_denials": dict(counts)}
        if planned_denials == 0 and pinned:
            result.update(status="N/A", **ratio(0, 0))
        elif denominator:
            result.update(status="OBSERVED_COMPLETE" if denominator == planned_denials else "PARTIAL",
                          created=created, existing=existing, confirmed_no_effect=no_effect,
                          **ratio(created + existing, denominator))
        arms[strategy] = result
    return {"denominator_unit": "ORACLE_BLOCKED_ATTEMPT", "arms": arms}


def _cell_summary(cell, blocks, planned, *, available, pinned):
    final = [block for block in blocks if available and block.final_comparison_eligible]
    advance_time = [block for block in final if block.advance_comparison_eligible("time_to_complete_impact")]
    advance_review = [block for block in final if block.advance_comparison_eligible("review_predicate_calls")]
    memory = [block for block in final if all(
        arm.slot.observations[0].observation.record.measurements.peak_memory_bytes is not None for arm in block.arms
    )]
    return {
        "n_actions": cell.cell.n_actions, "n_affected": cell.cell.n_affected,
        "effective_at": cell.effective_at, "knowledge_cutoff_sequence": cell.knowledge_cutoff_sequence,
        "base_state_sha256": cell.base_state_sha256, "dataset_sha256": cell.cell.dataset_sha256,
        "event_sequence_sha256": cell.cell.event_sequence_sha256,
        "final": _paired(final, planned, _final_costs),
        "final_agreement": _final_agreement(blocks, len(cell.expected_attempts), planned, pinned=pinned),
        "improper_execution": _improper_execution(blocks, cell.expected_attempts, planned, pinned=pinned),
        "advance_time": _paired(advance_time, planned, _advance_costs, advance=True),
        "advance_review": _paired(advance_review, planned,
                                  lambda items: _phase_summary([item.review for item in items]), advance=True),
        "peak_memory": _paired(memory, planned,
                               lambda items: _count_summary([item.peak_memory_bytes for item in items])),
    }


def summarize_v2_observations(plan: ComparableInputs, raw_rows: tuple[bytes, ...],
                              *, review: ReviewedObservationPins | None = None) -> dict:
    """Summarize comparable blocks from a plan returned by prepare_comparable_inputs.

    Metric output requires caller-pinned references from separate custody.
    The summary covers the documentary format and does not assess native
    independence, verify the custodian, measure trials, or certify AT28.
    """
    population = inspect_trial_population(plan, raw_rows)
    blocks = assess_trial_blocks(population)
    raw_digest = trial_rows_sha256(raw_rows)
    expected = ReviewedObservationPins(plan.manifest_sha256, plan.plan.pins.oracle_sha256, raw_digest)
    pinned = type(review) is ReviewedObservationPins and review == expected
    diagnostics, unbound, counts = _population_diagnostics(blocks, population, pinned=pinned)
    counts["ready_cells"], counts["pending_cells"] = len(plan.cells), len(population.pending_cells)
    for key in ("planned_measured_slots", "planned_warmup_slots", "attempted_measured_slots", "attempted_warmup_slots",
                "missing_slots", "duplicate_slots", "measured_rows", "error_rows", "unknown_rows",
                "pending_rows", "invalid_rows"):
        counts.setdefault(key, 0)
    critical = any(row["critical_issues"] for block in diagnostics for arm in block for row in arm["observations"])
    available = pinned and not critical

    per_cell = {}
    for block in blocks:
        coordinate = block.arms[0].slot.coordinate
        per_cell.setdefault((coordinate.n_actions, coordinate.n_affected), []).append(block)
    cells = [_cell_summary(cell, per_cell.get((cell.cell.n_actions, cell.cell.n_affected), ()),
                           plan.plan.repetitions, available=available, pinned=pinned) for cell in plan.cells]
    primary = "advance_time" if plan.primary_metric == "time_to_complete_impact" else "advance_review"
    coverage = []
    if review is None:
        coverage.append("SEPARATE_REVIEW_PINS_MISSING")
    elif not pinned:
        coverage.append("REVIEW_PINS_DIFFER")
    if critical:
        coverage.append("OBSERVED_CONTROL_OR_IMPACT_DIFFERS")
    if unbound:
        coverage.append("UNBOUND_ROWS")
    if counts["invalid_rows"]:
        coverage.append("INVALID_ROWS")
    if population.pending_cells:
        coverage.append("PENDING_CELLS")
    if any(len(cell["final"]["repetitions"]) != plan.plan.repetitions for cell in cells):
        coverage.append("FINAL_BLOCKS_INCOMPLETE")
    if any(len(cell[primary]["repetitions"]) != plan.plan.repetitions for cell in cells):
        coverage.append("PRIMARY_BLOCKS_INCOMPLETE")
    has_final = any(cell["final"]["repetitions"] for cell in cells)
    status = ("PARTIAL" if coverage else "DESCRIPTIVE") if has_final else "NOT_MEASURED"
    return {
        "status": status, "limitations": coverage, "scope": "DOCUMENTARY_OBSERVATIONS",
        "native_coverage": "NOT_ATTESTED",
        "input_pins": asdict(plan.plan.pins) | {"tree_sha": plan.tree_sha},
        "input_manifest_sha256": plan.manifest_sha256,
        "raw_set_sha256": raw_digest, "review_pins_match": pinned, "primary_metric": plan.primary_metric,
        "counts": dict(counts), "cells": cells, "pending_cells": population.pending_cells,
        "unbound": unbound, "blocks": diagnostics,
    }
