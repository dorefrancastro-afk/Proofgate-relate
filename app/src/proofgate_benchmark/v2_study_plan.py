"""Check an offline cohort plan without creating participants or observations."""

from collections import Counter
from dataclasses import dataclass, field
import re
from statistics import median
from typing import Literal

from proofgate_evidence.integrity import identifier
from proofgate_graph.validation import utc_time

from .v2_study import (
    StudySetComparison, StudySetStatus, StudyTrial, _ARMS, _ROLES, _SHA256,
    _compare_ids, _valid_ids, _validate_pair,
)


_GIT_ID = re.compile(r"[a-f0-9]{40}")
_MAX_SLOTS = 60
_MAX_TARGETS = 100


@dataclass(frozen=True)
class StudyCasePlan:
    case_id: str
    fixture_sha256: str | None
    expected_targets: frozenset[str]


@dataclass(frozen=True)
class StudyRoleSlot:
    """An unassigned slot. It carries no identity, consent or outcome."""

    role: str
    first_arm: str
    first_case_id: str


@dataclass(frozen=True)
class StudyPlanCut:
    effective_at: str
    knowledge_cutoff_sequence: int


@dataclass(frozen=True)
class StudyCohortPlan:
    candidate_sha: str | None
    candidate_tree: str | None
    lock_sha256: str | None
    protocol_sha256: str | None
    oracle_sha256: str | None
    cut: StudyPlanCut | None
    time_limit_ms: int
    cases: tuple[StudyCasePlan, ...]
    slots: tuple[StudyRoleSlot, ...]


@dataclass(frozen=True)
class StudyCohortPlanReview:
    """Structural review, including missing pins and the intended order."""

    missing: tuple[str, ...]
    order: tuple[tuple[str, tuple[str, str], tuple[str, str]], ...]
    measurement_status: Literal["NOT_MEASURED"] = field(default="NOT_MEASURED", init=False)

    @property
    def status(self) -> Literal["INCOMPLETE", "PENDING"]:
        return "INCOMPLETE" if self.missing else "PENDING"


def _pin(value, pattern, name, missing):
    if value is None:
        missing.append(name)
    elif type(value) is not str or not pattern.fullmatch(value):
        raise ValueError("INVALID_STUDY_PLAN_PIN")


def _validate_cut(cut, missing):
    if cut is None:
        missing.append("cut")
        return
    if (type(cut) is not StudyPlanCut or type(cut.knowledge_cutoff_sequence) is not int
            or not 0 <= cut.knowledge_cutoff_sequence < 2**63):
        raise ValueError("INVALID_STUDY_PLAN_CUT")
    try:
        utc_time(cut.effective_at)
    except (TypeError, ValueError):
        raise ValueError("INVALID_STUDY_PLAN_CUT") from None


def _cases(cases, missing):
    if type(cases) is not tuple or len(cases) != 2:
        raise ValueError("INVALID_STUDY_PLAN_CASES")
    ids = []
    for case in cases:
        if (type(case) is not StudyCasePlan or not identifier(case.case_id) or case.case_id in ids
                or type(case.expected_targets) is not frozenset or not 0 < len(case.expected_targets) <= _MAX_TARGETS
                or not _valid_ids(case.expected_targets)):
            raise ValueError("INVALID_STUDY_PLAN_CASES")
        _pin(case.fixture_sha256, _SHA256, f"fixture:{case.case_id}", missing)
        ids.append(case.case_id)
    if cases[0].expected_targets != cases[1].expected_targets:
        raise ValueError("STUDY_PLAN_CASE_CRITERIA_MISMATCH")
    if cases[0].fixture_sha256 is not None and cases[0].fixture_sha256 == cases[1].fixture_sha256:
        raise ValueError("STUDY_PLAN_FIXTURES_NOT_DISTINCT")
    return tuple(ids)


def _order(slots, cases):
    if type(slots) is not tuple or not len(_ROLES) <= len(slots) <= _MAX_SLOTS:
        raise ValueError("INVALID_STUDY_PLAN_SLOTS")
    order = []
    counts = Counter()
    for slot in slots:
        if (type(slot) is not StudyRoleSlot or type(slot.role) is not str or slot.role not in _ROLES
                or type(slot.first_arm) is not str or slot.first_arm not in _ARMS
                or type(slot.first_case_id) is not str or slot.first_case_id not in cases):
            raise ValueError("INVALID_STUDY_PLAN_SLOT")
        second_arm, = _ARMS - {slot.first_arm}
        second_case = cases[1] if slot.first_case_id == cases[0] else cases[0]
        if order and order[-1][1][0] == slot.first_arm:
            raise ValueError("STUDY_PLAN_ORDER_NOT_ALTERNATING")
        order.append((slot.role, (slot.first_arm, slot.first_case_id), (second_arm, second_case)))
        counts[slot.first_arm, slot.first_case_id] += 1
    if {role for role, _, _ in order} != _ROLES:
        raise ValueError("STUDY_PLAN_ROLE_COVERAGE_MISSING")
    combinations = [counts[arm, case] for arm in _ARMS for case in cases]
    first_case_totals = [sum(counts[arm, case] for arm in _ARMS) for case in cases]
    if max(combinations) - min(combinations) > 1 or abs(first_case_totals[0] - first_case_totals[1]) > 1:
        raise ValueError("STUDY_PLAN_CASE_ORDER_UNBALANCED")
    return tuple(order)


def review_cohort_plan(
    plan: StudyCohortPlan, *, expected_candidate_sha: str, expected_candidate_tree: str,
) -> StudyCohortPlanReview:
    """Check only the proposed structure against independently selected Git coordinates.

    Expected targets are normalized labels from the proposed oracle rubric.
    Matching them does not certify fixture equivalence or any observed result.
    """
    if (type(plan) is not StudyCohortPlan or type(plan.time_limit_ms) is not int
            or not 0 < plan.time_limit_ms < 2**63):
        raise ValueError("INVALID_STUDY_PLAN")
    if not all(type(key) is str and _GIT_ID.fullmatch(key)
               for key in (expected_candidate_sha, expected_candidate_tree)):
        raise ValueError("INVALID_STUDY_PLAN_CANDIDATE")

    missing = []
    for name, expected in (("candidate_sha", expected_candidate_sha), ("candidate_tree", expected_candidate_tree)):
        supplied = getattr(plan, name)
        _pin(supplied, _GIT_ID, name, missing)
        if supplied is not None and supplied != expected:
            raise ValueError("STUDY_PLAN_CANDIDATE_MISMATCH")
    for name in ("lock_sha256", "protocol_sha256", "oracle_sha256"):
        _pin(getattr(plan, name), _SHA256, name, missing)

    _validate_cut(plan.cut, missing)
    order = _order(plan.slots, _cases(plan.cases, missing))
    return StudyCohortPlanReview(tuple(missing), order)


@dataclass(frozen=True)
class StudyOracleProjection:
    """A reviewed case projection of the already pinned oracle and fixture."""

    oracle_sha256: str
    case_id: str
    fixture_sha256: str
    expected_id_to_target: tuple[tuple[str, str], ...]
    fixture_ids: frozenset[str]


@dataclass(frozen=True)
class StudyOracleCaseReview:
    case_id: str
    fixture_sha256: str
    declared_expectation: StudySetComparison
    reported: StudySetComparison


@dataclass(frozen=True)
class StudyOraclePairReview:
    expectation_status: StudySetStatus
    oracle_sha256: str | None = None
    cases: tuple[StudyOracleCaseReview, ...] = ()
    reason: str | None = None


def _case_review(case, trial, projection, oracle_sha256):
    if projection is None:
        return None, "ORACLE_PROJECTION_MISSING"
    if type(projection) is not StudyOracleProjection:
        return None, "INVALID_ORACLE_PROJECTION"
    if (projection.oracle_sha256, projection.case_id, projection.fixture_sha256) != (
        oracle_sha256, case.case_id, case.fixture_sha256,
    ):
        return None, "ORACLE_PROJECTION_MISMATCH"
    if trial.case_id is None or trial.fixture_sha256 is None:
        return None, "TRIAL_CASE_BINDING_MISSING"
    if (trial.case_id, trial.fixture_sha256, trial.oracle_sha256) != (
        case.case_id, case.fixture_sha256, oracle_sha256,
    ):
        return None, "TRIAL_CASE_MISMATCH"

    mapping = projection.expected_id_to_target
    allowed = projection.fixture_ids
    if (type(mapping) is not tuple or len(mapping) != len(case.expected_targets)
            or type(allowed) is not frozenset or not 0 < len(allowed) <= _MAX_TARGETS
            or not _valid_ids(allowed) or not all(identifier(ref) for ref in allowed)):
        return None, "INVALID_ORACLE_PROJECTION"
    native, targets = set(), set()
    for item in mapping:
        if type(item) is not tuple or len(item) != 2:
            return None, "INVALID_ORACLE_PROJECTION"
        ref, target = item
        if type(ref) is not str or ref not in allowed or type(target) is not str:
            return None, "INVALID_ORACLE_PROJECTION"
        native.add(ref)
        targets.add(target)
    if len(native) != len(mapping) or frozenset(targets) != case.expected_targets:
        return None, "INVALID_ORACLE_PROJECTION"
    expected = frozenset(native)
    return StudyOracleCaseReview(
        case.case_id, case.fixture_sha256,
        _compare_ids(expected, trial.expected_ids, authorized_ids=allowed),
        _compare_ids(expected, trial.reported_ids, authorized_ids=allowed),
    ), None


def review_paired_oracle(
    plan: StudyCohortPlan, slot_index: int, first: StudyTrial, second: StudyTrial, *,
    expected_candidate_sha: str, expected_candidate_tree: str, expected_oracle_sha256: str,
    projections: tuple[StudyOracleProjection | None, StudyOracleProjection | None],
) -> StudyOraclePairReview:
    """Review normalized expectations and answers without verifying origin or accepting a study.

    The caller selects the candidate and oracle pins independently and supplies
    projections in trial order. Only fixture-local references from the reviewed
    inventory can appear in a difference. Metrics and consent stay external.
    """
    unknown = StudySetStatus.INDETERMINATE
    try:
        plan_review = review_cohort_plan(
            plan, expected_candidate_sha=expected_candidate_sha, expected_candidate_tree=expected_candidate_tree,
        )
        _validate_pair(first, second)
    except ValueError as error:
        return StudyOraclePairReview(unknown, reason=str(error))
    if plan_review.missing:
        return StudyOraclePairReview(unknown, reason="STUDY_PLAN_INCOMPLETE")
    if (type(expected_oracle_sha256) is not str or not _SHA256.fullmatch(expected_oracle_sha256)
            or plan.oracle_sha256 != expected_oracle_sha256):
        return StudyOraclePairReview(unknown, reason="STUDY_ORACLE_PIN_MISMATCH")
    if (type(slot_index) is not int or not 0 <= slot_index < len(plan_review.order)
            or type(projections) is not tuple or len(projections) != 2):
        return StudyOraclePairReview(unknown, reason="INVALID_STUDY_PAIR_BINDING")

    role, first_slot, second_slot = plan_review.order[slot_index]
    if (first.role != role or (first.arm, first.case_id) != first_slot
            or (second.arm, second.case_id) != second_slot):
        return StudyOraclePairReview(unknown, reason="STUDY_PAIR_SLOT_MISMATCH")
    cases = {case.case_id: case for case in plan.cases}
    reviews = []
    for trial, projection in zip((first, second), projections, strict=True):
        compared, reason = _case_review(cases[trial.case_id], trial, projection, expected_oracle_sha256)
        if reason is not None:
            return StudyOraclePairReview(unknown, reason=reason)
        reviews.append(compared)
    statuses = {item.declared_expectation.status for item in reviews}
    overall = unknown if unknown in statuses else (
        StudySetStatus.MISMATCH if StudySetStatus.MISMATCH in statuses else StudySetStatus.MATCH
    )
    return StudyOraclePairReview(overall, expected_oracle_sha256, tuple(reviews))


@dataclass(frozen=True)
class StudyPairTrials:
    """Two recorded trials; either trial may have an absent answer."""

    slot_index: int
    first: StudyTrial
    second: StudyTrial
    # Opaque pin supplied by the caller for an already authorized capture.
    capture_sha256: str | None = None


def _measurement_status(denominator):
    if denominator is None:
        return "NOT_MEASURED"
    return "OBSERVED" if denominator else "N/A"


@dataclass(frozen=True)
class StudyRate:
    correct: int | None
    denominator: int | None

    @property
    def status(self) -> Literal["OBSERVED", "N/A", "NOT_MEASURED"]:
        return _measurement_status(self.denominator)

    @property
    def value(self) -> float | None:
        return self.correct / self.denominator if self.denominator else None


@dataclass(frozen=True)
class StudyMedian:
    value: int | float | None
    samples: int | None

    @property
    def status(self) -> Literal["OBSERVED", "N/A", "NOT_MEASURED"]:
        return _measurement_status(self.samples)


@dataclass(frozen=True)
class StudyTrialResult:
    case_id: str
    answer_status: Literal["EXACT", "PARTIAL", "INCORRECT", "UNVERIFIED"]
    answer_reason: str | None
    expected: int
    reported: int | None
    correct: int | None
    elapsed_ms: int
    steps: int
    help_count: int
    errors: int
    timed_out: bool
    edited_core: bool
    timing_status: Literal["INTERVAL_CONSISTENT", "DURATION_ONLY"] = "DURATION_ONLY"


@dataclass(frozen=True)
class StudyPairedResult:
    slot_index: int
    role: str
    manual: StudyTrialResult
    proofgate: StudyTrialResult
    metric_exclusions: tuple[str, ...]


@dataclass(frozen=True)
class StudyUnreviewablePair:
    slot_index: int
    reason: str


@dataclass(frozen=True)
class StudyArmSummary:
    observed_trials: int
    timeouts: int
    partial_answers: int
    core_edits: int
    total_steps: int | None
    total_help: int | None
    total_errors: int | None
    precision: StudyRate
    recall: StudyRate
    median_time_to_correct_ms: StudyMedian


@dataclass(frozen=True)
class StudyQualitativeNotes:
    """Opaque references to already authorized and anonymized study notes."""

    comprehension_sha256: str | None = None
    feedback_sha256: str | None = None
    comparator_current_process_sha256: str | None = None
    limitations_sha256: str | None = None


@dataclass(frozen=True)
class StudyQualitativeObservation:
    slot_index: int
    arm: str
    case_id: str
    candidate_sha: str
    candidate_tree: str
    lock_sha256: str
    protocol_sha256: str
    oracle_sha256: str
    fixture_sha256: str
    cut: StudyPlanCut
    capture_sha256: str
    notes: StudyQualitativeNotes


@dataclass(frozen=True)
class StudyQualitativeTrial:
    slot_index: int
    arm: str
    case_id: str
    status: Literal["REFERENCED", "NOT_RECORDED", "UNPROVEN"]
    notes: StudyQualitativeNotes | None = None
    reason: str | None = None


@dataclass(frozen=True)
class StudyQualitativeSummary:
    trials: tuple[StudyQualitativeTrial, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class StudyCohortSummary:
    status: Literal["OBSERVED", "INCOMPLETE", "NOT_MEASURED"]
    planned_pairs: int
    submitted_pairs: int
    missing_slots: tuple[int, ...]
    plan_missing: tuple[str, ...]
    unreviewable: tuple[StudyUnreviewablePair, ...]
    pairs: tuple[StudyPairedResult, ...]
    scored_pairs: int
    successful_pairs: int
    manual: StudyArmSummary
    proofgate: StudyArmSummary
    median_paired_time_delta_ms: StudyMedian
    qualitative: StudyQualitativeSummary = field(default_factory=StudyQualitativeSummary)


def _trial_result(trial, review):
    # The declaration has already matched the pinned oracle. The oracle review
    # limits both differences to the case inventory and can withhold them.
    expected = len(trial.expected_ids)
    comparison = review.reported
    if comparison.status is StudySetStatus.INDETERMINATE:
        state, correct, reported = "UNVERIFIED", None, None
    else:
        correct = expected - len(comparison.missing)
        reported = correct + len(comparison.extra)
        if comparison.status is StudySetStatus.MATCH:
            state = "EXACT"
        else:
            state = "PARTIAL" if correct else "INCORRECT"
    return StudyTrialResult(review.case_id, state, comparison.reason, expected, reported, correct, trial.duration_ms,
                            trial.observed_steps, trial.help_count, trial.error_count, trial.timed_out,
                            trial.edited_core,
                            "DURATION_ONLY" if trial.started_at is None else "INTERVAL_CONSISTENT")


def _metric_exclusions(arms, time_limit_ms):
    reasons = []
    if any(arm.edited_core for arm in arms):
        reasons.append("CORE_EDITED")
    if any(arm.elapsed_ms > time_limit_ms or (arm.timed_out and arm.elapsed_ms != time_limit_ms) for arm in arms):
        reasons.append("TIME_LIMIT_MISMATCH")
    if any(arm.answer_status == "UNVERIFIED" for arm in arms):
        reasons.append("ANSWER_UNVERIFIED")
    return tuple(reasons)


def _trial_participants(pair):
    return {trial.participant for trial in (pair.first, pair.second)
            if type(trial) is StudyTrial and type(trial.participant) is str}


def _review_pairs(plan, reviewed, trials, oracle_by_case, pins):
    slots = Counter(pair.slot_index for pair in trials)
    participants = Counter(participant for pair in trials for participant in _trial_participants(pair))
    pairs, unreviewable = [], []
    for pair in sorted(trials, key=lambda item: item.slot_index):
        slot = pair.slot_index
        if slots[slot] > 1:
            unreviewable.append(StudyUnreviewablePair(slot, "DUPLICATE_STUDY_SLOT"))
            continue
        if any(participants[participant] > 1 for participant in _trial_participants(pair)):
            unreviewable.append(StudyUnreviewablePair(slot, "DUPLICATE_STUDY_PARTICIPANT"))
            continue
        role, (_, first_case), (_, second_case) = reviewed.order[slot]
        review = review_paired_oracle(
            plan, slot, pair.first, pair.second, **pins,
            projections=(oracle_by_case[first_case], oracle_by_case[second_case]),
        )
        if review.expectation_status is not StudySetStatus.MATCH:
            reason = review.reason or (
                "STUDY_EXPECTATION_MISMATCH" if review.expectation_status is StudySetStatus.MISMATCH
                else "STUDY_EXPECTATION_UNVERIFIED"
            )
            unreviewable.append(StudyUnreviewablePair(slot, reason))
            continue
        arms = {trial.arm: _trial_result(trial, case) for trial, case in
                zip((pair.first, pair.second), review.cases, strict=True)}
        pairs.append(StudyPairedResult(slot, role, arms["manual"], arms["proofgate"],
                                       _metric_exclusions(arms.values(), plan.time_limit_ms)))
    return tuple(pairs), tuple(unreviewable)


def _qualitative_binding_matches(observation, case_id, plan, fixture_sha256):
    cut = observation.cut
    if (type(cut) is not StudyPlanCut or type(cut.knowledge_cutoff_sequence) is not int
            or type(cut.effective_at) is not str or cut != plan.cut):
        return False
    return all(type(observed) is str and observed == expected for observed, expected in (
        (observation.case_id, case_id),
        (observation.candidate_sha, plan.candidate_sha),
        (observation.candidate_tree, plan.candidate_tree),
        (observation.lock_sha256, plan.lock_sha256),
        (observation.protocol_sha256, plan.protocol_sha256),
        (observation.oracle_sha256, plan.oracle_sha256),
        (observation.fixture_sha256, fixture_sha256),
    ))


def _qualitative_trial(slot, arm, case, observations, plan, fixture_sha256, capture_sha256):
    if not observations:
        return StudyQualitativeTrial(slot, arm, case, "NOT_RECORDED")
    if len(observations) != 1:
        return StudyQualitativeTrial(slot, arm, case, "UNPROVEN", reason="DUPLICATE_NOTES")
    observation, = observations
    if not _qualitative_binding_matches(observation, case, plan, fixture_sha256):
        return StudyQualitativeTrial(slot, arm, case, "UNPROVEN", reason="NOTE_BINDING_MISMATCH")
    if (type(capture_sha256) is not str or not _SHA256.fullmatch(capture_sha256)
            or type(observation.capture_sha256) is not str or observation.capture_sha256 != capture_sha256):
        return StudyQualitativeTrial(slot, arm, case, "UNPROVEN", reason="NOTE_CAPTURE_UNPROVEN")
    notes = observation.notes
    if type(notes) is not StudyQualitativeNotes:
        return StudyQualitativeTrial(slot, arm, case, "UNPROVEN", reason="INVALID_NOTE_REFERENCES")
    references = tuple(ref for ref in (
        notes.comprehension_sha256, notes.feedback_sha256,
        notes.comparator_current_process_sha256, notes.limitations_sha256,
    ) if ref is not None)
    if not references:
        return StudyQualitativeTrial(slot, arm, case, "NOT_RECORDED")
    if not all(type(ref) is str and _SHA256.fullmatch(ref) for ref in references):
        return StudyQualitativeTrial(slot, arm, case, "UNPROVEN", reason="INVALID_NOTE_REFERENCES")
    return StudyQualitativeTrial(slot, arm, case, "REFERENCED", notes)


def _project_qualitative(plan, pairs, observations, capture_by_slot):
    # Use the arms already bound to their cases by the paired oracle review.
    case_by_arm = {(pair.slot_index, arm): getattr(pair, arm).case_id
                   for pair in pairs for arm in ("manual", "proofgate")}
    if type(observations) is not tuple or len(observations) > _MAX_SLOTS * len(_ARMS):
        trials = tuple(StudyQualitativeTrial(slot, arm, case, "UNPROVEN", reason="INVALID_NOTE_COLLECTION")
                       for (slot, arm), case in case_by_arm.items())
        return StudyQualitativeSummary(trials, ("INVALID_NOTE_COLLECTION",))

    by_arm = {}
    limitations = set()
    for observation in observations:
        if (type(observation) is not StudyQualitativeObservation or type(observation.slot_index) is not int
                or type(observation.arm) is not str or observation.arm not in _ARMS):
            limitations.add("INVALID_NOTE_COORDINATES")
            continue
        key = observation.slot_index, observation.arm
        if key not in case_by_arm:
            limitations.add("NOTE_TRIAL_UNPROVEN")
            continue
        by_arm.setdefault(key, []).append(observation)

    fixtures = {case.case_id: case.fixture_sha256 for case in plan.cases}
    trials = tuple(_qualitative_trial(slot, arm, case, by_arm.get((slot, arm), ()),
                                      plan, fixtures[case], capture_by_slot[slot])
                   for (slot, arm), case in case_by_arm.items())
    return StudyQualitativeSummary(trials, tuple(sorted(limitations)))


def _median(values, *, observed):
    values = tuple(values)
    return StudyMedian(median(values) if values else None, len(values) if observed else None)


def _arm_summary(arm, pairs, scored, successes):
    observed = tuple(getattr(pair, arm) for pair in pairs)
    responses = tuple(getattr(pair, arm) for pair in scored)
    correct = sum(trial.correct for trial in responses) if responses else None
    return StudyArmSummary(
        len(observed), sum(trial.timed_out for trial in observed),
        sum(trial.answer_status == "PARTIAL" for trial in observed), sum(trial.edited_core for trial in observed),
        sum(trial.steps for trial in observed) if observed else None,
        sum(trial.help_count for trial in observed) if observed else None,
        sum(trial.errors for trial in observed) if observed else None,
        StudyRate(correct, sum(trial.reported for trial in responses) if responses else None),
        StudyRate(correct, sum(trial.expected for trial in responses) if responses else None),
        _median((getattr(pair, arm).elapsed_ms for pair in successes), observed=bool(scored)),
    )


def summarize_paired_cohort(
    plan: StudyCohortPlan, trials: tuple[StudyPairTrials, ...], *,
    expected_candidate_sha: str, expected_candidate_tree: str, expected_oracle_sha256: str,
    projections: tuple[StudyOracleProjection | None, StudyOracleProjection | None],
    qualitative_observations: tuple[StudyQualitativeObservation, ...] = (),
) -> StudyCohortSummary:
    """Summarize supplied anonymized trials against the pinned plan and oracle.

    Use projections in plan case order. Scores share the same paired population
    in both arms, including any timeout answer captured at the limit. Timing
    medians use only pairs with two timely exact answers. Declared intervals
    must agree with the elapsed milliseconds and paired order. Legacy durations
    retain their value and are marked DURATION_ONLY. Neither the trial
    records nor their plan pins attest provenance, consent or study acceptance.
    Qualitative references must already be authorized and anonymized. Match
    their declared coordinates and opaque capture pin without reading notes
    or using them to score.
    """
    reviewed = review_cohort_plan(plan, expected_candidate_sha=expected_candidate_sha,
                                  expected_candidate_tree=expected_candidate_tree)
    if (type(trials) is not tuple or len(trials) > _MAX_SLOTS or not all(
        type(pair) is StudyPairTrials and type(pair.slot_index) is int
        and 0 <= pair.slot_index < len(reviewed.order) for pair in trials
    )):
        raise ValueError("INVALID_STUDY_COHORT_TRIALS")
    if (type(expected_oracle_sha256) is not str or not _SHA256.fullmatch(expected_oracle_sha256)
            or (plan.oracle_sha256 is not None and plan.oracle_sha256 != expected_oracle_sha256)):
        raise ValueError("STUDY_ORACLE_PIN_MISMATCH")
    if type(projections) is not tuple or len(projections) != len(plan.cases):
        raise ValueError("INVALID_STUDY_COHORT_PROJECTIONS")
    oracle_by_case = {case.case_id: projection for case, projection in zip(plan.cases, projections, strict=True)}
    pins = {"expected_candidate_sha": expected_candidate_sha, "expected_candidate_tree": expected_candidate_tree,
            "expected_oracle_sha256": expected_oracle_sha256}
    if reviewed.missing:
        pairs = ()
        unreviewable = tuple(StudyUnreviewablePair(slot, "STUDY_PLAN_INCOMPLETE")
                             for slot in sorted(pair.slot_index for pair in trials))
    else:
        pairs, unreviewable = _review_pairs(plan, reviewed, trials, oracle_by_case, pins)
    missing_slots = tuple(sorted(set(range(len(reviewed.order))) - {pair.slot_index for pair in trials}))
    scored = tuple(pair for pair in pairs if not pair.metric_exclusions)
    successes = tuple(pair for pair in scored if all(
        trial.answer_status == "EXACT" and not trial.timed_out for trial in (pair.manual, pair.proofgate)
    ))
    if reviewed.missing:
        status = "INCOMPLETE"
    elif not trials:
        status = "NOT_MEASURED"
    elif missing_slots or unreviewable or len(scored) != len(pairs):
        status = "INCOMPLETE"
    else:
        status = "OBSERVED"
    return StudyCohortSummary(
        status, len(reviewed.order), len(trials), missing_slots, reviewed.missing, unreviewable, pairs,
        len(scored), len(successes),
        _arm_summary("manual", pairs, scored, successes), _arm_summary("proofgate", pairs, scored, successes),
        _median((pair.proofgate.elapsed_ms - pair.manual.elapsed_ms for pair in successes), observed=bool(scored)),
        _project_qualitative(plan, pairs, qualitative_observations,
                             {pair.slot_index: pair.capture_sha256 for pair in trials}),
    )
