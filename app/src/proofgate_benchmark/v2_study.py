"""Prepare paired, pseudonymous study observations for later review."""

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
import re

from proofgate.value_formats import utc_time


_PARTICIPANT = re.compile(r"participant-[a-f0-9]{12}")
_SHA256 = re.compile(r"[a-f0-9]{64}")
_EXCESS_TIME_PRECISION = re.compile(r"[.,][0-9]{7}")
_ARMS = {"manual", "proofgate"}
_ROLES = {"integrator", "devops-security", "process-owner"}


@dataclass(frozen=True)
class StudyTrial:
    participant: str
    role: str
    consent_ref_sha256: str
    arm: str
    position: int
    oracle_sha256: str
    expected_ids: frozenset[str] | None
    reported_ids: frozenset[str] | None
    duration_ms: int
    observed_steps: int
    help_count: int
    error_count: int
    timed_out: bool
    edited_core: bool
    case_id: str | None = None
    fixture_sha256: str | None = None
    started_at: str | None = None
    finished_at: str | None = None


@dataclass(frozen=True)
class StudyObservation:
    trial: StudyTrial
    correct: int
    expected: int
    reported: int

    @property
    def recall(self):
        return self.correct / self.expected if self.expected else None

    @property
    def precision(self):
        return self.correct / self.reported if self.reported else None


class StudySetStatus(StrEnum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class StudySetComparison:
    status: StudySetStatus
    missing: tuple[str, ...] | None = None
    extra: tuple[str, ...] | None = None
    reason: str | None = None


def _valid_ids(ids):
    return type(ids) is frozenset and all(type(item) is str and 0 < len(item) <= 128 for item in ids)


def _compare_ids(expected, observed, *, authorized_ids=None):
    if expected is None or observed is None:
        return StudySetComparison(StudySetStatus.INDETERMINATE, reason="IDS_MISSING")
    if not _valid_ids(expected) or not _valid_ids(observed):
        return StudySetComparison(StudySetStatus.INDETERMINATE, reason="INVALID_IDS")
    if authorized_ids is not None and not (expected | observed) <= authorized_ids:
        return StudySetComparison(StudySetStatus.INDETERMINATE, reason="IDS_OUTSIDE_FIXTURE")
    missing = tuple(sorted(expected - observed))
    extra = tuple(sorted(observed - expected))
    status = StudySetStatus.MISMATCH if missing or extra else StudySetStatus.MATCH
    return StudySetComparison(status, missing, extra)


def _validate_interval(trial):
    start, finish = trial.started_at, trial.finished_at
    if start is None and finish is None:
        return None
    if start is None or finish is None:
        raise ValueError("STUDY_INTERVAL_INCOMPLETE")
    # ISO parsing can truncate fractions beyond microseconds.
    if any(type(value) is not str or _EXCESS_TIME_PRECISION.search(value) for value in (start, finish)):
        raise ValueError("INVALID_STUDY_INTERVAL")
    try:
        started_at, finished_at = utc_time(start), utc_time(finish)
    except ValueError:
        raise ValueError("INVALID_STUDY_INTERVAL") from None
    if finished_at < started_at:
        raise ValueError("INVALID_STUDY_INTERVAL")
    elapsed_us = (finished_at - started_at) // timedelta.resolution
    if elapsed_us != trial.duration_ms * 1000:
        raise ValueError("STUDY_DURATION_MISMATCH")
    return started_at, finished_at


def _validate_trial(trial):
    if type(trial) is not StudyTrial:
        raise ValueError("STUDY_TRIAL_REQUIRED")
    if (type(trial.participant) is not str or not _PARTICIPANT.fullmatch(trial.participant)
            or type(trial.role) is not str or trial.role not in _ROLES
            or type(trial.arm) is not str or trial.arm not in _ARMS
            or type(trial.position) is not int or trial.position not in (1, 2)):
        raise ValueError("INVALID_STUDY_COORDINATES")
    if not all(type(pin) is str and _SHA256.fullmatch(pin) for pin in (trial.consent_ref_sha256, trial.oracle_sha256)):
        raise ValueError("INVALID_STUDY_PIN")
    counters = (trial.duration_ms, trial.observed_steps, trial.help_count, trial.error_count)
    if any(type(count) is not int or not 0 <= count < 2**63 for count in counters):
        raise ValueError("INVALID_STUDY_OBSERVATION")
    if type(trial.timed_out) is not bool or type(trial.edited_core) is not bool:
        raise ValueError("INVALID_STUDY_OBSERVATION")
    return _validate_interval(trial)


def _observation(trial):
    if not _valid_ids(trial.expected_ids) or not _valid_ids(trial.reported_ids):
        raise ValueError("INVALID_STUDY_OBSERVATION")
    return StudyObservation(trial, len(trial.expected_ids & trial.reported_ids),
                            len(trial.expected_ids), len(trial.reported_ids))


def _validate_pair(first, second):
    first_interval = _validate_trial(first)
    second_interval = _validate_trial(second)
    a_id = first.participant, first.role, first.consent_ref_sha256, first.oracle_sha256
    b_id = second.participant, second.role, second.consent_ref_sha256, second.oracle_sha256
    if (a_id != b_id or first.arm == second.arm
            or (first.position, second.position) != (1, 2)):
        raise ValueError("STUDY_PAIR_MISMATCH")
    if first_interval is not None and second_interval is not None and first_interval[1] > second_interval[0]:
        raise ValueError("STUDY_PAIR_TIME_ORDER_MISMATCH")


def prepare_paired_observations(first: StudyTrial, second: StudyTrial) -> tuple[StudyObservation, StudyObservation]:
    """Prepare observations in a shared ID namespace. Variant plans need the oracle review."""
    _validate_pair(first, second)
    if (first.case_id, first.fixture_sha256) != (second.case_id, second.fixture_sha256):
        raise ValueError("STUDY_PAIR_NAMESPACE_MISMATCH")
    if _compare_ids(first.expected_ids, second.expected_ids).status is not StudySetStatus.MATCH:
        raise ValueError("STUDY_PAIR_EXPECTATIONS_NOT_EQUAL")
    return _observation(first), _observation(second)
