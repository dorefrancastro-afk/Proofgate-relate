"""Plan comparable benchmark cohorts without generating fixtures or running the engine."""

from dataclasses import dataclass
import re

from .checks import STRATEGIES
from .datasets import DEFAULT_SEED, SCALE_COUNTS


_DEFAULT_PROFILE = (3, 30)
_TARGETS = (5, 50, 100)
_MATRIX = tuple((total, affected, target)
                for total, counts in SCALE_COUNTS.items()
                for affected, target in zip(counts, _TARGETS, strict=True))
_GIT_SHA = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class BenchmarkPins:
    candidate_sha: str
    fixture_sha256: str
    oracle_sha256: str
    final_control_sha256: str
    lock_sha256: str
    environment_sha256: str


@dataclass(frozen=True)
class CellPins:
    n_actions: int
    n_affected: int
    dataset_sha256: str
    event_sequence_sha256: str


@dataclass(frozen=True)
class Cohort:
    cell: CellPins
    target_selectivity_pct: int
    warmup: bool
    repetition: int
    strategies: tuple[str, ...]

    @property
    def effective_selectivity_pct(self) -> float:
        return 100 * self.cell.n_affected / self.cell.n_actions


@dataclass(frozen=True)
class CohortPlan:
    pins: BenchmarkPins
    seed: int
    warmup: int
    repetitions: int
    reduction_reason: str | None
    cohorts: tuple[Cohort, ...]
    schema_version: str = "proofgate.benchmark.cohorts.v2.1"
    primary_cell: tuple[int, int] = (100, 5)
    advance_impact_not_applicable: tuple[str, ...] = ("B2",)


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _validate_pins(pins):
    if type(pins) is not BenchmarkPins or not _matches(_GIT_SHA, pins.candidate_sha):
        raise ValueError("INVALID_BENCHMARK_CANDIDATE")
    digests = (pins.fixture_sha256, pins.oracle_sha256, pins.final_control_sha256,
               pins.lock_sha256, pins.environment_sha256)
    if not all(_matches(_SHA256, digest) for digest in digests):
        raise ValueError("INVALID_BENCHMARK_PIN")


def _index_cells(cells):
    expected = {(total, affected) for total, affected, _ in _MATRIX}
    indexed = {}
    for cell in cells:
        if (type(cell) is not CellPins or type(cell.n_actions) is not int or type(cell.n_affected) is not int
                or not _matches(_SHA256, cell.dataset_sha256) or not _matches(_SHA256, cell.event_sequence_sha256)):
            raise ValueError("INVALID_BENCHMARK_CELL")
        key = cell.n_actions, cell.n_affected
        if key in indexed or key not in expected:
            raise ValueError("INVALID_BENCHMARK_MATRIX")
        indexed[key] = cell
    if indexed.keys() != expected:
        raise ValueError("INCOMPLETE_BENCHMARK_MATRIX")
    return indexed


def _validate_profile(seed, warmup, repetitions, reason):
    max_warmup, max_repetitions = _DEFAULT_PROFILE
    if type(seed) is not int or not 0 <= seed < 2**32:
        raise ValueError("INVALID_SEED")
    if type(warmup) is not int or not 0 <= warmup <= max_warmup:
        raise ValueError("INVALID_MEASUREMENT_PROFILE")
    if type(repetitions) is not int or not 1 <= repetitions <= max_repetitions:
        raise ValueError("INVALID_MEASUREMENT_PROFILE")
    if reason is not None and (type(reason) is not str or not reason.strip()):
        raise ValueError("INVALID_MEASUREMENT_REDUCTION_REASON")
    if (warmup, repetitions) != _DEFAULT_PROFILE and reason is None:
        raise ValueError("UNDOCUMENTED_MEASUREMENT_REDUCTION")


def _schedule(cells, warmup, repetitions):
    for cell_index, (total, affected, target) in enumerate(_MATRIX):
        cell = cells.get((total, affected))
        if cell is None:
            continue
        for is_warmup, count in ((True, warmup), (False, repetitions)):
            for index in range(count):
                offset = (cell_index + index) % len(STRATEGIES)
                order = STRATEGIES[offset:] + STRATEGIES[:offset]
                yield Cohort(cell, target, is_warmup, index + 1, order)


def prepare_v2_cohorts(pins: BenchmarkPins, cells: tuple[CellPins, ...], *, seed: int = DEFAULT_SEED,
                       warmup: int = _DEFAULT_PROFILE[0], repetitions: int = _DEFAULT_PROFILE[1],
                       reduction_reason: str | None = None) -> CohortPlan:
    """Build a calendar from caller-pinned input bytes and the independent oracle.

    The event digest identifies the ordered changes, logical clock and attempts
    shared by the three arms. The plan describes intended trials and supplies
    no measurement, workload validation or authority to launch them.
    """
    _validate_pins(pins)
    _validate_profile(seed, warmup, repetitions, reduction_reason)
    groups = tuple(_schedule(_index_cells(cells), warmup, repetitions))
    return CohortPlan(pins, seed, warmup, repetitions, reduction_reason, groups)
