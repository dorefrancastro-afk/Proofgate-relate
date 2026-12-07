"""Run AT28 before collecting any scale samples, and retain every recorded result."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
from tempfile import TemporaryDirectory
from time import perf_counter_ns, process_time_ns
from uuid import uuid4

from proofgate.replay_seed import load_fixture

from .cases import case_bundle, critical_cases
from .checks import STRATEGIES, compare_strategies, compare_trial
from .datasets import SCALE_COUNTS, scale_dataset
from .metrics import summarize_cells
from .native import run_native

_ARTIFACTS = (
    "configuration.json", "environment.json", "inputs.json", "source.sha256",
    "samples.jsonl", "comparisons.jsonl", "summary.json",
)
_HEX = re.compile(r"[0-9a-f]{64}\Z")


def _bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _fingerprint(value):
    return sha256(_bytes(value)).hexdigest()


def _write(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def _append(path, value):
    with path.open("ab") as stream:
        stream.write(_bytes(value) + b"\n")
        stream.flush()


def _is_count(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _check_profile(config):
    profile = config["execution_profile"]
    target = config["protocol_default"]
    if target != {"warmup": 3, "repetitions": 30}:
        raise ValueError("EXPECTED_PROTOCOL_DEFAULT")
    if not (_is_count(profile["warmup"], 0, 3) and _is_count(profile["repetitions"], 1, 30)):
        raise ValueError("INVALID_MEASUREMENT_PROFILE")
    if profile != target and not config.get("reduction_reason", "").strip():
        raise ValueError("UNDOCUMENTED_MEASUREMENT_REDUCTION")


def load_configuration(path):
    config = json.loads(path.read_bytes())
    if config["schema_version"] != "proofgate.benchmark.config.v1" or config["fictional"] is not True:
        raise ValueError("INVALID_CONFIGURATION")
    if config["sizes"] != {str(size): list(counts) for size, counts in SCALE_COUNTS.items()}:
        raise ValueError("INVALID_SIZE_MATRIX")
    if config["requested_selectivity_pct"] != [5, 50, 100]:
        raise ValueError("INVALID_SELECTIVITY_TARGETS")
    if tuple(config["strategies"]) != STRATEGIES or config["order"] != "rotate_left":
        raise ValueError("INVALID_STRATEGY_ORDER")
    if not _is_count(config["seed"], 0, 2**32 - 1):
        raise ValueError("INVALID_SEED")
    _check_profile(config)
    return config


def _manifest_entry(line, source):
    checksum, name = line.split(maxsplit=1)
    path = PurePosixPath(name)
    if not _HEX.fullmatch(checksum) or path.is_absolute() or ".." in path.parts:
        raise ValueError("INVALID_CANDIDATE_MANIFEST")
    candidate = source / path
    if not candidate.is_file() or candidate.resolve() != candidate:
        raise ValueError("CANDIDATE_PATH_UNAVAILABLE")
    if sha256(candidate.read_bytes()).hexdigest() != checksum:
        raise ValueError("CANDIDATE_SOURCE_MISMATCH")
    return name


def source_manifest(path):
    raw = path.read_bytes()
    root = Path(__file__).resolve().parents[2]
    paths = [_manifest_entry(line, root) for line in raw.decode().splitlines()]
    if len(set(paths)) != len(paths) or "src/proofgate_benchmark/native.py" not in paths:
        raise ValueError("MISSING_BENCHMARK_SOURCE")
    return raw


def _environment():
    return {
        "platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version(),
        "relate": version("relate-db"), "durability": "full", "cpu_count": os.cpu_count(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)), "load_average": list(os.getloadavg()),
        "wall_clock": "perf_counter_ns", "cpu_clock": "process_time_ns with native worker threads",
        "sample_scheduling": "serial; no deliberate shared QA load in the benchmark window",
    }


@dataclass(frozen=True)
class _Workload:
    case: object
    bundle: object
    phase: str
    dataset_hash: str
    event_sequence_hash: str
    n_actions: int
    target_selectivity_pct: float | None = None


def _critical_workload(case, bundle):
    amended = case_bundle(case, bundle)
    inputs = amended.base
    changes = {
        "fixture": case.fixture, "edit": case.edit,
        "effective_at": inputs["clock"][case.effective_clock],
        "attempts": [{"order_id": item.order_id, "key_group": item.key_group, "principal_id": "operator"}
                     for item in case.attempts],
    }
    count = len(amended.scenario(case.fixture)["proposals"])
    return _Workload(case, bundle, "critical", _fingerprint(inputs), _fingerprint(changes), count), inputs, changes


def _scale_workload(dataset):
    return _Workload(dataset.case, dataset.bundle, "scale", dataset.dataset_hash,
                     dataset.event_sequence_hash, dataset.n_actions, dataset.target_selectivity_pct)


def _plan_row(workload):
    affected = workload.case.expected_affected
    return {
        "case_id": workload.case.case_id, "phase": workload.phase,
        "dataset_hash": workload.dataset_hash, "event_sequence_hash": workload.event_sequence_hash,
        "n_actions": workload.n_actions, "n_affected": len(affected) if affected is not None else None,
        "target_selectivity_pct": workload.target_selectivity_pct,
        "actual_selectivity_pct": 100 * len(affected) / workload.n_actions if affected is not None else None,
    }


def _trial_header(workload, strategy, repetition, warmup, run_id):
    return _plan_row(workload) | {
        "run_id": run_id, "strategy": strategy, "repetition": repetition, "warmup": warmup,
        "expected_attempts": [asdict(item) for item in workload.case.attempts],
        "expected_affected": workload.case.expected_affected,
    }


def _error_record(error, sample):
    return {
        "kind": type(error).__name__, "code": getattr(error, "code", "BENCHMARK_SAMPLE_ERROR"),
        "phase": sample.get("active_phase"),
    }


def _execute_trial(output, workload, strategy, sample):
    started, cpu = perf_counter_ns(), process_time_ns()
    failure = None
    with TemporaryDirectory(prefix=".sample-", dir=output) as directory:
        try:
            run_native(Path(directory) / "store", strategy, workload.case, workload.bundle, sample=sample)
        except Exception as error:
            failure = _error_record(error, sample)
        finally:
            sample.setdefault("timings_ns", {})["total"] = perf_counter_ns() - started
            sample.setdefault("cpu_ns", {})["total"] = process_time_ns() - cpu
    errors = sample.setdefault("errors", [])
    if failure:
        errors.append(failure)
    sample["status"] = "error" if errors else "passed"


def _judge(sample, case):
    if sample["status"] == "error":
        return
    differences = compare_trial(case, sample)
    if differences:
        sample.update(status="mismatch", oracle_differences=differences)


def _trial(output, workload, strategy, repetition, warmup, run_id):
    sample = _trial_header(workload, strategy, repetition, warmup, run_id)
    _execute_trial(output, workload, strategy, sample)
    try:
        _judge(sample, workload.case)
    except (KeyError, TypeError, ValueError) as error:
        sample["status"] = "error"
        sample["errors"].append({"kind": type(error).__name__, "code": "INVALID_OBSERVED_SAMPLE", "phase": "oracle"})
    _append(output / "samples.jsonl", sample)
    return sample


def _rotate(index):
    offset = index % len(STRATEGIES)
    return STRATEGIES[offset:] + STRATEGIES[:offset]


def _batch(output, workload, repetition, warmup, run_id, rotation):
    order = _rotate(rotation)
    rows = [_trial(output, workload, strategy, repetition, warmup, run_id) for strategy in order]
    passed = all(row["status"] == "passed" for row in rows)
    differences = compare_strategies(rows) if passed else []
    comparison = _plan_row(workload) | {
        "run_id": run_id, "repetition": repetition, "warmup": warmup, "order": order,
        "matched": passed and not differences,
        "strategy_status": {row["strategy"]: row["status"] for row in rows},
        "cross_strategy_differences": differences,
    }
    _append(output / "comparisons.jsonl", comparison)
    return rows, comparison


def _critical(output, bundle, run_id):
    rows, comparisons, inputs = [], [], []
    for index, case in enumerate(critical_cases(bundle.oracle)):
        workload, dataset, events = _critical_workload(case, bundle)
        inputs.append(_plan_row(workload) | {"dataset": dataset, "events": events})
        observed, comparison = _batch(output, workload, 1, False, run_id, index)
        rows.extend(observed)
        comparisons.append(comparison)
    return rows, comparisons, inputs


def _measure_cell(output, dataset, config, run_id, index):
    profile = config["execution_profile"]
    workload = _scale_workload(dataset)
    for offset in range(profile["warmup"] + profile["repetitions"]):
        warmup = offset < profile["warmup"]
        repetition = 1 + (offset if warmup else offset - profile["warmup"])
        rotation = index + (offset if warmup else repetition - 1)
        result = _batch(output, workload, repetition, warmup, run_id, rotation)
        yield result
        if not result[1]["matched"]:
            break


def _scale(output, config, run_id):
    rows, comparisons, inputs = [], [], []
    cells = [(size, affected) for size, counts in SCALE_COUNTS.items() for affected in counts]
    for index, (size, affected) in enumerate(cells):
        started = perf_counter_ns()
        dataset = scale_dataset(size, affected, seed=config["seed"])
        inputs.append(_plan_row(_scale_workload(dataset)) | {
            "dataset": dataset.dataset_document, "events": dataset.event_sequence_document,
            "generator_wall_ns": perf_counter_ns() - started,
        })
        for observed, result in _measure_cell(output, dataset, config, run_id, index):
            rows.extend(observed)
            comparisons.append(result)
            if not result["matched"]:
                return rows, comparisons, inputs
    return rows, comparisons, inputs


def _summary(run_id, critical, scaled, rows, critical_only):
    critical_passed = all(item["matched"] for item in critical)
    scaled_passed = all(item["matched"] for item in scaled)
    if not critical_passed or not scaled_passed:
        status = "error"
    else:
        status = "critical_only" if critical_only else "measured"
    cells, comparisons = summarize_cells(rows)
    return {
        "schema_version": "proofgate.benchmark.summary.v1",
        "status": status, "run_id": run_id,
        "critical": {"matched": critical_passed, "cases": len(critical), "results": critical},
        "scale": cells, "work_avoided": comparisons, "model": {"calls": 0, "cost_usd": None},
        "samples": len(rows), "failed_samples": sum(row["status"] != "passed" for row in rows),
        "method": {
            "quantiles": "nearest rank for p50 and p95, no released outliers discarded",
            "timing": "serial native full store creation to verified close/reopen, excludes writing raw sample after timer",
            "phase_overlap": "each timed phase is disjoint; total also includes residual harness overhead",
            "checks": "predicate invocations in review for work avoided, native emitted records separately",
            "precision_recall": "P with complete impact only; other strategies have no impact classification",
        },
    }


def _start_directory(output):
    target = output.absolute()
    if target.parent.resolve(strict=True) != target.parent:
        raise ValueError("OUTPUT_PARENT_NOT_DIRECT")
    target.mkdir(mode=0o700, exist_ok=False)
    return target


def _seal(output, run_id, raw_source, base_seal):
    payload = {
        "schema_version": "proofgate.benchmark.manifest.v1", "run_id": run_id,
        "candidate_content_sha256": sha256(raw_source).hexdigest(),
        "base_checkpoint_sha256": sha256(base_seal.read_bytes()).hexdigest(),
        "shared_candidate_ref": None,
        "files_sha256": {name: sha256((output / name).read_bytes()).hexdigest() for name in _ARTIFACTS},
    }
    _write(output / "manifest.json", payload)


def benchmark(config_path, output, candidate, base_seal, *, critical_only=False):
    config = load_configuration(config_path)
    raw_source = source_manifest(candidate)
    if base_seal.name != "build.sha256" or not base_seal.is_file():
        raise ValueError("BASE_SEAL_UNAVAILABLE")
    bundle = load_fixture()
    output = _start_directory(output)
    run_id = uuid4().hex
    _write(output / "configuration.json", config)
    initial_environment = _environment()
    (output / "source.sha256").write_bytes(raw_source)
    rows, critical, inputs = _critical(output, bundle, run_id)
    scaled = []
    if not critical_only and all(item["matched"] for item in critical):
        observed, scaled, more = _scale(output, config, run_id)
        rows.extend(observed)
        inputs.extend(more)
    _write(output / "inputs.json", inputs)
    _write(output / "environment.json", {"before": initial_environment, "after": _environment()})
    summary = _summary(run_id, critical, scaled, rows, critical_only)
    _write(output / "summary.json", summary)
    _seal(output, run_id, raw_source, base_seal)
    return summary
