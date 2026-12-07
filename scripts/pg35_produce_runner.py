"""Run the retained C0/C1 split in a private, provisioned Linux executor."""

import argparse
import os
from pathlib import Path
import re
from selectors import DefaultSelector, EVENT_READ
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic
from uuid import uuid4

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from pg35_execution_package import direct_root, private_open, restore, verify_package, write_private
from pg35_prepare_runner import (
    CAPTURE_MODULE, CAPTURE_SCHEMA, LANES, SLOTS, PreparationError, canonical, decode, digest, fixture_plan, is_hex,
    package_pins, read_direct, read_pinned_bytes, read_pinned_json, require, verify_capture, worker_argv,
)
from pg35_source_visits import CaptureError, git


PORTABLE_MANIFESTS = {
    "61c2da3f3a74ba8773b5c4d0136da5c2b4a6e70d259a1c7755cbabac16cbe4bc",
}
RETAINED_TOOLS = {
    "runner/run_candidate.py": "9a50b27ea93a5eafcdefbd7f199bc3a64fa21263675f423dfb293fe81195f5c9",
    "runner/verify_subject.py": "14263ff9a315b42cc5cfa3978b0dc10cab9e698b1d2beeec43249bcb15ad6aa4",
    "runner/retained-coverage-proposal/measure_coverage.py":
        "e263a1b8fca62c5ca3fb1cc9933fc1a3ca5e4369f4f29cad4869f086bdb03e87",
}
PRODUCER_FILES = (
    "pg35_produce_runner.py", "pg35_split_worker.py", "pg35_execution_package.py",
    "pg35_prepare_runner.py", "pg35_source_visits.py",
)
SCHEMA = "pg35.split-producer-run/v1"
PG09_ENV = "PROOFGATE_PG09_SEALED_FIXTURE"
PG09_LOCK = ".proofgate.lock"
MAX_LOG = 8 * 1024**2
RUN_TIMEOUT = 1800


def producer_identity(commit, *, entries=None):
    directory = Path(__file__).resolve().parent
    repo = directory.parent
    require(is_hex(commit, 40) and git(repo, "rev-parse", "HEAD").decode().strip() == commit,
            "PRODUCER_COMMIT_MISMATCH")
    sources = {}
    if entries is None:
        entries = {name: f"scripts/{name}" for name in PRODUCER_FILES}
        entries[CAPTURE_MODULE.name] = CAPTURE_MODULE.relative_to(repo).as_posix()
    for name, path in entries.items():
        raw = read_direct(repo / path)
        require(raw == git(repo, "show", f"{commit}:{path}"), "PRODUCER_SOURCE_MISMATCH")
        sources[name] = digest(raw)
    return {"commit_sha": commit, "tree_sha": git(repo, "rev-parse", commit + "^{tree}").decode().strip(),
            "sources": sources}


def private_pg09(retained, fixture, destination):
    pg09 = {name.removeprefix("pg09/"): item for name, item in fixture["files"].items()
            if name.startswith("pg09/")}
    require(PG09_LOCK in pg09 and "active.json" in pg09 and ".proofgate-workspace.json" in pg09,
            "PG09_FIXTURE_IDENTITY_INCOMPLETE")
    destination.mkdir(mode=0o700)
    for name, item in pg09.items():
        raw = read_pinned_bytes(retained / "fixtures" / "pg09" / name, item["sha256"])
        require(len(raw) == item["bytes"], "PG09_FIXTURE_BYTES_MISMATCH")
        write_private(destination / name, raw)
    verify_pg09(destination, pg09)
    return pg09


def verify_pg09(directory, expected):
    actual = {path.relative_to(directory).as_posix() for path in directory.rglob("*") if not path.is_dir()}
    require(actual == expected.keys(), "PG09_PRIVATE_COPY_INVENTORY_CHANGED")
    for name, item in expected.items():
        raw = read_pinned_bytes(directory / name, item["sha256"])
        require(len(raw) == item["bytes"], "PG09_PRIVATE_COPY_BYTES_CHANGED")


def local_runner(retained, directory):
    # Import only the two builder-pinned sandbox helpers from our private directory.
    for name, pin in RETAINED_TOOLS.items():
        write_private(directory / Path(name).name, read_pinned_bytes(retained / name, pin))
    sys.path.insert(0, str(directory))
    try:
        import run_candidate
        return run_candidate
    finally:
        sys.path.pop(0)


def subject_mounts(row, roots):
    mounts = []
    for item in row["mounts"]:
        root = item["root"]
        if root == "runtime":
            for name in ("wheelhouse", "wheelhouse-manifest.json", "ci-local-001/venv"):
                mounts.append((roots[root] / name, f'{item["target"]}/{name}', False))
        elif item["mode"] == "read_only":
            mounts.append((roots[root] / item["path"], item["target"], False))
    return mounts


def capture_original(runner, sandbox, path):
    start, deadline = runner.stamp(), monotonic() + RUN_TIMEOUT
    size, diagnostic = 0, None
    with open(path, "xb", opener=private_open) as log:
        with subprocess.Popen(sandbox, env=runner._ENV, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process, DefaultSelector() as io:
            io.register(process.stdout, EVENT_READ)
            try:
                while monotonic() < deadline and (ready := io.select(max(0, deadline - monotonic()))):
                    remaining = MAX_LOG - size
                    chunk = os.read(ready[0][0].fd, min(65536, remaining + 1))
                    if not chunk:
                        exit_code = process.wait(timeout=max(0, deadline - monotonic()))
                        return exit_code, start, runner.stamp(), None
                    log.write(chunk[:remaining])
                    size += len(chunk)
                    if len(chunk) > remaining:
                        diagnostic = "PARTITION_LOG_LIMIT"
                        break
            except subprocess.TimeoutExpired:
                pass
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
            return process.returncode, start, runner.stamp(), diagnostic or "PARTITION_TIME_LIMIT"


def run_lane(runner, lane, partition, mounts, environment, interpreter, log_dir, run_id, slot):
    command = worker_argv(lane, partition, interpreter)
    # Bubblewrap receives the fixture environment as arguments before the fixed Python command.
    options = [value for key, item in sorted(environment.items()) for value in ("--setenv", key, item)]
    sandbox = runner.isolated_argv(mounts, command, tests=True)
    marker = sandbox.index("--")
    sandbox[marker:marker] = options
    original = log_dir.parent / f"{lane}.log"
    exit_code, start, end, diagnostic = capture_original(runner, sandbox, original)
    log = read_direct(original)
    path = log_dir / "observation.json"
    try:
        observation = decode(read_direct(path)) if path.is_file() and diagnostic is None else None
    except PreparationError:
        observation, diagnostic = None, "PARTITION_OBSERVATION_INVALID"
    lane_record = {"slot": slot, "lane": lane, "run_id": run_id, "exit_code": exit_code,
                   "argv": [partition["interpreter"], *partition["unittest_options"], *partition["case_ids"]],
                   "actual_argv": command, "log_sha256": digest(log), "started_at": start,
                   "finished_at": end, "observation": observation, "diagnostic": diagnostic}
    write_private(log_dir / "lane.json", canonical(lane_record))
    return lane_record, log


def verified_slot(plan, slot, recorded, run_id):
    logs = {lane: recorded[lane][1] for lane in LANES}
    lanes = {}
    for lane in LANES:
        info = recorded[lane][0]
        observation = info["observation"]
        require(observation is not None and observation["complete"] is True
                and observation["tests_run"] == plan["subjects"][slot]["lanes"][lane]["expected"]
                and info["run_id"] == run_id, "PARTITION_EXECUTION_INCOMPLETE")
        lanes[lane] = {name: value for name, value in info.items() if name not in {"actual_argv", "observation", "diagnostic"}}
        lanes[lane].update(case_results=observation["case_results"], line_inventory=observation["line_inventory"])
    capture = {"schema": CAPTURE_SCHEMA, "slot": slot, "plan_sha256": digest(canonical(plan)), "lanes": lanes}
    return capture, verify_capture(plan, capture, logs)


def execute(args):
    package, runtime = direct_root(args.package), direct_root(args.runtime_root)
    output = args.output.absolute()
    require(not any(output.is_relative_to(root) for root in (package, runtime, Path(__file__).resolve().parent.parent)),
            "EXECUTION_OUTPUT_MUST_BE_EXTERNAL")
    require(args.manifest_sha256 in PORTABLE_MANIFESTS, "PORTABLE_PROFILE_NOT_SUPPORTED_FOR_EXECUTION")
    identity = producer_identity(args.producer_commit)
    manifest, plan = verify_package(package, args.manifest_sha256)
    retained = package / "retained"
    fixture_name = "inputs/fixture-manifest.json"
    pins = package_pins(retained, manifest["inputs_manifest_sha256"])
    fixture = read_pinned_json(retained / fixture_name, pins[fixture_name])
    base = Path(sys.executable).resolve(strict=True)
    require(sys.implementation.name == "cpython" and sys.prefix == sys.base_prefix
            and sys.version_info[:3] == (3, 12, 14), "BASE_INTERPRETER_REQUIRED")
    with TemporaryDirectory(prefix="pg35-runner-", dir=direct_root(output.parent)) as temp:
        scratch = Path(temp)
        runner = local_runner(retained, scratch)
        runner.no_network(args.outer_net)
        base_mount = [(Path(sys.base_prefix), sys.base_prefix, False)]
        runner.require_loopback(str(base), base_mount)
        restore(package, args.manifest_sha256, output, runtime)
        return run_subjects(runner, plan, identity, args.manifest_sha256, package, runtime, output, scratch,
                            base, base_mount, fixture)


def run_subjects(runner, plan, identity, manifest_pin, package, runtime, output, scratch, base, base_mount, fixture):
    table = decode(read_direct(output / "mounts.json"))
    retained = package / "retained"
    roots = {"restored": output, "package": package, "runtime": runtime}
    interpreters = {"base": str(base), "venv": "/retained-runtime/ci-local-001/venv/bin/python"}
    summaries = {}
    for slot in SLOTS:
        row, planned = table["subjects"][slot], plan["subjects"][slot]
        logs = output / "output" / slot
        run_id = uuid4().hex
        producer = scratch / f"{slot}-producer"
        producer.mkdir(mode=0o700)
        for name in ("pg35_split_worker.py", "pg35_prepare_runner.py", "pg35_source_visits.py"):
            raw = read_pinned_bytes(Path(__file__).resolve().with_name(name), identity["sources"][name])
            write_private(producer / name, raw)
        write_private(producer / CAPTURE_MODULE.name,
                      read_pinned_bytes(CAPTURE_MODULE, identity["sources"][CAPTURE_MODULE.name]))
        write_private(producer / "measure_coverage.py", read_pinned_bytes(
            scratch / "measure_coverage.py", RETAINED_TOOLS["runner/retained-coverage-proposal/measure_coverage.py"]))
        request = producer / "partition.json"
        source = planned["subject"]
        write_private(request, canonical({"artifact_sha256": source["artifact_sha256"],
                      "suite_sha256": planned["suite_sha256"],
                      "base_binary_sha256": table["runtime_inputs"]["python_binary_sha256"]}))
        common = [*base_mount, *subject_mounts(row, roots), (producer, "/producer", False)]
        copy = scratch / f"{slot}-pg09"
        expected = private_pg09(retained, fixture, copy)
        recorded = {}
        for lane in LANES:
            environment = dict(table["environment"])
            lane_mounts = list(common)
            if lane == "venv":
                environment[PG09_ENV] = "/pg09"
                lane_mounts.extend(((copy, "/pg09", False), (copy / PG09_LOCK, f"/pg09/{PG09_LOCK}", True)))
            destination = logs / lane
            destination.mkdir(mode=0o700)
            lane_mounts.append((destination, "/output", True))
            recorded[lane] = run_lane(runner, lane, row["partitions"][lane], lane_mounts,
                                      environment, interpreters[lane], destination, run_id, slot)
        verify_pg09(copy, expected)
        require(fixture_plan(retained, fixture) == plan["fixtures"], "ORIGINAL_FIXTURE_CHANGED")
        try:
            capture, verification = verified_slot(plan, slot, recorded, run_id)
        except PreparationError as error:
            summaries[slot] = {"status": "INCOMPLETE", "diagnostic": str(error), "run_id": run_id,
                               "subject": source}
        else:
            capture_bytes = canonical(capture)
            coverage_bytes = canonical({"version": 1, **verification["coverage"]})
            write_private(logs / "capture.json", capture_bytes)
            write_private(logs / "coverage.json", coverage_bytes)
            summaries[slot] = {
                "coverage": verification["coverage"], "case_count": verification["case_count"],
                "status": "CAPTURE_VERIFIED", "run_id": run_id, "subject": source,
                "capture_sha256": digest(capture_bytes), "coverage_sha256": digest(coverage_bytes),
                "regression_oracle": planned["retained_regression_oracle"],
                "proposed_c04_oracle_sha256": plan["retained_sha256"]["specs/oraculo-C04-A1-propuesto.json"],
            }
    return {"schema": SCHEMA, "status": "COMPLETE" if all(row["status"] == "CAPTURE_VERIFIED"
            for row in summaries.values()) else "INCOMPLETE", "producer": identity, "subjects": summaries,
            "producer_execution": "OBSERVED", "provenance": "UNVERIFIED", "admission": "NOT_EVALUATED",
            "finished_at": runner.stamp(), "portable_manifest_sha256": manifest_pin,
            "plan_sha256": digest(canonical(plan)),
            "runtime_inputs": table["runtime_inputs"], "retained_instrument_sha256": RETAINED_TOOLS}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("package", "runtime-root", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("manifest-sha256", "producer-commit", "outer-net"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    try:
        result = execute(args)
        write_private(args.output / "run.json", canonical(result))
    except (PreparationError, CaptureError) as error:
        print(canonical({"status": "REFUSED", "diagnostic": str(error), "admission": "NOT_EVALUATED"}).decode())
        return 2
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError) as error:
        code = str(error) if re.fullmatch(r"[A-Z][A-Z_0-9]+", str(error)) else "PRODUCER_INPUT_OR_EXECUTION_ERROR"
        print(canonical({"status": "REFUSED", "diagnostic": code, "admission": "NOT_EVALUATED"}).decode())
        return 2
    print(canonical(result).decode())
    return 0 if result["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
