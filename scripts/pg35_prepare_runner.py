"""Prepare the retained PG-35 split and validate supplied capture data offline.

The planner reads fixtures and Git objects. It compiles Python source only to
obtain line tables. It neither launches a candidate interpreter nor creates
mounts, test logs, a coverage capture, or evidence for admission.
"""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
from types import CodeType

from pg35_source_visits import CaptureError, git, safe_path


ORACLE = "pg03/fixtures/expected/results.json"
PG25 = "PROOFGATE_PG25_RETAINED_RUNTIME"
RUNTIME_REQUIREMENTS = ["wheelhouse-manifest.json", "wheelhouse/", "ci-local-001/venv/"]
MAX_INPUT = 8 * 1024**2
MAX_ARCHIVE = 64 * 1024**2


# The standalone portable tools and worker carry the same pure module beside this script.
CAPTURE_MODULE = Path(__file__).resolve().with_name("pg35_split_capture.py")
if not CAPTURE_MODULE.is_file():
    CAPTURE_MODULE = Path(__file__).resolve().parents[1] / "app/src/proofgate_graph/pg35_split_capture.py"
_spec = spec_from_file_location("pg35_split_capture", CAPTURE_MODULE)
_capture = module_from_spec(_spec)
_spec.loader.exec_module(_capture)
PreparationError = _capture.PreparationError
PLAN_SCHEMA, CAPTURE_SCHEMA, LINE_SCHEME = _capture.PLAN_SCHEMA, _capture.CAPTURE_SCHEMA, _capture.LINE_SCHEME
SLOTS, LANES = _capture.SLOTS, _capture.LANES
canonical, digest, require = _capture.canonical, _capture.digest, _capture.require
verify_capture, worker_argv = _capture.verify_capture, _capture.worker_argv


def is_hex(value, size=64):
    return type(value) is str and re.fullmatch(rf"[0-9a-f]{{{size}}}", value) is not None


def read_direct(path, limit=MAX_INPUT):
    path = path.absolute()
    require(path.resolve(strict=True) == path, "INPUT_PATH_NOT_DIRECT")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= limit, "INPUT_FILE_INVALID")
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size, "INPUT_SIZE_CHANGED")
    return raw


def decode(raw):
    def unique(pairs):
        body = dict(pairs)
        require(len(body) == len(pairs), "DUPLICATE_DOCUMENT_KEY")
        return body

    def invalid_number(_number):
        raise PreparationError("INVALID_DOCUMENT_NUMBER")

    try:
        body = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise PreparationError("DOCUMENT_INVALID") from None
    require(type(body) is dict, "DOCUMENT_INVALID")
    return body


def read_pinned_bytes(path, expected):
    require(is_hex(expected), "INPUT_DIGEST_INVALID")
    raw = read_direct(path)
    require(digest(raw) == expected, "INPUT_DIGEST_MISMATCH")
    return raw


def read_pinned_json(path, expected):
    return decode(read_pinned_bytes(path, expected))


def package_pins(root, expected):
    try:
        text = read_pinned_bytes(root / "SHA256SUMS", expected).decode("utf-8")
    except UnicodeError:
        raise PreparationError("PACKAGE_MANIFEST_INVALID") from None
    pins = {}
    for row in text.splitlines():
        sha, separator, name = row.partition("  ")
        require(separator and is_hex(sha), "PACKAGE_MANIFEST_INVALID")
        safe_path(name)
        require(name not in pins, "PACKAGE_MANIFEST_INVALID")
        pins[name] = sha
    return pins


def fixture_plan(root, manifest):
    require(manifest.get("status") == "BUILDER_PINNED_HISTORICAL_FICTIONAL_INPUTS"
            and manifest.get("observed") is False, "FIXTURE_CLASSIFICATION_INVALID")
    files, bindings = manifest["files"], manifest["bindings"]
    for name in files:
        safe_path(name)
    fixture_root = root / "fixtures"
    require(fixture_root.is_dir() and fixture_root.resolve() == fixture_root, "FIXTURE_ROOT_INVALID")
    actual = set()
    for path in fixture_root.rglob("*"):
        require(not path.is_symlink(), "FIXTURE_PATH_NOT_DIRECT")
        if not path.is_dir():
            actual.add(path.relative_to(fixture_root).as_posix())
    require(actual == files.keys() and bool(actual), "FIXTURE_INVENTORY_MISMATCH")
    for name, pin in files.items():
        raw = read_direct(fixture_root / name)
        require(type(pin["bytes"]) is int and pin["bytes"] == len(raw) and digest(raw) == pin["sha256"],
                "FIXTURE_BYTES_MISMATCH")
    require(set(manifest["matched_pins_in_subject_tests"]) <= actual, "FIXTURE_INVENTORY_MISMATCH")

    environment = {}
    external = {"external": True, "mount_mode": "read_only", "sandbox_path": "/retained-runtime",
                "requirements": RUNTIME_REQUIREMENTS}
    for key, binding in bindings.items():
        target = binding["sandbox_path"]
        require(re.fullmatch(r"PROOFGATE_PG[0-9]{2}_[A-Z_0-9]+", key) is not None, "FIXTURE_BINDING_INVALID")
        if key == PG25:
            require(binding == external, "FIXTURE_BINDING_INVALID")
        else:
            require(binding.keys() == {"mount_mode", "sandbox_path"} and binding["mount_mode"] == "read_only"
                    and target.startswith("/fixtures/"), "FIXTURE_BINDING_INVALID")
            relative = safe_path(target.removeprefix("/fixtures/"))
            require(relative in actual or any(name.startswith(relative + "/") for name in actual),
                    "FIXTURE_BINDING_INVALID")
        environment[key] = target
    require(PG25 in environment, "FIXTURE_BINDING_INVALID")
    return {
        "classification": "HISTORICAL_FICTIONAL_INPUTS",
        "file_count": len(actual), "environment": environment,
        "mounts": [
            {"input": "package:fixtures", "target": "/fixtures", "mode": "read_only"},
            {"input": "retained_runtime", "target": "/retained-runtime", "mode": "read_only",
             "requirements": RUNTIME_REQUIREMENTS, "verification": "REQUIRED_FROM_EXECUTOR"},
        ],
    }


def line_table(path, raw):
    code = compile(raw, path, "exec", dont_inherit=True, optimize=0)
    frames = [code]
    eligible = set()
    while frames:
        frame = frames.pop()
        eligible.update(line for start, end, line in frame.co_lines() if start < end and line is not None and line > 0)
        frames.extend(value for value in frame.co_consts if isinstance(value, CodeType))
    return sorted(eligible)


def source_inputs(repo, subject):
    commit, tree = subject["commit_sha"], subject["tree_sha"]
    require(is_hex(commit, 40) and is_hex(tree, 40) and is_hex(subject["artifact_sha256"])
            and is_hex(subject["lock_sha256"]), "SUBJECT_PINS_INVALID")
    require(git(repo, "cat-file", "-t", commit).strip() == b"commit"
            and git(repo, "rev-parse", commit + "^{tree}").decode().strip() == tree, "SUBJECT_TREE_MISMATCH")
    archive = git(repo, "-c", "tar.umask=0022", "archive", "--format=tar", commit)
    require(len(archive) <= MAX_ARCHIVE and digest(archive) == subject["artifact_sha256"], "SUBJECT_ARCHIVE_MISMATCH")
    files = {}
    with tarfile.open(fileobj=BytesIO(archive), mode="r:") as stream:
        require(stream.pax_headers.get("comment") == commit, "SUBJECT_ARCHIVE_MISMATCH")
        for entry in stream:
            if entry.isdir():
                continue
            name = safe_path(entry.name)
            require(entry.isfile() and name not in files and entry.size <= MAX_INPUT, "SUBJECT_ARCHIVE_INVALID")
            with stream.extractfile(entry) as member:
                files[name] = member.read()
    require(type(subject["git_files"]) is int and len(files) == subject["git_files"], "SUBJECT_ARCHIVE_INVENTORY_MISMATCH")
    require(digest(files["requirements.lock"]) == subject["lock_sha256"], "SUBJECT_LOCK_MISMATCH")
    tests = {name: digest(raw) for name, raw in files.items() if name.startswith("tests/") and name.endswith(".py")}
    sources = [
        {"path": name, "sha256": digest(raw), "eligible": line_table(name, raw)}
        for name, raw in sorted(files.items()) if name.startswith("app/src/") and name.endswith(".py")
    ]
    require(tests and sources and any(row["eligible"] for row in sources), "SUBJECT_SOURCE_SCOPE_EMPTY")
    return tests, sources, digest(files[ORACLE])


def partition_plan(proposal, inventory, subject, tests):
    suite_sha = digest(canonical(tests))
    case_ids = inventory["case_ids"]
    require(inventory["mode"] == "DISCOVERY_ONLY" and inventory["profile"] == "full_suite"
            and inventory["exclusions"] == proposal["exclusions"] == []
            and inventory["python"] == "3.12.14" and inventory["python_files"] == tests
            and type(inventory["python_file_count"]) is int and inventory["python_file_count"] == len(tests)
            and inventory["suite_sha256"] == proposal["suite_sha256"] == suite_sha
            and type(case_ids) is list and all(type(case) is str and re.fullmatch(r"[A-Za-z0-9_.]+", case)
                                               for case in case_ids)
            and bool(case_ids) and case_ids == sorted(set(case_ids))
            and type(inventory["proposed_expected_cases"]) is int and type(proposal["expected_total"]) is int
            and inventory["proposed_expected_cases"] == proposal["expected_total"] == len(case_ids)
            and proposal["commit"] == subject["commit_sha"], "SUITE_INVENTORY_MISMATCH")
    require(all(inventory[key] is None for key in ("executed", "failed", "skipped_in_run"))
            and all(proposal[key] is None for key in ("executed", "failed", "skipped")),
            "DISCOVERY_HAS_EXECUTION_CLAIMS")
    require(proposal["lanes"].keys() == set(LANES), "SUITE_PARTITIONS_MISMATCH")
    base = [case for case in case_ids if case.startswith("test_pg25_relate_runtime_bytes.")]
    base_set = set(base)
    expected = {"base": base, "venv": [case for case in case_ids if case not in base_set]}
    plan = {}
    for lane, entries in expected.items():
        retained = proposal["lanes"][lane]
        require(bool(entries) and type(retained["expected"]) is int and retained["expected"] == len(entries)
                and retained["case_ids"] == entries, "SUITE_PARTITIONS_MISMATCH")
        plan[lane] = {"case_ids": entries, "expected": len(entries),
                      "interpreter": "base-cpython-3.12.14" if lane == "base" else "locked-venv-cpython-3.12.14",
                      "unittest_options": ["-s", "-B", "-m", "unittest", "-v"]}
    return suite_sha, plan


def retained_runtime(root, expected_manifest):
    root = root.absolute()
    require(root.is_dir() and root.resolve() == root, "RETAINED_RUNTIME_ROOT_INVALID")
    manifest = read_pinned_json(root / "wheelhouse-manifest.json", expected_manifest)
    require(manifest["platform"] == "linux-x86_64-cpython-3.12", "RETAINED_RUNTIME_PLATFORM_MISMATCH")
    wheels = manifest["packages"]
    filenames = {row["filename"] for row in wheels}
    require(len(wheels) == len(filenames) == 14 and all(
        re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", name) for name in filenames), "RETAINED_WHEEL_INVENTORY_INVALID")
    wheelhouse = root / "wheelhouse"
    require(wheelhouse.is_dir() and {path.name for path in wheelhouse.iterdir()} == filenames,
            "RETAINED_WHEEL_INVENTORY_MISMATCH")
    for row in wheels:
        raw = read_direct(wheelhouse / row["filename"], 20_000_000)
        require(type(row["bytes"]) is int and row["bytes"] == len(raw) and digest(raw) == row["sha256"],
                "RETAINED_WHEEL_BYTES_MISMATCH")

    venv = root / "ci-local-001" / "venv"
    configuration = read_direct(venv / "pyvenv.cfg", 8192).decode("utf-8").splitlines()
    base = Path(sys.executable).resolve(strict=True)
    require("version = 3.12.14" in configuration
            and "include-system-site-packages = false" in configuration
            and (venv / "bin/python").resolve(strict=True) == base, "RETAINED_VENV_LAYOUT_MISMATCH")
    return {"wheel_manifest_sha256": expected_manifest, "verified_wheels": len(wheels),
            "python_binary_sha256": digest(read_direct(base, MAX_ARCHIVE)),
            "venv_layout": "MATCHED", "installed_packages_and_runtime": "NOT_EXECUTED"}


def prepare_runner(package, expected, repo, runtime_root=None):
    require(sys.implementation.name == "cpython" and sys.version_info[:3] == (3, 12, 14),
            "PREPARER_CPYTHON_3_12_14_REQUIRED")
    root = package.absolute()
    require(root.is_dir() and root.resolve() == root, "PACKAGE_ROOT_INVALID")
    pins = package_pins(root, expected)
    split_name = "inputs/split-profile-proposed.json"
    fixture_name = "inputs/fixture-manifest.json"
    split = read_pinned_json(root / split_name, pins[split_name])
    require(split["status"] == "PROPOSED_FOR_INDEPENDENT_REVIEW" and split["subjects"].keys() == set(SLOTS)
            and split["location"] == "/subject" and split["pythonpath"] == "/subject/app/src:/subject/tests"
            and split["fixtures"] == "fixture-manifest.json", "PROFILE_INVALID")
    fixtures = fixture_plan(root, read_pinned_json(root / fixture_name, pins[fixture_name]))
    retained = (
        "inputs/requirements.lock", "inputs/wheelhouse-manifest.json", "specs/oraculo-C04-A1-propuesto.json",
        "runner/run_candidate.py", "runner/verify_subject.py", "runner/retained-coverage-proposal/measure_coverage.py",
    )
    for name in retained:
        read_pinned_bytes(root / name, pins[name])
    wheel_manifest = read_pinned_json(root / retained[1], pins[retained[1]])
    if runtime_root is not None:
        fixtures["retained_runtime"] = retained_runtime(runtime_root, pins[retained[1]])
    subjects = {}
    for slot in SLOTS:
        name = f"inputs/subject-{slot}.json"
        subject = read_pinned_json(root / name, pins[name])
        require(subject["lock_sha256"] == pins[retained[0]] == wheel_manifest["lock_sha256"], "SUBJECT_LOCK_MISMATCH")
        inventory_name = f"inputs/inventory-{slot}.json"
        inventory = read_pinned_json(root / inventory_name, pins[inventory_name])
        tests, sources, oracle_sha = source_inputs(repo.absolute(), subject)
        suite_sha, lanes = partition_plan(split["subjects"][slot], inventory, subject, tests)
        subjects[slot] = {"subject": subject, "suite_sha256": suite_sha, "sources": sources, "lanes": lanes,
                          "retained_regression_oracle": {"path": ORACLE, "sha256": oracle_sha}}
    c0, c1 = (subjects[slot]["subject"] for slot in SLOTS)
    require(c0["commit_sha"] != c1["commit_sha"] and all(
        c0[key] == c1[key] for key in ("repo_id", "repository", "target", "config_revision", "environment")),
        "SUBJECT_PAIR_MISMATCH")

    return {
        "schema": PLAN_SCHEMA, "status": "PREPARATION_BYTES_MATCH",
        "provenance": "UNVERIFIED", "authority": "NOT_EVALUATED",
        "admission": "NOT_EVALUATED", "producer_execution": "NOT_RUN",
        "environment_preflight": "NOT_RUN", "package_manifest_sha256": expected,
        "retained_sha256": {name: pins[name] for name in (*retained, split_name, fixture_name)},
        "fixtures": fixtures, "subjects": subjects,
        "suite_environment": {"cwd": "/subject", "PYTHONPATH": split["pythonpath"],
                              "source": {"target": "/subject", "mode": "read_only"},
                              "git_mirror": {"target": "/subject/.git", "mode": "read_only",
                                             "verification": "REQUIRED_FROM_EXECUTOR"},
                              "external_egress": "FORBIDDEN", "isolated_loopback": "REQUIRED"},
        "coverage_scope": {"scheme": LINE_SCHEME, "process_scope": "current_and_new_python_threads",
                           "subprocesses_and_native_code": "EXCLUDED"},
    }




def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--runtime-root", type=Path, help="Read the retained PG-25 wheelhouse and venv layout.")
    parser.add_argument("--capture", type=Path, help="Read split metadata accompanied by base.log and venv.log.")
    parser.add_argument("--capture-sha256", help="Expected digest of the supplied metadata.")
    args = parser.parse_args(argv)
    if bool(args.capture) != bool(args.capture_sha256):
        parser.error("--capture and --capture-sha256 must be supplied together")
    try:
        result = prepare_runner(args.package, args.manifest_sha256, args.repo, args.runtime_root)
        if args.capture:
            capture = read_pinned_json(args.capture, args.capture_sha256)
            logs = {name: read_direct(args.capture.parent / f"{name}.log") for name in LANES}
            result = verify_capture(result, capture, logs)
    except (PreparationError, CaptureError) as error:
        print(canonical({"status": "REFUSED", "diagnostic": str(error), "producer_execution": "NOT_RUN"}).decode())
        return 2
    except (OSError, KeyError, TypeError, AttributeError, ValueError, SyntaxError, RecursionError,
            subprocess.SubprocessError, tarfile.TarError):
        print(canonical({"status": "REFUSED", "diagnostic": "PREPARATION_INPUT_INVALID",
                         "producer_execution": "NOT_RUN"}).decode())
        return 2
    print(canonical(result).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
