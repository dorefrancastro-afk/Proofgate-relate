"""Execute one pinned unittest partition with the retained line instrument."""

import argparse
from importlib import metadata
import os
from pathlib import Path
import sys
import unittest

from measure_coverage import LineCollector, load_scope, _test_environment
from pg35_prepare_runner import canonical, decode, digest, read_direct, require


class Observations(unittest.TextTestResult):
    """Keep unittest's individual outcomes, including skips and failed subtests."""

    def __init__(self, *args):
        super().__init__(*args)
        self.passed = set()

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.add(test.id())

    def startTest(self, test):
        print(f"PG35_CASE {test.id()}", file=self.stream)
        super().startTest(test)

    def case_results(self, selected):
        results = {name: "NOT_COMPLETED" for name in selected}
        results.update(dict.fromkeys(self.passed, "PASSED"))
        for entries, outcome in ((self.failures, "FAILED"), (self.errors, "ERROR"),
                                 (self.skipped, "SKIPPED"), (self.expectedFailures, "EXPECTED_FAILURE")):
            for test, _ in entries:
                results[getattr(test, "test_case", test).id()] = outcome
        for test in self.unexpectedSuccesses:
            results[test.id()] = "UNEXPECTED_SUCCESS"
        return results


def case_ids(suite):
    names = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            names.extend(case_ids(item))
        else:
            names.append(item.id())
    return names


def run_partition(scope, selected):
    collector = LineCollector(scope)
    with _test_environment(scope.subject), collector:
        suite = unittest.TestLoader().loadTestsFromNames(selected)
        require(case_ids(suite) == selected, "PARTITION_DISCOVERY_MISMATCH")
        result = unittest.TextTestRunner(verbosity=2, resultclass=Observations).run(suite)
    results = result.case_results(selected)
    complete = result.testsRun == len(selected) and results.keys() == set(selected) and all(
        status == "PASSED" for status in results.values())
    return {"case_results": results, "tests_run": result.testsRun, "complete": complete,
            "line_inventory": collector.inventory()}


def check_runtime(lane, request, subject):
    require(sys.implementation.name == "cpython" and sys.version_info[:3] == (3, 12, 14)
            and digest(read_direct(Path(sys.executable).resolve(), 64 * 1024**2)) == request["base_binary_sha256"],
            "PRODUCER_INTERPRETER_MISMATCH")
    if lane == "base":
        require(sys.prefix == sys.base_prefix, "BASE_INTERPRETER_REQUIRED")
        return
    prefix = Path("/retained-runtime/ci-local-001/venv")
    require(Path(sys.prefix) == prefix and sys.prefix != sys.base_prefix, "LOCKED_VENV_REQUIRED")
    lock = read_direct(subject / "requirements.lock").decode("utf-8")
    expected = dict(line.split("==", 1) for line in lock.splitlines() if line and not line.startswith("#"))
    for name, version in expected.items():
        distribution = metadata.distribution(name)
        require(distribution.version == version and Path(distribution.locate_file("")).resolve().is_relative_to(prefix),
                "INSTALLED_LOCK_MISMATCH")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lane", choices=("base", "venv"))
    parser.add_argument("case_ids", nargs="+")
    args = parser.parse_args()
    subject = Path("/subject")
    request = decode(read_direct(Path("/producer/partition.json")))
    check_runtime(args.lane, request, subject)
    scope = load_scope(Path("/subject-source.tar"), subject)
    require(scope.archive_sha256 == request["artifact_sha256"] and scope.suite_sha256 == request["suite_sha256"],
            "PARTITION_SCOPE_MISMATCH")
    result = run_partition(scope, args.case_ids)
    with os.fdopen(os.open("/output/observation.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                           0o600), "wb") as output:
        output.write(canonical(result))
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
