"""Inert byte fixtures for local custody checks."""

from dataclasses import asdict, replace
from hashlib import sha256
import json
import unittest

from proofgate_graph.pg35_custody import (
    CustodyError, CustodyExpectation, NativeCustodyRun, verify_custody,
)
from proofgate_graph.source_binding import RevisionBinding


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _hash(raw):
    return sha256(raw).hexdigest()


def _pin(raw):
    return {"bytes": len(raw), "sha256": _hash(raw)}


def _rewrap(files):
    outer = json.loads(files["coverage-manifest.json"])
    inner = json.loads(files["bundle/manifest.json"])
    inner["files"] = {name: _pin(files["bundle/" + name]) for name in inner["files"]}
    files["bundle/manifest.json"] = _json(inner)
    outer["files"] = {name: _pin(files[name]) for name in outer["files"]}
    files["coverage-manifest.json"] = _json(outer)
    run = json.loads(files["run.json"])
    run["manifest_sha256"] = _hash(files["bundle/manifest.json"])
    run["coverage_manifest_sha256"] = _hash(files["coverage-manifest.json"])
    files["run.json"] = _json(run)
    return _hash(files["run.json"])


def _fixture():
    archive = b"inert custody test fixture. Producer's archive validation is separate."
    subject = RevisionBinding("23", "fixture/private-project", "source", "a" * 40, "b" * 40, "c" * 64,
                              _hash(archive), "coverage-test", "production")
    native = NativeCustodyRun(
        workflow_id="201", workflow_ref="fixture/private-project/.github/workflows/check.yml@refs/heads/local",
        run_id="301", run_attempt="1", job_id="401", job_key="tests", head_sha=subject.commit_sha,
        started_at="2026-11-24T15:00:00Z", finished_at="2026-11-24T15:05:00Z", conclusion="success",
    )
    run = {
        "provider": "github_actions", "run_id": native.run_id, "run_attempt": native.run_attempt,
        "workflow_ref": native.workflow_ref, "job_key": native.job_key, "head_sha": native.head_sha,
        "workflow_sha": native.head_sha,
    }
    counts = {"expected": 2, "executed": 2, "failed": 0, "skipped": 0, "exit_code": 0}
    log = b"inert test output"
    report = _json({
        "version": 1, "subject": asdict(subject), **counts, "command": ["python", "measure_coverage.py"],
        "started_at": native.started_at, "finished_at": native.finished_at,
        "suite_sha256": "d" * 64, "oracle_sha256": "e" * 64, "oracle_path": "oracle.json",
        "log_sha256": _hash(log),
    })
    measurement = {"version": 1, "covered_lines": 3, "total_lines": 4}
    raw = {"measurement.json": _json(measurement), "line-inventory.json": b"{}", "run-summary.json": b"{}"}
    coverage = {
        "version": 1, "authenticated": False, "profile": "full_suite", "subject": asdict(subject), "run": run,
        "files": {name: _pin(contents) for name, contents in raw.items()}, "measurement": measurement,
        "percent": 75, "process_scope": "current_and_new_python_threads", "tool": {}, "scheme": "fixture",
        "oracle_sha256": "e" * 64, "suite_sha256": "d" * 64, "test_counts": counts, "selection": "full_suite",
        "test_report": _pin(report), "test_log": _pin(log),
    }
    inner = {"source.tar": archive, "test-report.json": report, "test.log": log,
             "trivy-source.json": b"{}", "trivy-lock.json": b"{}"}
    files = raw | {"coverage-report.json": _json(coverage)}
    files |= {"bundle/" + name: contents for name, contents in inner.items()}
    files["bundle/manifest.json"] = _json({"version": 1, "subject": asdict(subject), "run": run,
                                         "files": {name: _pin(contents) for name, contents in inner.items()}})
    files["coverage-manifest.json"] = _json({
        "version": 1, "authenticated": False, "profile": "full_suite", "subject": asdict(subject), "run": run,
        "files": {name: _pin(files[name]) for name in (*raw, "coverage-report.json", "bundle/manifest.json")},
    })
    files["run.json"] = _json({
        "status": "completed", "provider": "github_actions", "authenticated": False, "subject": asdict(subject),
        "tests": 2, "lock_packages": 14, "diagnostics": [], "manifest_sha256": "0" * 64,
        "coverage_manifest_sha256": "0" * 64,
    })
    expected = CustodyExpectation(subject, native, _rewrap(files), 2, 14, "d" * 64, "e" * 64)
    return files, expected


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.files, self.expected = _fixture()
        self.recomputed = self.files["coverage-report.json"]

    def verify(self):
        return verify_custody(self.files, self.expected, recomputed_coverage_report=self.recomputed)

    def reject(self, code):
        with self.assertRaisesRegex(CustodyError, code):
            self.verify()

    def test_projects_exact_bytes_without_admission_or_authority(self):
        result = self.verify()
        self.assertEqual(self.expected.subject, result.subject)
        self.assertEqual(_hash(self.files["bundle/test-report.json"]), result.report_sha256)
        self.assertEqual(_hash(self.files["coverage-manifest.json"]), result.coverage_manifest_sha256)
        self.assertEqual(self.files["measurement.json"], result.measurement)
        self.assertEqual(75, result.coverage_pct)
        self.assertEqual(("UNVERIFIED", "NOT_ELIGIBLE"), (result.provenance, result.admission))

    def test_job_log_fingerprint_and_exact_inventory_are_required(self):
        self.files["run.json"] += b" "
        self.reject("PG35_CUSTODY_RUN_PIN_MISMATCH")
        self.files, self.expected = _fixture()
        self.files["unexpected"] = b"x"
        self.reject("PG35_CUSTODY_INVENTORY_INVALID")

    def test_substituting_report_or_scan_cannot_pass_externally_pinned_chain(self):
        for name in ("measurement.json", "bundle/test-report.json", "bundle/trivy-source.json"):
            with self.subTest(name=name):
                self.files, self.expected = _fixture()
                self.files[name] += b" "
                self.reject("PG35_CUSTODY_FILE_PIN_MISMATCH")
                _rewrap(self.files)
                self.reject("PG35_CUSTODY_RUN_PIN_MISMATCH")

    def test_cross_attempt_or_wrong_native_head_cannot_use_coherent_bundle(self):
        for changed in ({"run_attempt": "2"}, {"head_sha": "f" * 40}, {"conclusion": "cancelled"}):
            with self.subTest(changed=changed):
                self.expected = replace(self.expected, native_run=replace(self.expected.native_run, **changed))
                self.reject("PG35_CUSTODY_NATIVE_RUN_MISMATCH")
                self.files, self.expected = _fixture()

    def test_cannot_supply_producer_report_as_different_independent_projection(self):
        self.recomputed += b" "
        self.reject("PG35_CUSTODY_RECOMPUTED_REPORT_MISMATCH")

    def test_partial_reports_stop_even_with_consistent_pins(self):
        path = "bundle/test-report.json"
        report = json.loads(self.files[path])
        report["skipped"] = 1
        self.files[path] = _json(report)
        self.expected = replace(self.expected, run_sha256=_rewrap(self.files))
        self.reject("PG35_CUSTODY_TEST_REPORT_INCOMPLETE")

    def test_tests_must_have_run_inside_observed_job_window(self):
        self.expected = replace(
            self.expected,
            native_run=replace(self.expected.native_run, started_at="2026-11-24T15:00:01Z"),
        )
        self.reject("PG35_CUSTODY_TEST_REPORT_MISMATCH")

    def test_coverage_metrics_require_exact_json_integers(self):
        substitutions = (
            ("test_counts", "skipped", False),
            ("test_counts", "failed", 0.0),
            ("measurement", "version", True),
            ("measurement", "total_lines", 4.0),
        )
        for section, key, value in substitutions:
            with self.subTest(section=section, key=key):
                self.files, self.expected = _fixture()
                path = "coverage-report.json"
                report = json.loads(self.files[path])
                report[section][key] = value
                self.recomputed = self.files[path] = _json(report)
                self.expected = replace(self.expected, run_sha256=_rewrap(self.files))
                self.reject("PG35_CUSTODY_COVERAGE_MISMATCH")

    def test_malformed_exact_version_is_rejected(self):
        manifest = json.loads(self.files["coverage-manifest.json"])
        manifest["version"] = True
        self.files["coverage-manifest.json"] = _json(manifest)
        self.expected = replace(self.expected, run_sha256=_rewrap(self.files))
        self.reject("PG35_CUSTODY_DOCUMENT_INVALID")

    def test_recomputed_report_must_agree_with_retained_measurement_and_counts(self):
        for forged in ({"percent": 100}, {"test_counts": {"expected": 1}},
                       {"measurement": {"version": 1, "covered_lines": 1, "total_lines": 1}}):
            with self.subTest(forged=forged):
                self.files, self.expected = _fixture()
                path = "coverage-report.json"
                self.recomputed = self.files[path] = _json(json.loads(self.files[path]) | forged)
                self.expected = replace(self.expected, run_sha256=_rewrap(self.files))
                self.reject("PG35_CUSTODY_COVERAGE_MISMATCH")


if __name__ == "__main__":
    unittest.main()
