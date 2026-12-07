"""Focused PG-35 preparation tests. All captures are synthetic metadata."""
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from pg35_prepare_runner import (
    PreparationError, canonical, fixture_plan, prepare_runner, read_pinned_json, verify_capture,
)


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.fixture = self.root / "fixtures" / "example" / "sample.json"
        self.fixture.parent.mkdir(parents=True)
        self.fixture.write_bytes(b"{}")
        self.manifest = {
            "status": "BUILDER_PINNED_HISTORICAL_FICTIONAL_INPUTS",
            "observed": False,
            "matched_pins_in_subject_tests": ["example/sample.json"],
            "bindings": {
                "PROOFGATE_PG16_CLOSED_FIXTURE": {"mount_mode": "read_only", "sandbox_path": "/fixtures/example"},
                "PROOFGATE_PG25_RETAINED_RUNTIME": {
                    "external": True, "mount_mode": "read_only", "sandbox_path": "/retained-runtime",
                    "requirements": ["wheelhouse-manifest.json", "wheelhouse/", "ci-local-001/venv/"],
                },
            },
            "files": {"example/sample.json": {"bytes": 2, "sha256": sha256(b"{}").hexdigest()}},
        }

    def test_fixture_projection_requires_every_byte_and_read_only_mount(self):
        mounts = fixture_plan(self.root, self.manifest)
        self.assertEqual(mounts["environment"]["PROOFGATE_PG16_CLOSED_FIXTURE"], "/fixtures/example")
        self.assertTrue(all(row["mode"] == "read_only" for row in mounts["mounts"]))
        self.fixture.write_bytes(b"{ }")
        with self.assertRaisesRegex(PreparationError, "FIXTURE_BYTES_MISMATCH"):
            fixture_plan(self.root, self.manifest)

    def test_fixture_projection_rejects_unlisted_and_writable_inputs(self):
        extra = self.fixture.with_name("extra.json")
        extra.touch()
        with self.assertRaisesRegex(PreparationError, "FIXTURE_INVENTORY_MISMATCH"):
            fixture_plan(self.root, self.manifest)
        extra.unlink()
        self.manifest["bindings"]["PROOFGATE_PG16_CLOSED_FIXTURE"]["mount_mode"] = "read_write"
        with self.assertRaisesRegex(PreparationError, "FIXTURE_BINDING_INVALID"):
            fixture_plan(self.root, self.manifest)

    def test_document_must_match_pin_and_reject_duplicate_keys(self):
        raw = b'{"version":1,"version":2}'
        path = self.root / "capture.json"
        path.write_bytes(raw)
        with self.assertRaisesRegex(PreparationError, "INPUT_DIGEST_MISMATCH"):
            read_pinned_json(path, "0" * 64)
        with self.assertRaisesRegex(PreparationError, "DUPLICATE_DOCUMENT_KEY"):
            read_pinned_json(path, sha256(raw).hexdigest())


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.subject = {"commit_sha": "a" * 40, "tree_sha": "b" * 40,
                        "artifact_sha256": "c" * 64, "lock_sha256": "d" * 64}
        path = "app/src/proofgate/example.py"
        source = {"path": path, "sha256": "a" * 64, "eligible": [1, 2, 3]}
        self.logs = {"base": b"synthetic base bytes", "venv": b"synthetic venv bytes"}
        self.plan = {
            "schema": "pg35.runner-preparation/v1", "subjects": {
                "C0": {
                    "subject": self.subject, "suite_sha256": "e" * 64, "sources": [source],
                    "lanes": {
                        lane: {"interpreter": label, "unittest_options": ["-s", "-B"], "case_ids": [case]}
                        for lane, label, case in (("base", "base-python", "test_a.A.test_x"),
                                                  ("venv", "locked-venv", "test_b.B.test_y"))
                    },
                },
            },
        }
        self.capture = {
            "schema": "pg35.split-capture/v1", "slot": "C0", "plan_sha256": sha256(canonical(self.plan)).hexdigest(),
            "lanes": {
                lane: {"run_id": "retained-run", "slot": "C0", "lane": lane, "exit_code": 0,
                       "case_results": {data["case_ids"][0]: "PASSED"},
                       "argv": [data["interpreter"], *data["unittest_options"], *data["case_ids"]],
                       "log_sha256": sha256(self.logs[lane]).hexdigest(),
                       "started_at": "2026-11-29T10:10:00Z", "finished_at": "2026-11-29T10:10:01Z",
                       "line_inventory": {"version": 1, "scheme": "cpython-3.12-line-table-v1",
                                          "files": [source | {"executed": hits}]}}
                for (lane, data), hits in zip(self.plan["subjects"]["C0"]["lanes"].items(), ([1, 2], [2]), strict=True)
            },
        }

    def test_counts_one_denominator_and_unions_overlapping_hits(self):
        summary = verify_capture(self.plan, self.capture, self.logs)
        self.assertEqual(summary["coverage"], {"covered_lines": 2, "total_lines": 3})
        self.assertEqual(summary["case_count"], 2)
        self.assertEqual((summary["provenance"], summary["admission"]), ("UNVERIFIED", "NOT_EVALUATED"))

    def test_same_count_from_wrong_case_or_skipped_case_fails_closed(self):
        for cases in ({"test_a.A.test_x": "PASSED"}, {"test_b.B.test_y": "SKIPPED"}):
            with self.subTest(cases=cases):
                capture = deepcopy(self.capture)
                capture["lanes"]["venv"]["case_results"] = cases
                with self.assertRaisesRegex(PreparationError, "CAPTURE_CASES_INCOMPLETE"):
                    verify_capture(self.plan, capture, self.logs)

    def test_both_lanes_must_share_run_plan_subject_and_line_scope(self):
        for target, key, replacement, reason in (
            ("capture", "plan_sha256", "f" * 64, "CAPTURE_PLAN_MISMATCH"),
            ("lane", "run_id", "other-run", "CAPTURE_RUN_MISMATCH"),
            ("lane", "slot", "C1", "CAPTURE_LANE_MISMATCH"),
            ("lane", "argv", ["base-python"], "CAPTURE_COMMAND_MISMATCH"),
            ("lane", "finished_at", "2026-11-29T08:10:00Z", "CAPTURE_TIME_INVALID"),
            ("lane", "log_sha256", "0" * 64, "CAPTURE_LOG_MISMATCH"),
            ("row", "eligible", [1, 2], "CAPTURE_SOURCE_SCOPE_MISMATCH"),
            ("row", "executed", [2, 4], "CAPTURE_LINE_HIT_MISMATCH"),
        ):
            with self.subTest(target=target, key=key):
                capture = deepcopy(self.capture)
                value = capture["lanes"]["venv"]
                row = value["line_inventory"]["files"][0]
                {"capture": capture, "lane": value, "row": row}[target][key] = replacement
                with self.assertRaisesRegex(PreparationError, reason):
                    verify_capture(self.plan, capture, self.logs)


class RetainedPreparationTests(unittest.TestCase):
    def test_real_retained_package_when_provided(self):
        package = os.environ.get("PROOFGATE_PG35_PREPARATION_PACKAGE")
        if not package:
            self.skipTest("retained PG-35 preparation package not provisioned")
        checkout = Path(__file__).resolve().parents[1]
        subject_repo = Path(os.environ.get("PROOFGATE_PG35_SUBJECT_REPO") or checkout)
        plan = prepare_runner(
            Path(package), "4a9cbd768fa5474170e4f8893e48b33d44a9fd74b3bcd839391ec5888e01188c",
            subject_repo,
        )
        self.assertEqual((plan["producer_execution"], plan["admission"]), ("NOT_RUN", "NOT_EVALUATED"))
        self.assertEqual(plan["fixtures"]["file_count"], 55)
        for slot, expected in (("C0", 856), ("C1", 861)):
            subject = plan["subjects"][slot]
            self.assertEqual(len(subject["lanes"]["base"]["case_ids"]), 5)
            self.assertEqual(len(subject["lanes"]["venv"]["case_ids"]), expected)
            self.assertTrue(subject["sources"])
