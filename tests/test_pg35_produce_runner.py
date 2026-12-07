"""Defensive PG-35 producer checks with inert inputs."""

from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(_SCRIPTS))
try:
    from pg35_prepare_runner import PreparationError, canonical, digest
    from pg35_produce_runner import capture_original, private_pg09, subject_mounts, verified_slot, verify_pg09
finally:
    sys.path.pop(0)


class ProducerTests(TestCase):
    def test_private_pg09_copy_keeps_originals_and_flags_drift(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / "retained/fixtures/pg09"
            original.mkdir(parents=True)
            files = {".proofgate.lock": b"", ".proofgate-workspace.json": b"workspace",
                     "active.json": b"session", "reports/neutral.json": b"body"}
            fixture = {"files": {}}
            for name, raw in files.items():
                path = original / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                fixture["files"][f"pg09/{name}"] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
            dest = root / "copy"
            pins = private_pg09(root / "retained", fixture, dest)
            lock = dest / ".proofgate.lock"
            self.assertNotEqual(lock.stat().st_ino, (original / lock.name).stat().st_ino)
            with lock.open("r+b") as stream:
                self.assertEqual(stream.read(), b"")
            verify_pg09(dest, pins)
            lock.write_bytes(b"changed copy")
            with self.assertRaises(PreparationError):
                verify_pg09(dest, pins)
            self.assertEqual((original / lock.name).read_bytes(), b"")

    def test_mount_table_limits_exposure_to_declared_runtime_and_subject(self):
        roots = {name: Path("/", name) for name in ("restored", "package", "runtime")}
        row = {"mounts": [
            {"root": "restored", "path": "inputs/C0", "target": "/subject", "mode": "read_only"},
            {"root": "runtime", "path": ".", "target": "/retained-runtime", "mode": "read_only"},
            {"root": "restored", "path": "output/C0", "target": "/output", "mode": "read_write"},
        ]}
        self.assertEqual(subject_mounts(row, roots), [
            (Path("/restored/inputs/C0"), "/subject", False),
            (Path("/runtime/wheelhouse"), "/retained-runtime/wheelhouse", False),
            (Path("/runtime/wheelhouse-manifest.json"), "/retained-runtime/wheelhouse-manifest.json", False),
            (Path("/runtime/ci-local-001/venv"), "/retained-runtime/ci-local-001/venv", False),
        ])

    def test_union_counts_once_and_refuses_incomplete_or_crossed_lanes(self):
        path = "app/src/example.py"
        source = {"path": path, "sha256": "1" * 64, "eligible": [1, 2, 3, 4]}
        lanes, records = {}, {}
        for name, lines in (("base", [1, 2]), ("venv", [2, 3])):
            interpreter, case_id = f"cpython-{name}", f"test_fixture.{name}"
            lanes[name] = {"interpreter": interpreter, "unittest_options": [], "case_ids": [case_id], "expected": 1}
            log = f"test {name} passed".encode()
            records[name] = ({
                "slot": "C0", "lane": name, "run_id": "run", "exit_code": 0, "argv": [interpreter, case_id],
                "log_sha256": digest(log), "started_at": "2026-11-29T00:00:00Z",
                "finished_at": "2026-11-29T00:00:01Z", "actual_argv": [],
                "observation": {"complete": True, "tests_run": 1, "case_results": {case_id: "PASSED"},
                                "line_inventory": {"version": 1, "scheme": "cpython-3.12-line-table-v1",
                                                   "files": [source | {"executed": lines}]}},
            }, log)
        plan = {"schema": "pg35.runner-preparation/v1", "subjects": {"C0": {"sources": [source], "lanes": lanes}}}
        capture, result = verified_slot(plan, "C0", records, "run")
        self.assertEqual(capture["plan_sha256"], digest(canonical(plan)))
        self.assertEqual(result["coverage"], {"covered_lines": 3, "total_lines": 4})
        records["venv"][0]["observation"]["complete"] = False
        with self.assertRaisesRegex(PreparationError, "PARTITION_EXECUTION_INCOMPLETE"):
            verified_slot(plan, "C0", records, "run")
        records["venv"][0]["observation"]["complete"] = True
        records["venv"][0]["slot"] = "C1"
        with self.assertRaisesRegex(PreparationError, "CAPTURE_LANE_MISMATCH"):
            verified_slot(plan, "C0", records, "run")

    def test_cli_rejects_unrecognized_portable_manifest_before_output(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            package = root / "package"
            package.mkdir()
            output = root / "output"
            result = subprocess.run([sys.executable, "-B", str(_SCRIPTS / "pg35_produce_runner.py"),
                                     "--package", str(package), "--runtime-root", str(package), "--output", str(output),
                                     "--manifest-sha256", "a" * 64, "--producer-commit", "b" * 40,
                                     "--outer-net", "net:[0]"], check=False, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(b"PORTABLE_PROFILE_NOT_SUPPORTED_FOR_EXECUTION", result.stdout)
            self.assertFalse(output.exists())

    def test_retains_original_bytes_and_marks_limit_without_completing_capture(self):
        runner = SimpleNamespace(stamp=lambda: datetime.now(timezone.utc).isoformat(), _ENV={})
        with TemporaryDirectory() as temp:
            path = Path(temp) / "lane.log"
            programme = "import os; os.write(1, b'plain stdout'); os.write(2, b'plain stderr')"
            command = [sys.executable, "-I", "-B", "-c", programme]
            self.assertEqual(capture_original(runner, command, path)[::3], (0, None))
            self.assertEqual(path.read_bytes(), b"plain stdoutplain stderr")
            with patch("pg35_produce_runner.MAX_LOG", 6):
                short = path.with_name("short.log")
                self.assertEqual(capture_original(runner, command, short)[-1], "PARTITION_LOG_LIMIT")
                self.assertEqual(short.read_bytes(), b"plain ")

    def test_worker_records_real_inert_tests_and_eligible_lines(self):
        # The exact retained instrument is optional for checkout-only verification.
        instrument = os.environ.get("PG35_FOCAL_RETAINED_INSTRUMENT")
        if not instrument:
            self.skipTest("The retained line instrument was not provided")
        path = Path(instrument).resolve(strict=True)
        self.assertEqual(digest(path.read_bytes()),
                         "e263a1b8fca62c5ca3fb1cc9933fc1a3ca5e4369f4f29cad4869f086bdb03e87")
        sys.path[:0] = [str(path.parent), str(_SCRIPTS)]
        try:
            from measure_coverage import load_scope
            from pg35_split_worker import run_partition
        finally:
            del sys.path[:2]
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            subject = root / "subject"
            sources = {"app/src/pg35_inert.py": "def value():\n    return 2\n",
                       "tests/test_pg35_inert.py": (
                           "from unittest import TestCase\nfrom pg35_inert import value\n"
                           "class Inert(TestCase):\n    def test_executes(self):\n"
                           "        self.assertEqual(value(), 2)\n"
                           "    def test_skipped(self):\n        self.skipTest('technical fixture')\n")}
            archive = root / "source.tar"
            with tarfile.open(archive, "w") as stream:
                for name, raw in sources.items():
                    target = subject / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(raw)
                    stream.add(target, arcname=name)
            with patch.object(sys, "path", [str(subject / "tests"), *sys.path]):
                result = run_partition(load_scope(archive, subject), ["test_pg35_inert.Inert.test_executes"])
                self.assertTrue(result["complete"])
                self.assertEqual(result["line_inventory"]["files"][0]["executed"], [1, 2])
                result = run_partition(load_scope(archive, subject), ["test_pg35_inert.Inert.test_skipped"])
                self.assertFalse(result["complete"])
                self.assertEqual(result["case_results"], {"test_pg35_inert.Inert.test_skipped": "SKIPPED"})
            sys.modules.pop("pg35_inert", None)
            sys.modules.pop("test_pg35_inert", None)
