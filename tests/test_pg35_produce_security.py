"""Exercise the PG-35 producer with inert process outputs and no scanner execution."""

from dataclasses import asdict, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from proofgate_evidence.integrity import EvidenceError
from proofgate_graph.pg35_scan_audit import ScanPairPins, audit_scan_pair, scan_argv

_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(_SCRIPTS))
try:
    from pg35_produce_security import (
        Database, Invocation, capture_pair, invoke, provision_cache, read_database, save_capture,
    )
    from pg35_source_visits import CaptureError
finally:
    sys.path.pop(0)

from test_pg35_scan_pair import DB_END, DB_SHA, DB_START, LOCK, SUBJECT, VERSION

START = "2026-11-28T09:00:00Z"
FINISH = "2026-11-28T09:01:00Z"
SECOND_END = "2026-11-28T09:02:00Z"
DB = Database(DB_SHA, "1" * 64, DB_START, DB_END)
INVENTORY = {
    name: {"git_blob": "a" * 40, "bytes": 1, "mode": "100644", "sha256": sha256(name.encode()).hexdigest()}
    for name in ("requirements.lock", "app/src/module.py", "settings.toml")
}
INVENTORY["requirements.lock"]["sha256"] = SUBJECT.lock_sha256
SOURCE_TRACE = (
    *(f'2026-11-28T09:00:00Z\tDEBUG\t[secret] scanChunk called\tfile_path="/subject/{name}" content_len=1 num_rules=1'
      for name in INVENTORY),
    '2026-11-28T09:00:01Z\tDEBUG\tScanned config file\tfile_path="settings.toml"',
    '2026-11-28T09:00:01Z\tINFO\tDetected config files\tnum=1',
)
TRACE = ("\n".join(SOURCE_TRACE) + "\n").encode()
SCANS = {
    "tracked_source": [{"Class": "config", "Target": "settings.toml"}],
    "lock_projection": [{"Class": "lang-pkgs", "Target": "requirements.txt", "Type": "pip",
                         "Packages": [{"Name": "example-a", "Version": "1.0"}, {"Name": "example-b", "Version": "2.0"}]}],
}


def observation(scope, rows=None):
    is_source = scope == "tracked_source"
    raw = json.dumps({"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": "/subject",
                      "Trivy": {"Version": VERSION}, "Results": SCANS[scope] if rows is None else rows}).encode()
    return Invocation(scan_argv(scope, source_trace=is_source), raw, TRACE if is_source else b"lock trace\n",
                      START if is_source else FINISH, FINISH if is_source else SECOND_END, 0)


class Pg35SecurityProducerTests(unittest.TestCase):
    def pair(self, source=None, lock=None, subject=SUBJECT):
        return capture_pair(subject, INVENTORY, LOCK, 2, DB,
                            source or observation("tracked_source"), lock or observation("lock_projection"))

    def test_exact_stdout_stderr_run_and_observation_links(self):
        source, lock = observation("tracked_source"), observation("lock_projection")
        originals, diagnostics = self.pair(source, lock)
        self.assertEqual(diagnostics, [])
        for name, observed in (("source", source), ("lock", lock)):
            self.assertEqual(originals[f"{name}.raw.json"], observed.stdout)
            self.assertEqual(originals[f"{name}.stderr.log"], observed.stderr)
            run = json.loads(originals[f"{name}.run.json"])
            envelope = json.loads(originals[f"trivy-{name}.json"])
            self.assertEqual(run["argv"], envelope["command"])
            self.assertEqual(run["finished_at"], envelope["finished_at"])
            self.assertEqual(envelope["raw"].encode(), observed.stdout)
        visit = json.loads(originals["source.visits.json"])
        self.assertEqual(visit["trace_sha256"], sha256(source.stderr).hexdigest())
        self.assertEqual(visit["report_sha256"], sha256(source.stdout).hexdigest())
        self.assertEqual(visit["run_sha256"], sha256(originals["source.run.json"]).hexdigest())
        self.assertEqual(visit["scanners"]["secret"]["observed_count"], len(INVENTORY))
        self.assertEqual(visit["subject"], asdict(SUBJECT))
        self.assertEqual(visit["admission"], "NOT_ELIGIBLE")

    def test_absent_source_visits_and_incomplete_lock_remain_incomplete(self):
        source = replace(observation("tracked_source"), stderr=b"unrelated warning\n")
        lock = observation("lock_projection", [])
        outputs, diagnostics = self.pair(source, lock)
        self.assertEqual(outputs["source.stderr.log"], source.stderr)
        self.assertCountEqual(diagnostics, ["TRIVY_SOURCE_SECRET_VISITS_INCOMPLETE",
                                            "TRIVY_SOURCE_CONFIG_VISITS_UNPROVEN",
                                            "PG35_SCAN_LOCK_COVERAGE_MISMATCH"])

    def test_incomplete_capture_is_private_and_cannot_overwrite_originals(self):
        outputs, diagnostics = self.pair(source=replace(observation("tracked_source"), stderr=b"not a trace\n"))
        with TemporaryDirectory() as directory:
            root = Path(directory) / "C0"
            summary = save_capture(root, "C0", SUBJECT, DB, outputs, diagnostics)
            capture = (root / "capture.json").read_bytes()
            self.assertEqual(summary["capture_sha256"], sha256(capture).hexdigest())
            self.assertEqual(summary["status"], "CAPTURE_INCOMPLETE")
            self.assertEqual(json.loads(capture)["review"], "NOT_ISSUED")
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            for name, raw in outputs.items():
                path = root / name
                self.assertEqual(path.read_bytes(), raw)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                save_capture(root, "C0", SUBJECT, DB, outputs, [])
            self.assertEqual((root / "capture.json").read_bytes(), capture)

    def test_expiry_and_crossed_command_cannot_produce_a_capture(self):
        lock = observation("lock_projection")
        for replacement, code in (
            (replace(lock, finished_at=DB_END), "TRIVY_DATABASE_STALE_OR_OUTSIDE_SCAN_WINDOW"),
            (replace(lock, argv=scan_argv("tracked_source", source_trace=True)), "PG35_SCAN_COMMAND_MISMATCH"),
            (replace(lock, started_at=START), "TRIVY_INVOCATION_ORDER_MISMATCH"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(CaptureError, code):
                self.pair(lock=replacement)

    def test_subject_crossing_fails_even_with_matching_envelope_file_digests(self):
        originals, _ = self.pair()
        other = replace(SUBJECT, commit_sha="6" * 40, tree_sha="7" * 40)
        crossed, _ = self.pair(subject=other)
        source, lock = originals["trivy-source.json"], crossed["trivy-lock.json"]
        pins = ScanPairPins(SUBJECT, sha256(source).hexdigest(), sha256(lock).hexdigest(), VERSION,
                            DB_SHA, DB_START, DB_END, len(INVENTORY))
        with self.assertRaisesRegex(EvidenceError, "PG35_SCAN_SUBJECT_MISMATCH"):
            audit_scan_pair(source, lock, lock_bytes=LOCK, pins=pins)

    def test_secret_findings_withhold_originals(self):
        source = observation("tracked_source", [{"Secrets": [{"RuleID": "inert-example"}]}])
        with self.assertRaisesRegex(CaptureError, "SECRET_MATCH_RAW_WITHHELD"):
            self.pair(source=source)

    def test_database_pin_and_window_are_independent_of_copy(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            db_raw = b"inert database bytes"
            (root / "trivy.db").write_bytes(db_raw)
            raw = json.dumps({"Version": 2, "UpdatedAt": DB_START, "NextUpdate": DB_END}).encode()
            (root / "metadata.json").write_bytes(raw)
            metadata_pin = sha256(raw).hexdigest()
            end = datetime.fromisoformat(DB_END)
            with self.assertRaisesRegex(CaptureError, "TRIVY_DATABASE_STALE"):
                read_database(root, sha256(db_raw).hexdigest(), metadata_pin, end)
            now = datetime.fromisoformat(START)
            with self.assertRaises(ValueError):
                read_database(root, DB_SHA, "2" * 64, now)
            db, metadata = read_database(root, sha256(db_raw).hexdigest(), metadata_pin, now)
            cache = root / "private"
            provision_cache(root, cache, db, metadata)
            self.assertEqual((cache / "db/trivy.db").read_bytes(), db_raw)
            self.assertEqual((root / "trivy.db").read_bytes(), db_raw)
            with self.assertRaisesRegex(CaptureError, "TRIVY_DATABASE_BYTES_MISMATCH"):
                provision_cache(root, root / "mismatch", replace(db, sha256=DB_SHA), metadata)

    def test_stdout_and_stderr_are_read_from_one_inert_child(self):
        def read_output(process, _limits, _deadline):
            return process.communicate(timeout=10)

        runner = SimpleNamespace(stamp=lambda: datetime.now(timezone.utc).isoformat(),
                                 isolated_argv=lambda _mounts, argv: argv, read_output=read_output, _ENV={})
        inert = """import os; os.write(1, b'neutral report'); os.write(2, b'neutral trace')"""
        captured = invoke(runner, [], (sys.executable, "-I", "-B", "-c", inert))
        self.assertEqual((captured.stdout, captured.stderr, captured.exit_code),
                         (b"neutral report", b"neutral trace", 0))
