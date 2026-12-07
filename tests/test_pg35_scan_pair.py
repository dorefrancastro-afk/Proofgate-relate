"""Read-only PG-35 comparison of inert Trivy envelope bytes."""
from dataclasses import asdict, replace
import json
import unittest

from proofgate_evidence.integrity import EvidenceError, sha256
from proofgate_graph.pg35_scan_audit import (
    ScanPairPins, ScanVisitOriginals, ScanVisitReviewPin, audit_scan_pair,
)
from test_pg35_manual_admission import FINISH, REVISION, START, canonical


LOCK = b"# fixture lock\nexample-a==1.0\nexample-b==2.0\n"
SUBJECT = replace(REVISION, lock_sha256=sha256(LOCK))
DB_SHA = "9" * 64
DB_START = "2026-11-28T08:00:00Z"
DB_END = "2026-11-28T11:00:00Z"
VERSION = "0.76.2"


def report(scope, results, **changes):
    scanners = ["misconfig", "secret"] if scope == "tracked_source" else ["vuln"]
    coverage = ({"artifact_sha256": SUBJECT.artifact_sha256, "files": 4} if scope == "tracked_source"
                else {"lock_sha256": SUBJECT.lock_sha256, "analyzed_packages": 2})
    command = ["/trivy", "--cache-dir", "/cache", "--config", "/cache/runner.json", "fs", "--scanners",
               ",".join(scanners), "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
               "--offline-scan", "--skip-version-check", "--disable-telemetry", "--no-progress",
               "--exit-code", "0", "--format", "json", "--ignorefile", "/dev/null", "--secret-config", "", "/subject"]
    raw = canonical({"SchemaVersion": 2, "ArtifactType": "filesystem", "ArtifactName": "/subject",
                     "Trivy": {"Version": VERSION}, "Results": results})
    return canonical({"version": 1, "subject": asdict(SUBJECT), "started_at": START, "finished_at": FINISH,
                      "command": command, "scanner_version": VERSION, "db_sha256": DB_SHA,
                      "db_updated_at": DB_START, "db_next_update_at": DB_END, "exit_code": 0,
                      "scope": {"kind": scope, "scanners": scanners, **coverage},
                      "raw": raw, "raw_sha256": sha256(raw.encode()), "diagnostics": [], **changes}).encode()


def lock_report(second="example-b", findings=(), **changes):
    return report("lock_projection", [{"Class": "lang-pkgs", "Type": "pip", "Target": "requirements.txt",
                                       "Packages": [{"Name": "Example_A", "Version": "1.0"},
                                                    {"Name": second, "Version": "2.0"}],
                                       "Vulnerabilities": list(findings)}], **changes)


def audit(source, lock, *, visit_originals=None, visit_review_pin=None, **overrides):
    pins = ScanPairPins(SUBJECT, sha256(source), sha256(lock), VERSION, DB_SHA, DB_START, DB_END, 4)
    return audit_scan_pair(source, lock, lock_bytes=LOCK, pins=replace(pins, **overrides),
                           visit_originals=visit_originals, visit_review_pin=visit_review_pin)


class ScanPairTests(unittest.TestCase):
    def test_exact_lock_and_valid_scan_window_do_not_prove_source_traversal(self):
        result = audit(report("tracked_source", []), lock_report())
        self.assertEqual((result.lock_packages, result.source_files_declared), (2, 4))
        self.assertEqual((result.source_coverage, result.evidence, result.admission),
                         ("UNKNOWN", "UNKNOWN", "NOT_ELIGIBLE"))

    def test_changed_package_with_same_count_abstains(self):
        with self.assertRaisesRegex(EvidenceError, "PG35_SCAN_LOCK_COVERAGE_MISMATCH"):
            audit(report("tracked_source", []), lock_report("example-other"))

    def test_db_identity_window_and_original_hash_are_independent(self):
        for scan in (lock_report(db_sha256="8" * 64), lock_report(finished_at=DB_END),
                     lock_report(exit_code=1)):
            with self.subTest(scan=sha256(scan)), self.assertRaises(EvidenceError):
                audit(report("tracked_source", []), scan)
        with self.assertRaisesRegex(EvidenceError, "PG35_SCAN_REPORT_DIGEST_MISMATCH"):
            audit(report("tracked_source", []), lock_report(), source_sha256="0" * 64)

    def test_reported_high_requires_security_review_even_with_exact_lock(self):
        result = audit(report("tracked_source", []), lock_report(findings=({"Severity": "HIGH"},)))
        self.assertEqual(result.security_review_required, True)
        self.assertEqual(result.admission, "NOT_ELIGIBLE")

class ScanVisitLinkTests(unittest.TestCase):
    """Inert records model the documentary contract without conferring authority."""

    def setUp(self):
        self.source = report("tracked_source", [])
        self.lock = lock_report()
        self.source_report = json.loads(self.source)
        self.lock_envelope = json.loads(self.lock)
        self.trace = b"synthetic trace bytes only\n"
        self.inventory = canonical({
            name: {"git_blob": "a" * 40, "mode": "100644", "bytes": 1, "sha256": digest}
            for name, digest in (("requirements.lock", SUBJECT.lock_sha256), ("app/a.py", "a" * 64),
                                 ("app/b.py", "b" * 64), ("README.md", "c" * 64))
        }).encode()
        scanners = {key: {"status": "NO_VISIT_EVIDENCE"} for key in ("secret", "misconfig")}
        self.run = canonical({
            "argv": self.source_report["command"], "version": VERSION, "binary_sha256": "7" * 64,
            "started_at": START, "finished_at": FINISH, "exit_code": 0,
        }).encode()
        self.visits = canonical({
            "schema": "proofgate.pg35.source-visits.v1", "subject": asdict(SUBJECT),
            "technical_only": True, "tracked_count": 4, "report_sha256": self.source_report["raw_sha256"],
            "run_sha256": sha256(self.run), "trace_sha256": sha256(self.trace),
            "inventory_sha256": sha256(self.inventory), "admission": "NOT_ELIGIBLE",
            "scanners": scanners, "observations_sha256": sha256(canonical(scanners).encode()),
        }).encode()

    def review(self, **changes):
        artifacts = {
            "source_envelope": self.source, "lock_envelope": self.lock,
            "source_raw": self.source_report["raw"].encode(), "lock_raw": self.lock_envelope["raw"].encode(),
            "source_run": self.run, "source_trace": self.trace, "source_inventory": self.inventory,
            "source_visits": self.visits,
        }
        data = {"schema": "proofgate.pg35.scan-visit-review.v1", "method": "local-byte-review",
                "scope": "source-invocation-and-lock-pair", "subject": asdict(SUBJECT),
                "reviewer_id": "fixture-reviewer", "collector_id": "fixture-collector", "observed_at": FINISH,
                "files": {name: {"bytes": len(raw), "sha256": sha256(raw)} for name, raw in artifacts.items()}}
        raw = canonical(data | changes).encode()
        return ScanVisitOriginals(raw, self.run, self.trace, self.inventory, self.visits), ScanVisitReviewPin(
            "fixture-reviewer", "fixture-collector", sha256(raw),
        )

    def test_unpinned_visits_cannot_corroborate_a_capture(self):
        originals, pin = self.review()
        for args in ({}, {"visit_originals": originals}, {"visit_review_pin": pin}):
            with self.subTest(args=list(args)):
                result = audit(self.source, self.lock, **args)
                self.assertEqual((result.visit_binding, result.source_coverage, result.admission),
                                 ("UNKNOWN", "UNKNOWN", "NOT_ELIGIBLE"))

    def test_pin_matches_only_the_documentary_link(self):
        originals, pin = self.review()
        result = audit(self.source, self.lock, visit_originals=originals, visit_review_pin=pin)
        self.assertEqual((result.visit_binding, result.source_coverage, result.evidence, result.admission),
                         ("REVIEW_PIN_MATCHED", "UNKNOWN", "UNKNOWN", "NOT_ELIGIBLE"))

    def test_same_subject_and_window_cannot_mix_envelopes_from_repeated_runs(self):
        originals, pin = self.review()
        for source, lock in (
            (report("tracked_source", [], diagnostics=["other observation"]), self.lock),
            (self.source, lock_report(diagnostics=["other observation"])),
        ):
            with self.subTest(source=sha256(source), lock=sha256(lock)):
                with self.assertRaisesRegex(EvidenceError, "PG35_SCAN_VISIT_ORIGINAL_MISMATCH"):
                    audit(source, lock, visit_originals=originals, visit_review_pin=pin)

    def test_changed_trace_and_unreviewed_bytes_are_rejected(self):
        originals, pin = self.review()
        for changed, expected, code in (
            (replace(originals, trace=b"different trace bytes"), pin, "PG35_SCAN_VISIT_ORIGINAL_MISMATCH"),
            (originals, replace(pin, review_sha256="0" * 64), "PG35_SCAN_VISIT_REVIEW_PIN_MISMATCH"),
            (originals, replace(pin, reviewer_id="fixture-collector"), "PG35_SCAN_VISIT_EXPECTATION_INVALID"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(EvidenceError, code):
                audit(self.source, self.lock, visit_originals=changed, visit_review_pin=expected)

    def test_pinned_review_with_incomplete_metadata_is_rejected(self):
        originals, pin = self.review()
        doc = json.loads(originals.review)
        doc.pop("scope")
        raw = canonical(doc).encode()
        with self.assertRaisesRegex(EvidenceError, "PG35_SCAN_VISIT_REVIEW_INVALID"):
            audit(self.source, self.lock, visit_originals=replace(originals, review=raw),
                  visit_review_pin=replace(pin, review_sha256=sha256(raw)))

    def test_read_review_still_requires_the_same_native_source_profile_and_visit_cross_links(self):
        for field, code in (("argv", "PG35_SCAN_VISIT_INVOCATION_MISMATCH"),
                            ("report_sha256", "PG35_SCAN_VISIT_CAPTURE_MISMATCH")):
            with self.subTest(field=field):
                original_run, original_visits = self.run, self.visits
                if field == "argv":
                    self.run = canonical(json.loads(self.run) | {"argv": ["/trivy", "--debug", "fs", "."]}).encode()
                    self.visits = canonical(json.loads(self.visits) | {"run_sha256": sha256(self.run)}).encode()
                else:
                    self.visits = canonical(json.loads(self.visits) | {"report_sha256": "8" * 64}).encode()
                originals, pin = self.review()
                with self.assertRaisesRegex(EvidenceError, code):
                    audit(self.source, self.lock, visit_originals=originals, visit_review_pin=pin)
                self.run, self.visits = original_run, original_visits

    def test_pin_cannot_hide_missing_observations_or_inventory_difference(self):
        old_inventory, old_visits = self.inventory, self.visits
        for field in ("observations_sha256", "requirements.lock"):
            with self.subTest(field=field):
                capture = json.loads(old_visits)
                if field == "observations_sha256":
                    del capture[field]
                else:
                    inventory = json.loads(old_inventory)
                    inventory[field]["sha256"] = "c" * 64
                    self.inventory = canonical(inventory).encode()
                    capture["inventory_sha256"] = sha256(self.inventory)
                self.visits = canonical(capture).encode()
                originals, pin = self.review()
                with self.assertRaisesRegex(EvidenceError, "PG35_SCAN_VISIT_CAPTURE_MISMATCH"):
                    audit(self.source, self.lock, visit_originals=originals, visit_review_pin=pin)
                self.inventory, self.visits = old_inventory, old_visits
