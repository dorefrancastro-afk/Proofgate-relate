"""PG-35 detached manual admissions using inert, in-memory evidence."""
from dataclasses import asdict, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import unittest

from proofgate_graph.pg35_authority import (
    AdmissionError, AdmissionPin, ManualTestOriginals, ManualTestPolicy, Publication, verify_admission,
)
from proofgate_graph.source_binding import EvidenceBinding, EvidenceOrigin, RevisionBinding


REVISION = RevisionBinding("42", "fiction/proofgate", "demo", "a" * 40, "b" * 40, "c" * 64, "d" * 64,
                           "config-1", "staging")
START = "2026-11-28T09:00:00Z"
FINISH = "2026-11-28T10:00:00Z"
OBSERVED = "2026-11-28T10:15:00Z"
ISSUED = "2026-11-28T11:00:00Z"
PUBLISHED = "2026-11-28T11:30:00Z"
NOW = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
END = "2026-11-29T12:00:00Z"
LOG = b"fixture test log only\n"
SUITE = "e" * 64
ORACLE = "f" * 64
REFERENCE = "urn:fixture:test-run:1"
COMMAND = ("/fixture/python", "-s", "-B", "-m", "unittest", "discover", "-s", "tests", "-v")
ORACLE_PATH = "pg03/fixtures/expected/results.json"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def digest(value):
    return sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def fixture(*, result="PASS", runner_id="producer", workspace_id="1" * 32,
            session_id="fixture-session", **report_changes):
    coverage = canonical({"version": 1, "covered_lines": 8, "total_lines": 10})
    passed = result == "PASS"
    tests = {"expected": 2, "executed": 2, "failed": int(not passed), "skipped": 0,
             "exit_code": int(not passed)}
    report = canonical({
        "version": 1, "subject": asdict(REVISION), "started_at": START, "finished_at": FINISH,
        "command": list(COMMAND), "oracle_path": ORACLE_PATH,
        "suite_sha256": SUITE, "oracle_sha256": ORACLE, "log_sha256": digest(LOG),
        **tests, **report_changes,
    }).encode()
    manifest = canonical({
        "version": 1, "subject": asdict(REVISION),
        "run": {"provider": "local", "head_sha": None, "workflow_ref": None, "workflow_sha": None,
                "run_id": None, "run_attempt": None, "job_key": None},
        "files": {
            "test-report.json": {"bytes": len(report), "sha256": digest(report)},
            "test.log": {"bytes": len(LOG), "sha256": digest(LOG)},
            "source.tar": {"bytes": 1, "sha256": REVISION.artifact_sha256},
            "trivy-source.json": {"bytes": 1, "sha256": "0" * 64},
            "trivy-lock.json": {"bytes": 1, "sha256": "0" * 64},
        },
    }).encode()
    origin = EvidenceOrigin("local_runner", REFERENCE, OBSERVED, digest(manifest))
    raw = canonical({"revision": asdict(REVISION), "origin": asdict(origin), "report_sha256": digest(report),
                     "payload": {"result": result, "coverage_pct": 80}})
    binding = EvidenceBinding(workspace_id, session_id, "fixture-scope", REVISION, origin, digest(raw))
    source = {"source_id": "report", "source_version_id": "report-v1", "kind": "TEST_REPORT",
              "content_hash": digest(raw), "valid_from": START, "valid_to": END, "supersedes": None}
    record = {**source, "session_id": binding.session_id, "scope_id": binding.scope_id,
              "workspace_id": binding.workspace_id, "origin": origin.method, "raw_content": raw}
    publication = Publication("event-1", "publisher", "publication-grant", PUBLISHED, PUBLISHED, 4)
    claim = {
        "version": 2, "authority_id": "reviewer", "attestation_id": "review-1", "issued_at": ISSUED,
        "publisher": {"actor_id": "publisher", "authority_version_id": "publication-grant"},
        "source": source, "binding": asdict(binding),
        "manual": {"method": "manual_verified", "reference": REFERENCE, "authority_version_id": "review-grant",
                   "runner_id": runner_id},
        "review": {"complete": True, "result": result, "report_sha256": digest(report), "tests": tests,
                   "coverage": {"raw": coverage, "sha256": digest(coverage), "percent": 80}},
    }
    policy = ManualTestPolicy(binding.workspace_id, binding.session_id, binding.scope_id, REVISION,
                              "reviewer", "review-grant", START, END, SUITE, ORACLE, 2,
                              runner_id, COMMAND, ORACLE_PATH)
    return claim, dict(binding=binding, record=record, publication=publication, at=NOW, cutoff=4,
                       manual_policy=policy, originals=ManualTestOriginals(manifest, report, LOG, coverage.encode()))


def verified(claim, options, *, pinned=True):
    raw = canonical(claim)
    pins = (AdmissionPin("reviewer", "review-1", digest(raw)),) if pinned else ()
    return verify_admission(raw, pins=pins, **options)


class ManualAdmissionTests(unittest.TestCase):
    def test_verified_pass_and_verified_failure_have_distinct_results(self):
        for result in ("PASS", "FAIL"):
            with self.subTest(result=result):
                claim, options = fixture(result=result)
                proof = verified(claim, options)
                self.assertEqual((proof.result, proof.coverage_pct, proof.event_id), (result, 80, "event-1"))
                self.assertEqual(proof.authority_id, "reviewer")

    def test_self_declared_or_missing_custody_is_not_authentication(self):
        claim, options = fixture()
        with self.assertRaisesRegex(AdmissionError, "PG35_ATTESTATION_UNTRUSTED"):
            verified(claim, options, pinned=False)
        with self.assertRaisesRegex(AdmissionError, "PG35_MANUAL_INPUT_MISSING"):
            verified(claim, {**options, "manual_policy": None})

    def test_producer_and_reviewer_must_be_distinct(self):
        claim, options = fixture(runner_id="reviewer")
        with self.assertRaisesRegex(AdmissionError, "PG35_MANUAL_REVIEWER_MISMATCH"):
            verified(claim, options)

    def test_scope_and_authority_validity_come_from_owner(self):
        claim, options = fixture()
        for change in ({"scope_id": "another-scope"}, {"valid_to": PUBLISHED}, {"authority_version_id": "other"}):
            with self.subTest(change=change), self.assertRaises(AdmissionError):
                verified(claim, {**options, "manual_policy": replace(options["manual_policy"], **change)})

    def test_originals_cannot_be_replaced_nor_counts_inferred(self):
        claim, options = fixture()
        with self.assertRaisesRegex(AdmissionError, "PG35_MANUAL_ORIGINAL_MISMATCH"):
            verified(claim, {**options, "originals": replace(options["originals"], log=b"different")})
        with self.assertRaisesRegex(AdmissionError, "PG35_MANUAL_ORIGINAL_MISMATCH"):
            verified(claim, {**options, "originals": replace(options["originals"], coverage=b"{}")})
        for change in ({"executed": 1}, {"skipped": 1}, {"oracle_sha256": "0" * 64}, {"finished_at": PUBLISHED},
                       {"command": ["/fixture/other"]}, {"oracle_path": "different.json"}):
            with self.subTest(change=change), self.assertRaises(AdmissionError):
                verified(*fixture(**change))

    def test_source_version_expires_and_future_publication_is_not_visible(self):
        claim, options = fixture()
        with self.assertRaisesRegex(AdmissionError, "PG35_PUBLICATION_CUT_MISMATCH"):
            verified(claim, {**options, "cutoff": 3})
        with self.assertRaisesRegex(AdmissionError, "PG35_SOURCE_OUTSIDE_VALIDITY"):
            verified(claim, {**options, "at": datetime(2026, 11, 29, 12, tzinfo=timezone.utc)})
