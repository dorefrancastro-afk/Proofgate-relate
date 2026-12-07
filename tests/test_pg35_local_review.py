"""Local evidence pins must stay separate from admission and native CI."""

from dataclasses import asdict, replace
import json
import os
import subprocess
import sys
import unittest

from proofgate_evidence.integrity import sha256
from proofgate_graph.pg35_custody import CustodyError
from proofgate_graph.source_binding import EvidenceOrigin
from proofgate_graph.pg35_local_review import (
    LOCAL_FILES, LocalEvidencePin, LocalEvidenceSubject, LocalReviewPin, verify_local_evidence,
)


import test_pg07_bound_sources as bound_fixture


ARCHIVE = b"archive bytes pinned outside the delivery"
LOCK = b"lock bytes independently inventoried"


def _raw(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def _file_pins(files):
    return {name: {"bytes": len(value), "sha256": sha256(value)} for name, value in files.items()}


def _fixture():
    subject = LocalEvidenceSubject("a" * 40, "b" * 40, sha256(LOCK), sha256(ARCHIVE))
    contents = {name: ("local " + name).encode() for name in LOCAL_FILES}
    contents["source.tar"] = ARCHIVE
    manifest = _raw({"version": 1, "mode": "local-technical", "collector_id": "fixture-collector",
                     "subject": asdict(subject), "files": _file_pins(contents)})
    expected = LocalEvidencePin(subject, "fixture-collector", sha256(manifest))
    return contents | {"manifest.json": manifest}, expected


def _review(expected, reviewer_id="fixture-reviewer", **change):
    entry = _raw({"version": 1, "method": "local-byte-review", "reviewer_id": reviewer_id,
                  "observed_at": "2026-11-24T20:00:00Z", "collector_id": expected.collector_id,
                  "subject": asdict(expected.subject), "manifest_sha256": expected.manifest_sha256} | change)
    return entry, LocalReviewPin(reviewer_id, sha256(entry))


class LocalEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.files, self.expected = _fixture()

    def assertReject(self, code, *, files=None, expected=None, **options):
        with self.assertRaisesRegex(CustodyError, "^" + code + "$"):
            verify_local_evidence(self.files if files is None else files, self.expected if expected is None else expected,
                                  **options)

    def test_separate_local_observations_keep_unverified_provenance(self):
        outcome = verify_local_evidence(self.files, self.expected)
        self.assertEqual((outcome.provenance, outcome.verdict, outcome.admission),
                         ("UNVERIFIED", "UNKNOWN", "NOT_ELIGIBLE"))
        self.assertEqual(outcome.review_status, "ABSENT")
        self.assertEqual((outcome.subject, outcome.manifest_sha256),
                         (self.expected.subject, self.expected.manifest_sha256))

    def test_matching_out_of_band_review_pin_never_admits(self):
        review, pin = _review(self.expected)
        outcome = verify_local_evidence(self.files, self.expected, review=review, review_pin=pin)
        self.assertEqual(outcome.review_status, "PIN_MATCHED")
        self.assertEqual(outcome.review_sha256, pin.review_sha256)
        self.assertEqual((outcome.provenance, outcome.verdict, outcome.admission),
                         ("UNVERIFIED", "UNKNOWN", "NOT_ELIGIBLE"))

    def test_collector_can_neither_supply_its_own_review_nor_embed_a_pin(self):
        review, pin = _review(self.expected, reviewer_id=self.expected.collector_id)
        self.assertReject("LOCAL_REVIEW_SAME_ACTOR", review=review, review_pin=pin)
        external, pin = _review(self.expected)
        self.assertReject("LOCAL_REVIEW_PIN_REQUIRED", review=external)
        self.assertReject("LOCAL_REVIEW_PIN_REQUIRED", review_pin=pin)
        self.assertReject("LOCAL_EVIDENCE_INVENTORY_INVALID", files=self.files | {"review.json": external})

    def test_mutated_or_rehashed_input_cannot_match_independent_pin(self):
        modified = self.files | {"offline.log": b"changed"}
        self.assertReject("LOCAL_EVIDENCE_FILE_PIN_MISMATCH", files=modified)
        manifest = json.loads(modified.pop("manifest.json"))
        manifest["files"] = _file_pins(modified)
        modified["manifest.json"] = _raw(manifest)
        self.assertReject("LOCAL_EVIDENCE_MANIFEST_PIN_MISMATCH", files=modified)

    def test_commit_tree_lock_archive_and_collector_are_exact(self):
        for field, forged in (("commit_sha", "c" * 40), ("tree_sha", "d" * 40),
                              ("lock_sha256", "e" * 64), ("artifact_sha256", "f" * 64)):
            with self.subTest(field=field):
                self.assertReject("LOCAL_EVIDENCE_SUBJECT_MISMATCH",
                                  expected=replace(self.expected, subject=replace(self.expected.subject, **{field: forged})))
        self.assertReject("LOCAL_EVIDENCE_SUBJECT_MISMATCH", expected=replace(self.expected, collector_id="wrong"))

    def test_review_is_bound_to_manifest_subject_and_reviewer(self):
        valid, pin = _review(self.expected)
        self.assertReject("LOCAL_REVIEW_PIN_MISMATCH", review=valid + b" ", review_pin=pin)
        other, pin = _review(self.expected, manifest_sha256="0" * 64)
        self.assertReject("LOCAL_REVIEW_SUBJECT_MISMATCH", review=other, review_pin=pin)
        wrong_subject = asdict(replace(self.expected.subject, tree_sha="f" * 40))
        other, pin = _review(self.expected, subject=wrong_subject)
        self.assertReject("LOCAL_REVIEW_SUBJECT_MISMATCH", review=other, review_pin=pin)
        self.assertReject("LOCAL_REVIEW_SUBJECT_MISMATCH", review=other,
                          review_pin=replace(pin, reviewer_id="different-reviewer"))
        late, pin = _review(self.expected, observed_at="no-utc-time")
        self.assertReject("LOCAL_REVIEW_CLOCK_INVALID", review=late, review_pin=pin)

    def test_keep_closed_local_contract_and_bounded_bytes(self):
        for altered in (self.files | {"offline.log": b""}, self.files | {"source.tar": "text"}):
            self.assertReject("LOCAL_EVIDENCE_INVENTORY_INVALID", files=altered)
        manifest = json.loads(self.files["manifest.json"])
        manifest["run_id"] = "123"
        raw = _raw(manifest)
        self.assertReject("LOCAL_EVIDENCE_DOCUMENT_INVALID", files=self.files | {"manifest.json": raw},
                          expected=replace(self.expected, manifest_sha256=sha256(raw)))
        raw = self.files["manifest.json"].replace(b'"version":1', b'"version":true')
        self.assertReject("LOCAL_EVIDENCE_DOCUMENT_INVALID", files=self.files | {"manifest.json": raw},
                          expected=replace(self.expected, manifest_sha256=sha256(raw)))

    def test_archive_digest_must_match_even_if_manifest_is_pinned(self):
        changed = self.files | {"source.tar": b"other archive"}
        manifest = json.loads(changed.pop("manifest.json"))
        manifest["files"] = _file_pins(changed)
        raw = _raw(manifest)
        self.assertReject("LOCAL_EVIDENCE_SUBJECT_MISMATCH", files=changed | {"manifest.json": raw},
                          expected=replace(self.expected, manifest_sha256=sha256(raw)))


class NativeLocalOriginTests(unittest.TestCase):
    def test_matched_local_receipt_never_satisfies_native_source_resolution(self):
        files, expected = _fixture()
        review, pin = _review(expected)
        receipt = verify_local_evidence(files, expected, review=review, review_pin=pin)
        self.assertEqual(receipt.review_status, "PIN_MATCHED")
        case = bound_fixture.BoundSourceTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        origin = EvidenceOrigin("unverified", "fixture/local-review", bound_fixture.T0, receipt.manifest_sha256)
        revision = replace(bound_fixture.C0, **asdict(receipt.subject))
        source = case.source("local-pin-matched", revision, origin=origin)
        for target in (revision, replace(revision, artifact_sha256="e" * 64)):
            with self.subTest(artifact=target.artifact_sha256):
                bundle, resolved = case.resolve(bound_fixture.T0, target)
                self.assertEqual(bundle.coverage_status, "UNKNOWN")
                self.assertEqual((resolved.status, resolved.selected_version_id, resolved.reasons),
                                 ("UNKNOWN", None, ("EVIDENCE_ORIGIN_UNVERIFIED",)))

        path = case.info.store_path
        before = sha256(path.read_bytes())
        child = """import json, os, sys
import relate
with relate.connect(sys.argv[1], read_only=True) as connection:
    origin = connection.execute(
        "MATCH (s:SourceVersion) WHERE s.source_version_id=$id "
        "RETURN s.origin AS origin, s.content_hash AS content_hash", {"id": sys.argv[2]}
    ).data()
    counts = {}
    for label in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution"):
        counts[label] = connection.execute(
            "MATCH (n:" + label + ") RETURN count(n) AS n"
        ).data()[0]["n"]
    print(json.dumps({"pid": os.getpid(), "source": origin, "ledger": counts}))
"""
        process = subprocess.run([sys.executable, "-I", "-B", "-c", child, str(path), source.source_version_id],
                                 check=True, capture_output=True, text=True, timeout=12)
        reopened = json.loads(process.stdout)
        self.assertNotEqual(reopened["pid"], os.getpid())
        self.assertEqual(reopened["source"], [{"origin": "unverified", "content_hash": source.content_hash}])
        self.assertEqual(reopened["ledger"], dict.fromkeys(("ExecutionKey", "ExecutionReceipt",
                                                           "SimulatedExecution"), 0))
        self.assertEqual(sha256(path.read_bytes()), before)


if __name__ == "__main__":
    unittest.main()
