"""Exercise C-02 using originals emitted by the producer from inert process output."""
from dataclasses import asdict, replace
from datetime import datetime
import json
import unittest

from proofgate_evidence.integrity import sha256
from proofgate_graph.pg35_authority import AdmissionError, AdmissionPin, Publication
from proofgate_graph.pg35_scan_audit import ScanPairPins, ScanVisitOriginals, ScanVisitReviewPin, scan_argv
from proofgate_graph.pg35_security_admission import (
    SecurityReviewOriginals, SecurityReviewPolicy, verify_security_admission,
)
from proofgate_graph.source_binding import EvidenceBinding, EvidenceOrigin
from test_pg35_manual_admission import canonical
from test_pg35_produce_security import DB, INVENTORY, SCANS, SECOND_END, capture_pair, observation
from test_pg35_scan_pair import DB_END, DB_SHA, DB_START, LOCK, SUBJECT as SCANNER_SUBJECT, VERSION


ISSUED = "2026-11-28T10:00:00Z"
PUBLISHED = "2026-11-28T10:01:00Z"
EXPIRES = "2026-11-29T10:00:00Z"
ARCHIVE = b"inert original archive fingerprint fixture"
SUBJECT = replace(SCANNER_SUBJECT, artifact_sha256=sha256(ARCHIVE))
REVIEW_ID = "fixture-security-opinion"
AUTHORITY = "fixture-security-authority"
GRANT = "fixture-security-authority-v1"
HIGH_FINDING = {"Severity": "HIGH", "VulnerabilityID": "fixture-vulnerability"}
EXCEPTION_END = "2026-11-28T18:00:00Z"
_VISIT_FILES = {
    "source_envelope": "trivy-source.json", "lock_envelope": "trivy-lock.json",
    "source_raw": "source.raw.json", "lock_raw": "lock.raw.json", "source_run": "source.run.json",
    "source_trace": "source.stderr.log", "source_inventory": "source.inventory.json",
    "source_visits": "source.visits.json",
}


def encoded(value):
    return canonical(value).encode()


def file_pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw)}


def change(document, **fields):
    return encoded(json.loads(document) | fields)


def capture(*, missing_visit, no_configuration, findings, configuration_findings=()):
    rows = [] if no_configuration else [
        SCANS["tracked_source"][0] | {"Misconfigurations": list(configuration_findings)},
    ]
    source = observation("tracked_source", rows)
    trace = source.stderr.splitlines(keepends=True)
    if no_configuration:
        trace = trace[:-2] + [b'2026-11-28T09:00:01Z\tINFO\tDetected config files\tnum=0\n']
    if missing_visit:
        trace = trace[1:]
    source = replace(source, stderr=b"".join(trace))
    lock = observation("lock_projection", [SCANS["lock_projection"][0] | {"Vulnerabilities": list(findings)}])
    return capture_pair(SUBJECT, INVENTORY, LOCK, 2, DB, source, lock)


def legacy_profile(originals):
    """Simulate a separately pinned historical envelope without --debug."""
    argv = list(scan_argv("tracked_source"))
    originals["trivy-source.json"] = change(originals["trivy-source.json"], command=argv)
    originals["source.run.json"] = change(originals["source.run.json"], argv=argv)
    originals["source.visits.json"] = change(originals["source.visits.json"],
                                             run_sha256=sha256(originals["source.run.json"]))


def incorrect_visits(originals):
    visits = json.loads(originals["source.visits.json"])
    complete, _ = capture(missing_visit=False, no_configuration=False, findings=())
    scanners = json.loads(complete["source.visits.json"])["scanners"]
    originals["source.visits.json"] = encoded(visits | {
        "scanners": scanners, "observations_sha256": sha256(encoded(scanners)),
    })


class SecurityAdmissionTests(unittest.TestCase):
    def prepare(self, *, missing_visit=False, no_configuration=False, false_summary=False, findings=(),
                legacy=False, stale_database=False, approved=True, record_kind="SECURITY_REVIEW",
                secret_match=False, configuration_findings=()):
        originals, self.capture_diagnostics = capture(
            missing_visit=missing_visit, no_configuration=no_configuration, findings=findings,
            configuration_findings=configuration_findings,
        )
        if secret_match:
            raw = json.loads(originals["source.raw.json"])
            raw["Results"].append({"Target": "settings.toml", "Class": "secret",
                                   "Secrets": [{"RuleID": "fictional-marker"}]})
            updated = encoded(raw)
            originals["source.raw.json"] = updated
            originals["trivy-source.json"] = change(originals["trivy-source.json"],
                                                     raw=updated.decode(), raw_sha256=sha256(updated))
            originals["source.visits.json"] = change(originals["source.visits.json"],
                                                     report_sha256=sha256(updated))
        if false_summary:
            incorrect_visits(originals)
        if legacy:
            legacy_profile(originals)
        if stale_database:
            for name in ("trivy-lock.json", "lock.run.json"):
                originals[name] = change(originals[name], finished_at=DB_END)
        review_raw = encoded({
            "schema": "proofgate.pg35.scan-visit-review.v1", "method": "local-byte-review",
            "scope": "source-invocation-and-lock-pair", "subject": asdict(SUBJECT),
            "reviewer_id": "fixture-byte-reviewer", "collector_id": "fixture-collector",
            "observed_at": SECOND_END, "files": {
                field: file_pin(originals[name]) for field, name in _VISIT_FILES.items()
            },
        })
        source, lock = (originals[name] for name in ("trivy-source.json", "trivy-lock.json"))
        self.policy = SecurityReviewPolicy(
            workspace_id="a" * 32, session_id="fixture-session", scope_id="OPERACIONES",
            authority_id=AUTHORITY, authority_version_id=GRANT, valid_from=DB_START, valid_to=EXPIRES,
            scan_pins=ScanPairPins(SUBJECT, sha256(source), sha256(lock), VERSION,
                                   DB_SHA, DB_START, DB_END, len(INVENTORY)),
            visit_review_pin=ScanVisitReviewPin("fixture-byte-reviewer", "fixture-collector", sha256(review_raw)),
            scanner_sha256=json.loads(originals["source.run.json"])["binary_sha256"],
            configuration_paths=("settings.toml",),
        )
        lock_run, lock_trace = (originals[name] for name in ("lock.run.json", "lock.stderr.log"))
        self.originals = SecurityReviewOriginals(
            source, lock, LOCK, ScanVisitOriginals(
                review_raw, originals["source.run.json"], originals["source.stderr.log"],
                originals["source.inventory.json"], originals["source.visits.json"],
            ), lock_run, lock_trace, ARCHIVE,
        )
        origin = EvidenceOrigin("trivy", "fixture/scan", SECOND_END, sha256(review_raw))
        raw = canonical({
            "revision": asdict(SUBJECT), "origin": asdict(origin), "payload": {
                "review_id": REVIEW_ID, "target": SUBJECT.target, "approved_target": SUBJECT.target,
                "commit": SUBJECT.commit_sha, "artifact_digest": SUBJECT.artifact_sha256,
                "config_revision": SUBJECT.config_revision, "environment": SUBJECT.environment,
                "approved": approved, "valid_from": ISSUED, "valid_to": EXPIRES,
            },
        })
        self.binding = EvidenceBinding(self.policy.workspace_id, self.policy.session_id, self.policy.scope_id,
                                       SUBJECT, origin, sha256(raw.encode()))
        self.record = {"workspace_id": self.binding.workspace_id, "session_id": self.binding.session_id,
                       "scope_id": self.binding.scope_id, "source_id": "fixture-security",
                       "source_version_id": "fixture-security-v1", "kind": record_kind,
                       "raw_content": raw, "content_hash": self.binding.evidence_sha256,
                       "valid_from": ISSUED, "valid_to": EXPIRES, "origin": "trivy", "supersedes": None}
        self.publication = Publication("fixture-publication", "fixture-publisher", "fixture-publisher-v1",
                                       PUBLISHED, PUBLISHED, 8)
        self.claim = {"version": 1, "authority_id": AUTHORITY, "attestation_id": REVIEW_ID,
                      "issued_at": ISSUED, "publisher": {"actor_id": self.publication.actor_id,
                                                        "authority_version_id": self.publication.authority_version_id},
                      "source": {key: self.record[key] for key in ("source_id", "source_version_id", "kind",
                                                                  "content_hash", "valid_from", "valid_to", "supersedes")},
                      "binding": asdict(self.binding),
                      "review": {"authority_version_id": GRANT, "decision": "APPROVED" if approved else "REJECTED",
                                 "valid_from": ISSUED, "valid_to": EXPIRES,
                                 "visit_review_sha256": sha256(review_raw), "lock_run_sha256": sha256(lock_run),
                                 "lock_trace_sha256": sha256(lock_trace)}}

    def verify(self, **changes):
        claim = canonical(self.claim)
        return verify_security_admission(claim, **({
            "pins": (AdmissionPin(AUTHORITY, REVIEW_ID, sha256(claim.encode())),), "binding": self.binding,
            "record": self.record, "publication": self.publication, "at": datetime.fromisoformat(PUBLISHED),
            "cutoff": 8, "policy": self.policy, "originals": self.originals,
        } | changes))

    def test_exact_review_admits_only_its_decision_and_subject(self):
        for approved, outcome in ((True, "APPROVED"), (False, "REJECTED")):
            with self.subTest(outcome=outcome):
                self.prepare(approved=approved)
                actual = self.verify()
                self.assertEqual((actual.result, actual.source_version_id, actual.event_id),
                                 (outcome, self.record["source_version_id"], self.publication.event_id))

    def test_technical_review_and_no_findings_confer_no_security_approval(self):
        self.prepare()
        for changes in ({"pins": ()}, {"policy": None}, {"originals": None}):
            with self.subTest(field=next(iter(changes))), self.assertRaises(AdmissionError):
                self.verify(**changes)

    def test_cross_scope_authority_cut_and_expiry_are_rejected(self):
        self.prepare()
        for changes in (
            {"policy": replace(self.policy, scope_id="SERVICIOS")},
            {"policy": replace(self.policy, authority_version_id="other-grant")},
            {"policy": replace(self.policy, valid_to=PUBLISHED)},
            {"policy": replace(self.policy, configuration_paths=("other.tf",))},
            {"cutoff": 7}, {"at": datetime.fromisoformat(EXPIRES)},
        ):
            with self.subTest(changes=changes), self.assertRaises(AdmissionError):
                self.verify(**changes)

    def test_database_expiry_or_crossed_original_abstains(self):
        self.prepare(stale_database=True)
        with self.assertRaisesRegex(AdmissionError, "PG35_SCAN_DB_WINDOW_UNPROVEN"):
            self.verify()
        self.prepare()
        with self.assertRaises(AdmissionError):
            self.verify(originals=replace(self.originals, lock_report=change(self.originals.lock_report,
                                                                            diagnostics=["different run"])))
        with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_ORIGINALS_UNPROVEN"):
            self.verify(originals=replace(self.originals, source_archive=b"different archive"))

    def test_database_window_is_distinct_from_review_validity(self):
        self.prepare()
        self.assertEqual(self.verify(at=datetime.fromisoformat(DB_END)).result, "APPROVED")

    def test_partial_visits_and_high_findings_cannot_be_approved(self):
        for options, reason in (
            ({"missing_visit": True}, "PG35_SECURITY_SOURCE_COVERAGE_UNPROVEN"),
            ({"missing_visit": True, "false_summary": True}, "PG35_SECURITY_SOURCE_COVERAGE_UNPROVEN"),
            ({"findings": ({"Severity": "HIGH"},)}, "PG35_SECURITY_FINDINGS_UNRESOLVED"),
        ):
            with self.subTest(reason=reason):
                self.prepare(**options)
                with self.assertRaisesRegex(AdmissionError, reason):
                    self.verify()
        self.prepare(findings=({"Severity": "HIGH"},), approved=False)
        self.assertEqual(self.verify().result, "REJECTED")

    def test_test_report_is_never_security_review(self):
        self.prepare(record_kind="TEST_REPORT")
        with self.assertRaisesRegex(AdmissionError, "PG35_SOURCE_KIND_UNSUPPORTED"):
            self.verify()

    def test_documentary_profile_cannot_admit_security_coverage(self):
        self.prepare(legacy=True)
        with self.assertRaisesRegex(AdmissionError, "PG35_SCAN_COMMAND_MISMATCH"):
            self.verify()

    def test_no_native_configuration_targets_keeps_coverage_unproven(self):
        self.prepare(no_configuration=True)
        self.assertIn("TRIVY_SOURCE_CONFIG_VISITS_UNPROVEN", self.capture_diagnostics)
        with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_SOURCE_COVERAGE_UNPROVEN"):
            self.verify()


    def allow_high(self, **changes):
        finding = {"scan_scope": "lock_projection", "raw_sha256": json.loads(self.originals.lock_report)["raw_sha256"],
                   "target": "requirements.txt", "result_index": 0, "finding_kind": "Vulnerabilities",
                   "finding_index": 0, "native_id": HIGH_FINDING["VulnerabilityID"]}
        exception = {"exception_id": "fixture-high-1", "finding": finding,
                     "justification": "Fictional documented rationale", "valid_from": ISSUED,
                     "valid_to": EXCEPTION_END}
        self.claim["version"] = 2
        self.claim["review"]["exceptions"] = [exception | changes]
        return finding

    def test_versioned_high_exception_is_exact_and_expires_exclusively(self):
        self.prepare(findings=(HIGH_FINDING,))
        self.allow_high()
        self.assertEqual(self.verify().result, "APPROVED")
        with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_FINDINGS_UNRESOLVED"):
            self.verify(at=datetime.fromisoformat(EXCEPTION_END))

    def test_exception_cannot_borrow_authority_subject_or_finding(self):
        for field, value in (
            ("native_id", "other-finding"), ("finding_index", 1), ("target", "other.txt"),
            ("raw_sha256", "f" * 64), ("scan_scope", "tracked_source"),
        ):
            with self.subTest(field=field), self.assertRaises(AdmissionError):
                self.prepare(findings=(HIGH_FINDING,))
                finding = self.allow_high()
                self.allow_high(finding=finding | {field: value})
                self.verify()
        self.prepare(findings=(HIGH_FINDING,))
        self.allow_high()
        for changes in (
            {"authority_version_id": "foreign-grant"},
            {"scope_id": "SERVICIOS"},
            {"scan_pins": replace(self.policy.scan_pins,
                                  subject=replace(SUBJECT, artifact_sha256="f" * 64))},
        ):
            with self.subTest(changes=changes), self.assertRaises(AdmissionError):
                self.verify(policy=replace(self.policy, **changes))
        with self.assertRaises(AdmissionError):
            self.verify(pins=())

    def test_revocation_requires_effective_time_and_known_sequence(self):
        from proofgate_graph.pg35_security_admission import SecurityExceptionRevocation

        self.prepare(findings=(HIGH_FINDING,))
        self.allow_high()
        notice = SecurityExceptionRevocation(REVIEW_ID, "fixture-high-1", PUBLISHED, 9)
        policy = replace(self.policy, exception_revocations=(notice,))
        self.assertEqual(self.verify(policy=policy, cutoff=8).result, "APPROVED")
        deferred = replace(notice, effective_at=EXCEPTION_END, recorded_sequence=8)
        self.assertEqual(self.verify(policy=replace(policy, exception_revocations=(deferred,))).result, "APPROVED")
        with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_FINDINGS_UNRESOLVED"):
            self.verify(policy=policy, cutoff=9)
        with self.assertRaises(AdmissionError):
            self.verify(policy=replace(policy, exception_revocations=(notice, notice)), cutoff=9)

    def test_high_exceptions_do_not_cover_critical_unknown_or_secrets(self):
        for findings, secret_match in (
            ((HIGH_FINDING, {"Severity": "CRITICAL", "VulnerabilityID": "other"}), False),
            ((HIGH_FINDING, {"Severity": "UNKNOWN", "VulnerabilityID": "other"}), False),
            ((HIGH_FINDING, HIGH_FINDING | {"VulnerabilityID": "additional-high"}), False),
            ((HIGH_FINDING,), True),
        ):
            with self.subTest(findings=findings, secret_match=secret_match):
                self.prepare(findings=findings, secret_match=secret_match)
                self.allow_high()
                with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_FINDINGS_UNRESOLVED"):
                    self.verify()

    def test_exception_version_and_duplicate_controls_remain_fail_closed(self):
        self.prepare(findings=(HIGH_FINDING,))
        self.allow_high()
        exceptions = self.claim["review"]["exceptions"]
        self.claim["review"]["exceptions"] = exceptions * 2
        with self.assertRaises(AdmissionError):
            self.verify()
        self.claim["review"]["exceptions"] = exceptions
        self.claim["version"] = 1
        with self.assertRaises(AdmissionError):
            self.verify()
        self.claim["version"] = 2
        self.claim["review"]["exceptions"] = []
        with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_FINDINGS_UNRESOLVED"):
            self.verify()


    def test_configuration_high_is_bound_to_the_source_report_and_native_id(self):
        for identity in ("fixture-config-finding", None):
            with self.subTest(identity=identity):
                config_finding = {"Severity": "HIGH"} if identity is None else {"Severity": "HIGH", "AVDID": identity}
                self.prepare(configuration_findings=(config_finding,))
                reference = {
                    "scan_scope": "tracked_source", "raw_sha256": json.loads(self.originals.source_report)["raw_sha256"],
                    "target": "settings.toml", "result_index": 0, "finding_kind": "Misconfigurations",
                    "finding_index": 0, "native_id": identity,
                }
                self.allow_high(finding=reference)
                self.assertEqual(self.verify().result, "APPROVED")
                self.allow_high(finding=reference | {"native_id": "other"})
                with self.assertRaisesRegex(AdmissionError, "PG35_SECURITY_EXCEPTION_INVALID"):
                    self.verify()
