"""Verify the product's private document reader on inert local inputs."""

from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from proofgate_evidence import v2_acceptance_documents as documents
from proofgate_evidence.integrity import EvidenceError
from proofgate_evidence.v2_acceptance import AcceptanceResult, AcceptanceStatus, EvidenceKind, EvidenceReference


_CANDIDATE = "1" * 40
_LOCK = "f062c7880026d8e21036110cfd3f3b6115bd64b5f3bac2ccfab160f633e24484"
_OTHER_LOCK = "2" * 64
_FIXTURE_PIN = "a" * 64
_ORACLE_PIN = "b" * 64
_MISSING = object()
_ARGV = ("__never_invoked_fictional_command__", "--mode", "", "neutral")


def _sha(raw):
    return sha256(raw).hexdigest()


def _matrix(*overrides):
    indexed = {row.at_id: row for row in overrides}
    return tuple(indexed.get(at_id, AcceptanceResult(
        at_id, _CANDIDATE, AcceptanceStatus.NOT_RUN, "Future acceptance", reason="TEST_FIXTURE_ONLY",
    )) for at_id in (f"AT{number:02}" for number in range(1, 51)))


def _custody(at_id="AT01", local_case="fixture-case"):
    # Fixed independently of the synthetic row and manifest generated below.
    return documents.AcceptanceCasePins(at_id, local_case, _FIXTURE_PIN, _ORACLE_PIN)


class AcceptanceDocumentLockTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="pg21-lock-")))
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.opened = []
        read_leaf = documents._read_leaf

        def observe(directory, name, **kwargs):
            self.opened.append(name)
            return read_leaf(directory, name, **kwargs)

        self.enterContext(patch.object(documents, "_read_leaf", side_effect=observe))

    def write(self, relative_path, raw):
        path = self.root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        return _sha(raw)

    def run_fixture(self, at_id="AT01", run_id="fictional-run", declared_lock=_LOCK, *, observed=None, commands=None,
                    fixture_sha256=_FIXTURE_PIN, oracle_sha256=_ORACLE_PIN):
        output_path = f"{run_id}/observation.txt"
        raw = b"Inert fixture bytes, no acceptance test run.\n"
        output_pin = self.write(output_path, raw)
        output_ref = EvidenceReference(output_path, output_pin, _CANDIDATE, EvidenceKind.CANDIDATE_RUN, run_id)
        row = AcceptanceResult(
            at_id, _CANDIDATE, AcceptanceStatus.BLOCKED, "Future acceptance", run_id=run_id,
            evidence_refs=(output_ref,), reason="TEST_FIXTURE_ONLY",
        )
        data = {
            "result_sha": _CANDIDATE, "run_id": run_id,
            "artifacts": [{"relative_path": output_path, "sha256": output_pin, "bytes": len(raw)}],
            "at_results": [{"id": at_id, "status": row.status.value, "protocol_complete": False,
                            "expected": row.expected, "evidence_refs": [output_path]}],
        }
        if observed is not None:
            status, exit_code = observed
            row = replace(row, status=status, reason=None, local_case="fixture-case",
                          observed="Synthetic row for document binding tests", fixture_sha256=fixture_sha256,
                          oracle_sha256=oracle_sha256, argv=_ARGV, exit_code=exit_code, protocol_complete=True)
            data["at_results"][0].update({
                key: getattr(row, key) for key in ("local_case", "observed", "fixture_sha256",
                                                  "oracle_sha256", "exit_code", "protocol_complete")
            })
            data["at_results"][0]["status"] = status.value
        if commands is not None:
            data["commands"] = commands(output_path)
        if declared_lock is not _MISSING:
            data["dependency_lock_hash"] = declared_lock
        path = f"{run_id}/manifest.json"
        manifest_pin = self.write(path, json.dumps(data, sort_keys=True).encode())
        return row, documents.AcceptanceManifestReference(run_id, path, manifest_pin)

    def check(self, results, manifests=(), pin=_LOCK, *, case_pins=(), **options):
        return documents.check_acceptance_documents(
            _CANDIDATE, results, candidate_lock_sha256=pin, evidence_root_fd=self.fd, manifests=manifests,
            case_pins=case_pins, **options,
        )

    def assert_redacted_failure(self, code, results, manifests=(), pin=_LOCK, *, case_pins=()):
        with self.assertRaises(EvidenceError) as error:
            self.check(results, manifests, pin, case_pins=case_pins)
        self.assertEqual(error.exception.code, code)
        self.assertEqual(str(error.exception), code)

    def test_matching_lock_keeps_exact_references_and_original_row(self):
        row, manifest = self.run_fixture()
        rows = _matrix(row)
        checked = self.check(rows, (manifest,))
        self.assertEqual(checked.candidate_sha, _CANDIDATE)
        self.assertEqual(checked.candidate_lock_sha256, _LOCK)
        self.assertEqual(checked.manifest_refs, (manifest,))
        self.assertEqual(checked.case_paths[0], ("AT01", (row.evidence_refs[0].relative_path,)))
        self.assertEqual(self.opened, ["manifest.json", "observation.txt"])
        self.assertIs(rows[0], row)
        self.assertIs(rows[0].status, AcceptanceStatus.BLOCKED)

    def test_lock_mismatch_stops_all_runs_before_opening_artifacts(self):
        first, valid = self.run_fixture(run_id="fictional-one")
        second, invalid = self.run_fixture(at_id="AT02", run_id="fictional-two", declared_lock=_OTHER_LOCK)
        self.assert_redacted_failure("ACCEPTANCE_MANIFEST_LOCK_MISMATCH", _matrix(first, second), (valid, invalid))
        self.assertEqual(self.opened, ["manifest.json", "manifest.json"])

    def test_missing_and_malformed_manifest_lock_have_distinct_causes(self):
        for value, code in (
            (_MISSING, "ACCEPTANCE_MANIFEST_LOCK_MISSING"),
            (None, "ACCEPTANCE_MANIFEST_LOCK_MISSING"),
            (42, "INVALID_ACCEPTANCE_MANIFEST_LOCK"),
            ("invalid-fixture-value", "INVALID_ACCEPTANCE_MANIFEST_LOCK"),
            (_LOCK.upper(), "INVALID_ACCEPTANCE_MANIFEST_LOCK"),
        ):
            with self.subTest(value=value):
                row, manifest = self.run_fixture(declared_lock=value)
                self.opened.clear()
                self.assert_redacted_failure(code, _matrix(row), (manifest,))
                self.assertEqual(self.opened, ["manifest.json"])

    def test_missing_or_invalid_candidate_pin_has_no_reads(self):
        row, manifest = self.run_fixture()
        for pin in (None, 123, "", _LOCK.upper()):
            with self.subTest(pin=pin):
                self.assert_redacted_failure("INVALID_ACCEPTANCE_CANDIDATE_LOCK", _matrix(row), (manifest,), pin)
        with self.assertRaises(TypeError):
            documents.check_acceptance_documents(_CANDIDATE, _matrix(), evidence_root_fd=self.fd)
        self.assertEqual(self.opened, [])

    def test_pending_matrix_and_historical_references_do_not_require_run_manifests(self):
        history = EvidenceReference(
            "past.txt", self.write("past.txt", b"Historical fixture context.\n"), "3" * 40, EvidenceKind.HISTORICAL,
        )
        rows = _matrix()
        rows = (replace(rows[0], evidence_refs=(history,)), *rows[1:])
        checked = self.check(rows, case_pins=(_custody(),))
        self.assertEqual(checked.case_pins, ())
        self.assertEqual(checked.manifest_refs, ())
        self.assertEqual(checked.case_paths[:2], (("AT01", ("past.txt",)), ("AT02", ())))
        self.assertEqual(self.opened, ["past.txt"])
        self.assertTrue(all(row.status is AcceptanceStatus.NOT_RUN for row in rows))

    def test_observed_case_without_independent_case_pins_stops_before_any_read(self):
        row, manifest = self.run_fixture(observed=(AcceptanceStatus.PASS, 0), commands=lambda output: [
            {"argv": list(_ARGV), "exit_code": 0, "output_ref": output},
        ])
        rows = _matrix(row)
        self.assert_redacted_failure("ACCEPTANCE_CASE_PINS_MISSING", rows, (manifest,))
        self.assertEqual(self.opened, [])
        self.assertIs(rows[0], row)
        self.assertIs(row.status, AcceptanceStatus.PASS)

    def test_matching_run_documents_cannot_substitute_own_fixture_or_oracle_pins(self):
        for field in ("fixture_sha256", "oracle_sha256"):
            with self.subTest(field=field):
                row, manifest = self.run_fixture(observed=(AcceptanceStatus.PASS, 0), commands=lambda output: [
                    {"argv": list(_ARGV), "exit_code": 0, "output_ref": output},
                ], **{field: "0" * 64})
                self.opened.clear()
                self.assert_redacted_failure("ACCEPTANCE_CASE_PINS_MISMATCH", _matrix(row), (manifest,),
                                             case_pins=(_custody(),))
                self.assertEqual(self.opened, [])

    def test_case_pin_identity_is_exact_and_duplicate_or_malformed_pins_fail(self):
        row, manifest = self.run_fixture(observed=(AcceptanceStatus.FAIL, 7), commands=lambda output: [
            {"argv": list(_ARGV), "exit_code": 7, "output_ref": output},
        ])
        pin = _custody()
        for pins, code in (
            ((_custody("AT02"),), "ACCEPTANCE_CASE_PINS_MISSING"),
            ((_custody(local_case="other-case"),), "ACCEPTANCE_CASE_PINS_MISSING"),
            ((pin, pin), "DUPLICATE_ACCEPTANCE_CASE_PINS"),
            ((replace(pin, fixture_sha256=_FIXTURE_PIN.upper()),), "INVALID_ACCEPTANCE_CASE_PINS"),
            ((replace(pin, oracle_sha256=None),), "INVALID_ACCEPTANCE_CASE_PINS"),
        ):
            with self.subTest(code=code):
                self.assert_redacted_failure(code, _matrix(row), (manifest,), case_pins=pins)
                self.assertEqual(self.opened, [])

    def test_discordant_pin_in_second_run_precedes_all_document_reads(self):
        def entry(status, exit_code, at_id, run_id, **options):
            return self.run_fixture(at_id=at_id, run_id=run_id, observed=(status, exit_code),
                                    commands=lambda output: [
                                        {"argv": list(_ARGV), "exit_code": exit_code, "output_ref": output},
                                    ], **options)

        first, first_manifest = entry(AcceptanceStatus.PASS, 0, "AT01", "fictional-one")
        second, second_manifest = entry(AcceptanceStatus.FAIL, 7, "AT02", "fictional-two", oracle_sha256="0" * 64)
        self.assert_redacted_failure("ACCEPTANCE_CASE_PINS_MISMATCH", _matrix(first, second),
                                     (first_manifest, second_manifest), case_pins=(_custody(), _custody("AT02")))
        self.assertEqual(self.opened, [])

    def test_manifest_still_needs_to_match_the_independently_bound_result(self):
        row, manifest = self.run_fixture(observed=(AcceptanceStatus.FAIL, 7), commands=lambda output: [
            {"argv": list(_ARGV), "exit_code": 7, "output_ref": output},
        ])
        path = manifest.relative_path
        content = json.loads((self.root / path).read_bytes())
        content["at_results"][0]["oracle_sha256"] = "0" * 64
        changed = replace(manifest, sha256=self.write(path, json.dumps(content, sort_keys=True).encode()))
        self.assert_redacted_failure("ACCEPTANCE_MANIFEST_CASE_MISMATCH", _matrix(row), (changed,),
                                     case_pins=(_custody(),))
        self.assertEqual(self.opened, ["manifest.json"])

    def defect_fixture(self, defect_id, manifest_defect_id):
        row, ref = self.run_fixture(observed=(AcceptanceStatus.FAIL, 7), commands=lambda output: [
            {"argv": list(_ARGV), "exit_code": 7, "output_ref": output},
        ])
        row = replace(row, defect_id=defect_id)
        data = json.loads((self.root / ref.relative_path).read_bytes())
        if manifest_defect_id is not _MISSING:
            data["at_results"][0]["defect_id"] = manifest_defect_id
        return row, ref, data

    def test_defect_binding_preserves_exact_id_and_historical_absence(self):
        for row_id, manifest_id in (("DEF-17", "DEF-17"), (None, _MISSING), (None, None)):
            with self.subTest(row_id=row_id, manifest_id=manifest_id):
                row, ref, data = self.defect_fixture(row_id, manifest_id)
                ref = replace(ref, sha256=self.write(ref.relative_path, json.dumps(data).encode()))
                self.opened.clear()
                rows = _matrix(row)
                checked = self.check(rows, (ref,), case_pins=(_custody(),))
                self.assertEqual(checked.manifest_refs, (ref,))
                self.assertEqual(checked.case_paths[0], ("AT01", ("fictional-run/observation.txt",)))
                self.assertEqual(self.opened, ["manifest.json", "observation.txt"])
                self.assertIs(rows[0], row)
                self.assertIs(row.status, AcceptanceStatus.FAIL)
                self.assertEqual(row.defect_id, row_id)

    def test_defect_disagreement_stops_at_manifest(self):
        for row_id, manifest_id in (
            ("DEF-17", "DEF-18"), ("DEF-17", "def-17"), ("DEF-17", _MISSING),
            ("DEF-17", None), (None, "DEF-17"),
        ):
            with self.subTest(row_id=row_id, manifest_id=manifest_id):
                row, ref, data = self.defect_fixture(row_id, manifest_id)
                ref = replace(ref, sha256=self.write(ref.relative_path, json.dumps(data).encode()))
                self.opened.clear()
                self.assert_redacted_failure("ACCEPTANCE_MANIFEST_CASE_MISMATCH", _matrix(row), (ref,),
                                             case_pins=(_custody(),))
                self.assertEqual(self.opened, ["manifest.json"])

    def test_malformed_defect_binding_never_verifies_even_if_equal(self):
        for defect_id in (False, 17, "", "  "):
            with self.subTest(defect_id=defect_id):
                row, ref, data = self.defect_fixture(defect_id, defect_id)
                ref = replace(ref, sha256=self.write(ref.relative_path, json.dumps(data).encode()))
                self.opened.clear()
                self.assert_redacted_failure("INVALID_ACCEPTANCE_RESULT", _matrix(row), (ref,),
                                             case_pins=(_custody(),))
                self.assertEqual(self.opened, [])

    def test_duplicate_defect_key_or_case_is_ambiguous(self):
        row, ref, data = self.defect_fixture("DEF-17", "DEF-17")
        duplicate_key = json.dumps(data).replace(
            '"defect_id": "DEF-17"', '"defect_id": "DEF-17", "defect_id": "DEF-17"',
        )
        data["at_results"].append(data["at_results"][0])
        for raw in (duplicate_key, json.dumps(data)):
            with self.subTest(raw=raw):
                self.opened.clear()
                duplicate = replace(ref, sha256=self.write(ref.relative_path, raw.encode()))
                self.assert_redacted_failure("INVALID_ACCEPTANCE_MANIFEST", _matrix(row), (duplicate,),
                                             case_pins=(_custody(),))
                self.assertEqual(self.opened, ["manifest.json"])

    def defect_register(self, body):
        raw = ("candidate_sha,dependency_lock_hash,defect_id,status,severity,notes\n" + body).encode()
        path = "authorized-fixture/defect-log.csv"
        return documents.AcceptanceDefectLogReference(path, self.write(path, raw))

    def test_defect_register_confirms_exact_id_state_and_severity(self):
        row, ref, data = self.defect_fixture("DEF-17", "DEF-17")
        ref = replace(ref, sha256=self.write(ref.relative_path, json.dumps(data).encode()))
        reference = self.defect_register(
            f'{_CANDIDATE},{_LOCK},DEF-17,OPEN,CRITICAL,"Inert fixture, no gate decision"\n'
            f'{_CANDIDATE},{_LOCK},DEF-23,CLOSED,LOW,Unlinked documentary record\n'
        )
        claim = documents.AcceptanceDefect("DEF-17", "OPEN", "CRITICAL")
        checked = self.check(_matrix(row), (ref,), case_pins=(_custody(),),
                             defect_log=reference, defect_claims=(claim,))
        self.assertEqual(checked.defect_log.reference, reference)
        self.assertEqual(checked.defect_log.entries, (claim, documents.AcceptanceDefect("DEF-23", "CLOSED", "LOW")))
        self.assertEqual(self.opened, ["manifest.json", "defect-log.csv", "observation.txt"])
        self.assertIs(row.status, AcceptanceStatus.FAIL)

    def test_defect_register_missing_is_unproven_and_claims_require_it(self):
        checked = self.check(_matrix())
        self.assertIsNone(checked.defect_log)
        with self.assertRaisesRegex(EvidenceError, "^ACCEPTANCE_DEFECT_LOG_MISSING$"):
            self.check(_matrix(), defect_claims=(documents.AcceptanceDefect("DEF-17", "OPEN", "CRITICAL"),))
        self.assertEqual(self.opened, [])

    def test_defect_register_rejects_wrong_subject_or_incomplete_or_duplicate_rows(self):
        row = f'{_CANDIDATE},{_LOCK},DEF-17,OPEN,CRITICAL,Fixture\n'
        for body, error in (
            (row.replace(_CANDIDATE, "9" * 40), "ACCEPTANCE_DEFECT_LOG_CANDIDATE_MISMATCH"),
            (row.replace(_LOCK, _OTHER_LOCK), "ACCEPTANCE_DEFECT_LOG_LOCK_MISMATCH"),
            (row.replace("OPEN", ""), "INVALID_ACCEPTANCE_DEFECT_LOG"),
            (row.replace("CRITICAL", ""), "INVALID_ACCEPTANCE_DEFECT_LOG"),
            (row + row, "DUPLICATE_ACCEPTANCE_DEFECT"),
            ("", "ACCEPTANCE_DEFECT_LOG_SUBJECT_MISSING"),
        ):
            with self.subTest(error=error):
                with self.assertRaisesRegex(EvidenceError, f"^{error}$"):
                    self.check(_matrix(), defect_log=self.defect_register(body))

    def test_defect_register_rejects_missing_id_and_conflicting_state_or_severity(self):
        row, ref, data = self.defect_fixture("DEF-17", "DEF-17")
        ref = replace(ref, sha256=self.write(ref.relative_path, json.dumps(data).encode()))
        for defect_id, status, severity, error in (
            ("DEF-23", "OPEN", "CRITICAL", "ACCEPTANCE_DEFECT_MISSING"),
            ("DEF-17", "CLOSED", "CRITICAL", "ACCEPTANCE_DEFECT_STATE_MISMATCH"),
            ("DEF-17", "OPEN", "LOW", "ACCEPTANCE_DEFECT_STATE_MISMATCH"),
        ):
            with self.subTest(error=error, status=status, severity=severity):
                reference = self.defect_register(f'{_CANDIDATE},{_LOCK},{defect_id},{status},{severity},Fixture\n')
                self.opened.clear()
                with self.assertRaisesRegex(EvidenceError, f"^{error}$"):
                    self.check(_matrix(row), (ref,), case_pins=(_custody(),), defect_log=reference,
                               defect_claims=(documents.AcceptanceDefect("DEF-17", "OPEN", "CRITICAL"),))
                self.assertEqual(self.opened, ["manifest.json", "defect-log.csv"])

    def test_defect_register_requires_all_case_defect_ids_even_without_claims(self):
        row, ref, data = self.defect_fixture("DEF-17", "DEF-17")
        ref = replace(ref, sha256=self.write(ref.relative_path, json.dumps(data).encode()))
        reference = self.defect_register(f'{_CANDIDATE},{_LOCK},DEF-23,OPEN,CRITICAL,Fixture\n')
        with self.assertRaisesRegex(EvidenceError, "^ACCEPTANCE_DEFECT_MISSING$"):
            self.check(_matrix(row), (ref,), case_pins=(_custody(),), defect_log=reference)
        self.assertEqual(self.opened, ["manifest.json", "defect-log.csv"])

    def test_defect_register_reference_cannot_authorize_a_missing_file(self):
        (self.root / "authorized-fixture").mkdir()
        reference = documents.AcceptanceDefectLogReference("authorized-fixture/defect-log.csv", "f" * 64)
        with self.assertRaisesRegex(EvidenceError, r"^ACCEPTANCE_DOCUMENT_MISSING$"):
            self.check(_matrix(), defect_log=reference)
        self.assertEqual(self.opened, ["defect-log.csv"])

    def test_defect_register_cannot_replace_the_pinned_bytes(self):
        reference = self.defect_register(f'{_CANDIDATE},{_LOCK},DEF-17,OPEN,CRITICAL,Fixture\n')
        self.defect_register(f'{_CANDIDATE},{_LOCK},DEF-17,CLOSED,CRITICAL,Fixture\n')
        with self.assertRaisesRegex(EvidenceError, "^ACCEPTANCE_DOCUMENT_HASH_MISMATCH$"):
            self.check(_matrix(), defect_log=reference)
        self.assertEqual(self.opened, ["defect-log.csv"])

    def test_observed_case_matches_exact_argv_exit_and_primary_output(self):
        for status, exit_code in ((AcceptanceStatus.PASS, 0), (AcceptanceStatus.FAIL, 7)):
            with self.subTest(status=status):
                row, manifest = self.run_fixture(observed=(status, exit_code), commands=lambda output: [
                    {"argv": None, "exit_code": None, "output_ref": None, "reason": "fixture support only"},
                    {"argv": list(_ARGV), "exit_code": exit_code, "output_ref": output, "elapsed_ms": 2.5},
                ])
                self.opened.clear()
                pins = (_custody(),)
                checked = self.check(_matrix(row), (manifest,), case_pins=pins)
                self.assertEqual(checked.case_pins, pins)
                self.assertEqual(checked.case_paths[0], (row.at_id, (row.evidence_refs[0].relative_path,)))
                self.assertEqual(checked.manifest_refs, (manifest,))
                self.assertEqual(self.opened, ["manifest.json", "observation.txt"])

    def test_observed_case_requires_matching_command_data_before_artifact_reads(self):
        for commands, code in (
            (None, "ACCEPTANCE_MANIFEST_COMMAND_MISSING"),
            (lambda output: [], "ACCEPTANCE_MANIFEST_COMMAND_MISSING"),
            (lambda output: [{"argv": list(_ARGV), "exit_code": 0, "output_ref": None}],
             "ACCEPTANCE_MANIFEST_COMMAND_MISSING"),
            (lambda output: [{"argv": list(_ARGV), "exit_code": False, "output_ref": output}],
             "INVALID_ACCEPTANCE_MANIFEST_COMMAND"),
            (lambda output: [{"argv": list(_ARGV), "exit_code": 0, "output_ref": "context/observation.txt"}],
             "ACCEPTANCE_MANIFEST_COMMAND_MISMATCH"),
            (lambda output: [{"argv": list(_ARGV), "exit_code": 2, "output_ref": output}],
             "ACCEPTANCE_MANIFEST_COMMAND_MISMATCH"),
            (lambda output: [{"argv": [_ARGV[0], _ARGV[1], _ARGV[3], _ARGV[2]], "exit_code": 0, "output_ref": output}],
             "ACCEPTANCE_MANIFEST_COMMAND_MISMATCH"),
        ):
            with self.subTest(code=code):
                row, manifest = self.run_fixture(observed=(AcceptanceStatus.PASS, 0), commands=commands)
                self.opened.clear()
                self.assert_redacted_failure(code, _matrix(row), (manifest,), case_pins=(_custody(),))
                self.assertEqual(self.opened, ["manifest.json"])

    def test_two_command_records_for_same_output_are_ambiguous(self):
        for other_argv in (_ARGV, (_ARGV[0], "--other-neutral-mode")):
            with self.subTest(same=other_argv == _ARGV):
                row, manifest = self.run_fixture(observed=(AcceptanceStatus.PASS, 0), commands=lambda output: [
                    {"argv": list(_ARGV), "exit_code": 0, "output_ref": output},
                    {"argv": list(other_argv), "exit_code": 0, "output_ref": output},
                ])
                self.opened.clear()
                self.assert_redacted_failure("ACCEPTANCE_MANIFEST_COMMAND_AMBIGUOUS", _matrix(row), (manifest,),
                                             case_pins=(_custody(),))
                self.assertEqual(self.opened, ["manifest.json"])

    def test_command_discordance_in_second_run_precedes_all_artifacts(self):
        first, first_manifest = self.run_fixture(run_id="fictional-one", observed=(AcceptanceStatus.PASS, 0),
                                                 commands=lambda output: [
                                                     {"argv": list(_ARGV), "exit_code": 0, "output_ref": output},
                                                 ])
        second, second_manifest = self.run_fixture(at_id="AT02", run_id="fictional-two",
                                                    observed=(AcceptanceStatus.FAIL, 7))
        self.assert_redacted_failure("ACCEPTANCE_MANIFEST_COMMAND_MISSING", _matrix(first, second),
                                     (first_manifest, second_manifest), case_pins=(_custody(), _custody("AT02")))
        self.assertEqual(self.opened, ["manifest.json", "manifest.json"])
