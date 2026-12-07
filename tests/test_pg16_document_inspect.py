"""Read an already-sealed neutral report through the local product CLI."""

from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from proofgate import demo_v2_binding, demo_v2_run
from proofgate.__main__ import dispatch
from proofgate.commands import CommandRejected
from proofgate.coordinator import SessionInfo


_FIXTURE = os.environ.get("PROOFGATE_PG16_CLOSED_FIXTURE")
_RUN = "aaee2275c9ca44aeba4033afc172f485"
_SESSION = "0914c8a5afe84f58a6bc922bf3a482fd"
_STORE = "4da4df32ad4ca9ad55063d4d258e6cf14c53cf1ba924add0de4acd5fecc74d43"
_REPORT = "315844bc55c810286869f42a22a72fe41235fdfbfeab8e9bb60cc83e6de087f1"
_LEGACY_FIXTURE = os.environ.get("PROOFGATE_PG16_LEGACY_FIXTURE")
_LEGACY_RUN = "1aa3f9784ab54ecbadfaabe82a0dc7b5"
_LEGACY_SESSION = "f046bdc54e5c4fb9a5f01847339f1226"
_LEGACY_STORE = "cd6044080cb4746af7cb9dbd6d1fa996411092a33db20160db40a22321f3c6e8"
_LEGACY_REPORT = "586c3acee057471c0321aa615671417fc51acde00d8c5898619ea56e76a1d3f7"


def _fixture_digests(root):
    return {path: sha256(path.read_bytes()).hexdigest() for path in root.rglob("*") if path.is_file()}


def _inspect_fixture(root, *args, report, store, run):
    return subprocess.run(
        [sys.executable, "-B", "-m", "proofgate", "inspect-document", "--data-dir", str(root),
         "--run-id", run, "--report-sha256", report, "--store-sha256", store, *args],
        capture_output=True, text=True, timeout=15,
    )


@skipUnless(_LEGACY_FIXTURE, "closed legacy neutral mismatch fixture not provisioned")
class InspectLegacyDocumentTests(TestCase):
    def test_cli_reopens_the_pinned_legacy_mismatch_without_changing_the_fixture(self):
        root = Path(_LEGACY_FIXTURE)
        before = _fixture_digests(root)
        self.addCleanup(lambda: self.assertEqual(_fixture_digests(root), before))
        report_path = root / "reports" / f"{_LEGACY_RUN}.json"
        store_path = root / f"{_LEGACY_SESSION}.rl"
        self.assertEqual((before[report_path], before[store_path]), (_LEGACY_REPORT, _LEGACY_STORE))

        observed = _inspect_fixture(root, "--view", "decision-center",
                                    report=_LEGACY_REPORT, store=_LEGACY_STORE, run=_LEGACY_RUN)
        self.assertEqual(observed.returncode, 0, observed.stdout + observed.stderr)
        self.assertEqual(observed.stderr, "")
        view = json.loads(observed.stdout)
        verification = view["verification"]
        self.assertEqual(view["observation_origin"], "CLOSED_FIXTURE_SNAPSHOT")
        self.assertEqual(verification["decision"]["status"], "BLOCKED")
        self.assertEqual(verification["document_binding"]["status"], "MISMATCH")
        self.assertEqual(verification["document_binding"]["reason_codes"], ["DRIFT_BINDING_MISMATCH"])


@skipUnless(_FIXTURE, "closed neutral fixture not provisioned")
class InspectDocumentTests(TestCase):
    def setUp(self):
        self.root = Path(_FIXTURE)
        self.files = _fixture_digests(self.root)
        self.report_path = self.root / "reports" / f"{_RUN}.json"
        self.store_path = self.root / f"{_SESSION}.rl"
        self.assertEqual((self.files[self.report_path], self.files[self.store_path]), (_REPORT, _STORE))
        self.addCleanup(self.unchanged)

    def unchanged(self):
        self.assertEqual(_fixture_digests(self.root), self.files)

    def invoke(self, *args, report=_REPORT, store=_STORE, run=_RUN):
        return _inspect_fixture(self.root, *args, report=report, store=store, run=run)

    def test_cli_reopens_only_pinned_native_history(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        actual = json.loads(result.stdout)
        expected = json.loads(self.report_path.read_bytes())["reopen"]
        self.assertEqual((actual["status"], actual["reader_process"], actual["store_sha256"]),
                         ("READ_ONLY_REOPENED", "STANDALONE_CLI", _STORE))
        self.assertEqual((actual["workspace_id"], actual["session_id"]),
                         (expected["workspace_id"], expected["session_id"]))
        self.assertNotEqual(actual["reader_pid"], os.getpid())
        self.assertEqual(actual["decisions"], expected["decisions"])
        self.assertEqual(actual["receipt_observation"], {"status": "ABSENT_IN_FIXTURE_SNAPSHOT"})
        self.assertEqual(actual["effect_outcome"], "UNKNOWN")

    def test_saved_decision_compatibility_allows_only_both_historical_trace_omissions(self):
        from proofgate.demo_v2_inspect import _matches_saved_decisions

        native = json.loads(self.report_path.read_bytes())["reopen"]["decisions"]
        first, second = "A2_without_review_or_approval", "A2_without_review"
        final = "A2_with_support"
        trace = "trace_proof_sha256"
        omitted = {phase: {key: value for key, value in native[phase].items() if key != trace}
                   for phase in (first, second, final)}
        legacy = native | {first: omitted[first], second: omitted[second]}
        self.assertTrue(_matches_saved_decisions(native, native))
        self.assertTrue(_matches_saved_decisions(legacy, native))

        self.assertNotEqual(native[first][trace], native[final][trace])
        invalid = {
            "explicit different historical hash": native | {first: native[first] | {trace: native[final][trace]}},
            "only one historical hash omitted": native | {first: omitted[first]},
            "final hash omitted": native | {final: omitted[final]},
            "historical decision identity changed": legacy | {
                first: legacy[first] | {"decision_id": native["A1"]["decision_id"]},
            },
            "historical core proof changed": legacy | {
                first: legacy[first] | {"proof_sha256": native["A1"]["proof_sha256"]},
            },
        }
        for name, saved in invalid.items():
            with self.subTest(case=name):
                self.assertFalse(_matches_saved_decisions(saved, native))

    def test_cli_projects_pinned_history_and_preserves_its_recorded_cuts(self):
        result = self.invoke("--view", "decision-center")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        view = json.loads(result.stdout)
        recorded = json.loads(self.report_path.read_bytes())["targeted_verification"]
        self.assertEqual((view["status"], view["observation_origin"], view["effect_outcome"],
                          view["experiment"]), ("INCOMPLETE", "CLOSED_FIXTURE_SNAPSHOT", "UNKNOWN", "NOT_MEASURED"))
        current = view["verification"]
        history = current["history"]
        self.assertEqual(history["status"], "RECORDED_IN_VERIFY")
        self.assertEqual(len(history["entries"]), 2)
        projected = [*history["entries"], current["decision"]]
        for phase, item in zip(("A2_without_review_or_approval", "A2_without_review", "A2_with_support"),
                               projected, strict=True):
            for key in ("status", "decision_id", "action_id", "revision_id", "effective_at",
                        "knowledge_cutoff_sequence"):
                self.assertEqual(item[key], recorded[phase][key])
        self.assertEqual([entry["traces"]["coverage"] for entry in history["entries"]],
                         ["INCOMPLETE", "INCOMPLETE"])
        self.assertTrue(all(entry["obligations"] for entry in history["entries"]))
        self.assertEqual(current["traces"]["status"], "RECORDED_IN_VERIFY")
        approvals = [entry["approval_summary"] for entry in history["entries"]] + [current["approval_summary"]]
        self.assertEqual(
            [(item["outcome"], item["distinct_eligible_actors"], item["credited_roles"]) for item in approvals],
            [("FAIL", 0, []), ("PASS", 1, ["approver"]), ("PASS", 1, ["approver"])],
        )
        self.assertNotIn("fixture-document-reviewer", result.stdout)
        self.assertNotIn("fixture-document-author", result.stdout)

    def test_cli_withholds_missing_or_contradictory_approval_detail_without_changing_verdict(self):
        nominal = self.invoke("--view", "decision-center")
        self.assertEqual(nominal.returncode, 0, nominal.stdout + nominal.stderr)
        original = json.loads(nominal.stdout)["verification"]
        project = demo_v2_binding._recorded_approval_summary

        for cut, case, aggregates in (
            (14, "missing link", None),
            (14, "count contradicts pass", (0, [["approver", "fixture-reviewer"]])),
            (14, "role contradicts pass", (1, [])),
            (12, "count and role contradict fail", (1, [["approver", "fixture-reviewer"]])),
        ):
            def project_with_test_observation(row, proof, record):
                if row["knowledge_cutoff_sequence"] != cut:
                    return project(row, proof, record)
                nodes, body, rule, edges = record
                if aggregates is None:
                    edges = tuple([edge for edge in group if edge[3] != "Approval"] for group in edges)
                else:
                    # Change only the observation given to the projector, never the native record.
                    eligible, roles = aggregates
                    body = body | {"observed_value": [
                        ["distinct_eligible_actors", eligible], ["role_assignments", roles],
                    ]}
                return project(row, proof, (nodes, body, rule, edges))

            expected = {"status": "UNAVAILABLE"}
            if aggregates is not None:
                expected["reason_code"] = "RECORDED_APPROVAL_CONTRADICTION"
            output = StringIO()
            with (self.subTest(case=case), redirect_stdout(output),
                  patch.object(demo_v2_binding, "_recorded_approval_summary", side_effect=project_with_test_observation)):
                self.assertEqual(dispatch([
                    "inspect-document", "--data-dir", str(self.root), "--run-id", _RUN,
                    "--report-sha256", _REPORT, "--store-sha256", _STORE, "--view", "decision-center",
                ]), 0, output.getvalue())
                observed = json.loads(output.getvalue())["verification"]
                source = observed if cut == 14 else observed["history"]["entries"][0]
                self.assertEqual(source["approval_summary"], expected)
                same_cut = original if cut == 14 else original["history"]["entries"][0]
                source["approval_summary"] = same_cut["approval_summary"]
                self.assertEqual(observed, original)

    def test_cli_reports_bytes_or_identity_unconfirmed(self):
        for overrides, code in (
            ({"report": "0" * 64}, "PG16_REPORT_DIGEST_MISMATCH"),
            ({"store": "0" * 64}, "PG16_REPORT_CONTEXT_MISMATCH"),
            ({"run": "0" * 32}, "BUNDLE_ENTRY_MISSING"),
        ):
            with self.subTest(overrides=overrides):
                result = self.invoke(**overrides)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(json.loads(result.stdout), {"status": "ERROR", "code": code})

    def test_history_requires_complete_native_census(self):
        report = json.loads(self.report_path.read_bytes())
        session = SessionInfo(_SESSION, self.store_path, "full", 0, report["workspace_id"])
        reopen = demo_v2_run._read_current_session
        variants = {
            "unlisted": lambda rows: [*rows, rows[0] | {"decision_id": "f" * 32}],
            "missing": lambda rows: rows[1:],
            "repeated": lambda rows: [rows[0], rows[0], *rows[2:]],
            "wrong_action": lambda rows: [rows[0] | {"action_id": "f" * 32}, *rows[1:]],
            "wrong_ordinal": lambda rows: [rows[0] | {"decision_sequence": 7}, *rows[1:]],
            "wrong_operation": lambda rows: [rows[0] | {"evaluation_operation": "OTHER"}, *rows[1:]],
        }

        for name, change in variants.items():
            @contextmanager
            def edited_census(*args, **kwargs):
                with reopen(*args, **kwargs) as (native, binding):
                    def execute(statement, *query_args):
                        result = native.execute(statement, *query_args)
                        if "RETURN d.decision_id AS decision_id" in statement:
                            self.assertEqual(query_args[0]["probe"], 6)
                            return SimpleNamespace(data=lambda: change(result.data()))
                        return result

                    yield SimpleNamespace(execute=execute, _transaction_open=native._transaction_open), binding

            with self.subTest(case=name), patch.object(demo_v2_run, "_read_current_session", edited_census):
                with self.assertRaisesRegex(CommandRejected, "PG16_REOPEN_DECISION_MISMATCH"):
                    demo_v2_run._reopen_verify_history(self.root, session, report, expected_store_sha256=_STORE)

    def test_unconfirmed_native_action_blocks_the_closed_store_observation(self):
        report = json.loads(self.report_path.read_bytes())
        session = SessionInfo(_SESSION, self.store_path, "full", 0, report["workspace_id"])
        native_action = demo_v2_run.read_action

        def differing_pack(*args):
            return replace(native_action(*args), pack_version=2)

        for observe in (CommandRejected("REFERENCE_MISSING"), CommandRejected("INTEGRITY_ERROR"), differing_pack):
            with (
                self.subTest(observation=observe),
                patch.object(demo_v2_run, "read_action", side_effect=observe) as ready,
                self.assertRaisesRegex(CommandRejected, "PG16_REOPEN_ACTION_MISMATCH"),
            ):
                demo_v2_run._reopen_verify_history(self.root, session, report, expected_store_sha256=_STORE)
            ready.assert_called_once()

    def test_reopen_requires_the_exact_native_publication_for_the_final_verify(self):
        report = json.loads(self.report_path.read_bytes())
        session = SessionInfo(_SESSION, self.store_path, "full", 0, report["workspace_id"])
        changes = report["changes"]
        earlier, final = changes[0], changes[-1]
        variants = {
            (section, field): final | {section: final[section] | {field: earlier[section][field]}}
            for section, field in (
                ("observed", "event_id"),
                ("requested", "source_version_id"),
                ("requested", "source_sha256"),
                ("observed", "effective_at"),
                ("observed", "recorded_sequence"),
            )
        }
        variants[("earlier publication", "entire record")] = earlier
        for (section, field), publication in variants.items():
            with self.subTest(section=section, field=field):
                self.assertNotEqual(publication, final)
                changed = report | {"changes": [*changes[:-1], publication]}
                with self.assertRaises(CommandRejected) as error:
                    demo_v2_run._reopen_verify_history(self.root, session, changed, expected_store_sha256=_STORE)
                self.assertEqual(error.exception.code, "PG16_REOPEN_PUBLICATION_MISMATCH")

    def test_store_pin_is_checked_inside_existing_lease_before_connecting(self):
        report = json.loads(self.report_path.read_bytes())
        session = SessionInfo(_SESSION, self.store_path, "full", 0, report["workspace_id"])
        with patch.object(demo_v2_run, "_read_current_session") as native:
            with self.assertRaises(CommandRejected) as error:
                demo_v2_run._reopen_verify_history(self.root, session, report, expected_store_sha256="0" * 64)
        self.assertEqual(error.exception.code, "PG16_REOPEN_STORE_DIGEST_MISMATCH")
        native.assert_not_called()
