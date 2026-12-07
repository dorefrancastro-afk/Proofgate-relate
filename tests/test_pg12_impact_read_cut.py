"""Read previously sealed fictional impact reports without writing to Relate."""

from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import patch

from pydantic import TypeAdapter

from proofgate import api_reads
from proofgate.api_protocol import ApiRequest
from proofgate.api_responses import ImpactReadResponse
from proofgate.commands import CommandRejected
from proofgate.replay_inspect import _with_owner
from test_pg19_active_board_history import _read


_FIXTURE = os.environ.get("PROOFGATE_PG19_RETAINED_V1_RECEIPT")
_SCOPES = frozenset({"OPERACIONES", "SERVICIOS"})
_REPORTS = {
    "policy": ("v2-pending", "6a41f5609ad5712b5ee681e46578f6a1936f24a447f23e57f95c975954af8c71"),
    "certificate": ("alfa-pending", "83fe4b44794b320a5736fdf175cc922175b50f12dbededac36a5621bb9b9f0b8"),
}


def _digest_files(root):
    return {path: sha256(path.read_bytes()).hexdigest() for path in root.rglob("*") if path.is_file()}


@skipUnless(_FIXTURE, "retained fictional impact stores not available")
class ImpactReadCutTests(TestCase):
    def use_fixture(self, kind):
        self.root = Path(_FIXTURE).resolve() / kind
        fixture = self.root.with_suffix(".json")
        stage, digest = _REPORTS[kind]
        raw = fixture.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), digest)
        self.saved = json.loads(raw)["stages"][stage]["impact"]
        self.now = datetime.fromisoformat(self.saved["evaluated_at"])
        root = self.root
        before = _digest_files(root)
        self.addCleanup(lambda: self.assertEqual(_digest_files(root), before))

    def read(self, scopes=_SCOPES, *, operation="GET_IMPACT", resource=None, clock=None, session=None):
        subject = self.saved["session_id"]
        if resource is None and operation == "GET_IMPACT":
            resource = self.saved["change_id"]
        request = ApiRequest(operation, "reviewer", scopes, resource, None,
                             session or subject, "fixture-impact-cut")
        return _with_owner(self.root, subject, _read, request, clock or self.now)["body"]

    def test_equal_report_and_owner_cut_preserves_the_durable_report(self):
        self.use_fixture("certificate")
        result = self.read()
        TypeAdapter(ImpactReadResponse).validate_json(json.dumps(result))
        cut = result.pop("read_cut")
        self.assertEqual(json.loads(json.dumps(result)), self.saved)
        self.assertEqual(cut["status"], "AT_READ_CUT")
        self.assertEqual(cut["scope_id"], None)  # Global certificate target needs the established full read scope.
        self.assertEqual(cut["knowledge_cutoff_sequence"], "26")
        for key in ("session_id", "report_id", "change_id"):
            self.assertEqual(cut[key], result[key])

    def test_a_later_owner_sequence_or_effective_time_is_historical(self):
        self.use_fixture("policy")
        result = self.read()
        self.assertEqual(result["read_cut"]["status"], "HISTORICAL")
        self.assertEqual(result["read_cut"]["scope_id"], "OPERACIONES")
        self.assertEqual(result["read_cut"]["knowledge_cutoff_sequence"], "28")
        self.assertEqual(result["report_recorded_sequence"], 26)
        self.use_fixture("certificate")
        later = self.read(clock=self.now + timedelta(seconds=1))
        self.assertEqual(later["read_cut"]["status"], "HISTORICAL")
        self.assertEqual(later["read_cut"]["knowledge_cutoff_sequence"], "26")

    def test_absent_report_future_cut_and_discordant_original_change_stay_closed(self):
        self.use_fixture("certificate")
        with patch.object(api_reads, "latest_report", side_effect=CommandRejected("REFERENCE_MISSING")):
            with self.assertRaisesRegex(CommandRejected, "IMPACT_UNAVAILABLE"):
                self.read()
        native = api_reads.latest_report
        def discordant(history, identity):
            report = native(history, identity)
            return replace(report, recorded_sequence=report.recorded_sequence - 1)
        with patch.object(api_reads, "latest_report", side_effect=discordant):
            with self.assertRaisesRegex(CommandRejected, "IMPACT_REPORT_INTEGRITY"):
                self.read()
        def crossed(history, identity):
            return replace(native(history, identity), session_id="another-session")
        with patch.object(api_reads, "latest_report", side_effect=crossed):
            with self.assertRaisesRegex(CommandRejected, "IMPACT_REPORT_INTEGRITY"):
                self.read()
        def future(history, identity):
            report = native(history, identity)
            return replace(report, report_recorded_sequence=report.report_recorded_sequence + 1)
        with patch.object(api_reads, "latest_report", side_effect=future):
            with self.assertRaisesRegex(CommandRejected, "IMPACT_UNAVAILABLE"):
                self.read()

    def test_an_incomplete_report_does_not_gain_coverage_at_the_same_cut(self):
        self.use_fixture("certificate")
        native = api_reads.latest_report
        def incomplete(history, identity):
            return replace(native(history, identity), coverage_status="INCOMPLETE",
                           independent_action_ids=(), limitations=("PATH_TRUNCATED",))
        with patch.object(api_reads, "latest_report", side_effect=incomplete):
            result = self.read()
        self.assertEqual(result["read_cut"]["status"], "AT_READ_CUT")
        self.assertEqual(result["coverage_status"], "INCOMPLETE")
        self.assertEqual(result["independent_action_ids"], ())

    def test_out_of_scope_or_foreign_session_remains_unavailable(self):
        self.use_fixture("policy")
        for args, options in ((frozenset({"SERVICIOS"}), {}), (frozenset({"OPERACIONES"}), {}),
                              (_SCOPES, {"session": "another-session"})):
            with self.subTest(scopes=args, options=options):
                with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
                    self.read(args, **options)
