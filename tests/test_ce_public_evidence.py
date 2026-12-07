"""Protect the real source, native decisions and stable jury capture as one contract."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts import ce_public_evidence as replay


class PublicEvidenceTests(unittest.TestCase):
    def test_pinned_bytes_are_required_before_evaluation(self):
        before, _ = json.loads((replay.DATA / "manifest.json").read_bytes())
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                replay.read_snapshot(root, before)
            raw = (replay.DATA / before["file"]).read_bytes()
            (root / before["file"]).write_bytes(raw.replace(b'"security"', b'"bugfix"'))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                replay.read_snapshot(root, before)

    def test_clean_replay_matches_checked_in_report_and_publication_oracle(self):
        actual = replay.run()
        checked_in = json.loads((replay.ROOT / "docs/competitive/results/native-cases.json").read_bytes())
        self.assertEqual(actual, checked_in)
        for action, status, approvals in zip(actual["devops"]["actions"],
                                            ("BLOCKED", "VALIDATED", "BLOCKED"), (2, 2, 1), strict=True):
            before, after = action["before"], action["after"]
            self.assertEqual((before["decision"], after["decision"]), ("VALIDATED", status))
            self.assertEqual((before["artifact_check"], after["artifact_check"]), ("PASS", "PASS"))
            self.assertEqual((before["approval_count"], after["approval_count"]), (approvals, approvals))
            self.assertEqual(before["payload_sha256"], after["payload_sha256"])
            if action["python_branch"] == "3.13":
                self.assertEqual(before, after)
            else:
                self.assertNotEqual(before["source_version"], after["source_version"])
                self.assertEqual((before["security_check"], after["security_check"]), ("PASS", "FAIL"))
        doc = actual["document"]
        self.assertEqual([item["decision"] for item in doc["decisions"]],
                         ["VALIDATED", "BLOCKED", "REVIEW_REQUIRED", "VALIDATED"])
        self.assertEqual(doc["decisions"][2]["reasons"], ["EVIDENCE_REQUIRED"])
        self.assertEqual(doc["dependent_action"]["reason"], "UNAUTHORIZED")
        for case in (actual["devops"], doc):
            self.assertEqual(case["effects"], {"ExecutionKey": 0, "ExecutionReceipt": 0, "SimulatedExecution": 0})
