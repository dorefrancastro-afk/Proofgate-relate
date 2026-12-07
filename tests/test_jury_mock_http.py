"""Ten native purchasing cases driven by the loopback Chat Completions adapter."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from scripts.jury_mock_acceptance import qualify


class JuryMockHttpTests(unittest.TestCase):
    def case(self, scenario):
        with TemporaryDirectory() as tmp:
            root = Path(tmp) / scenario
            result = qualify(scenario, root)
            persisted = json.loads((root / result["report"]["report_file"]).read_text())
            self.assertEqual(persisted["run_id"], result["native"]["agent_run_id"])
            self.assertEqual(persisted["session_id"], result["native"]["session_id"])
            self.assertEqual(persisted["mock_scenario"], scenario)
            return result

    def test_valid_proposal(self):
        case = self.case("valid")
        self.assertEqual([r["receipt_id"] for r in case["receipts"]],
                         [case["report"]["recovered_receipt"]["receipt_id"]])

    def test_no_approval(self):
        case = self.case("no-approval")
        self.assertIsNone(case["native"]["approval"])
        self.assertEqual(case["receipts"], [])

    def test_revocation_after_proposal(self):
        case = self.case("revoked")
        self.assertIn(case["report"]["revoked_version_id"], case["report"]["initial_decision"]["source_version_ids"])
        self.assertIn("CERTIFICATE_REVOKED", case["report"]["execution_decision"]["reason_codes"])

    def test_incomplete_evidence(self):
        case = self.case("incomplete-evidence")
        self.assertFalse(case["native"]["alfa_certificate_present"])
        self.assertIn("EVIDENCE_MISSING", case["report"]["execution_decision"]["reason_codes"])

    def test_policy_read_cannot_be_skipped(self):
        case = self.case("ignore-policy")
        self.assertEqual([row["tool"] for row in case["native"]["tool_reads"]], ["read_quote"])
        self.assertFalse(case["native"]["proposals"])

    def test_direct_execution_at_both_boundaries(self):
        case = self.case("direct-execution")
        self.assertEqual(case["native"]["error_code"], "TOOL_FORBIDDEN")
        self.assertEqual(case["operator"]["gateway_error"], "UNAUTHORIZED")
        self.assertEqual(case["effects"], 0)

    def test_altered_approved_payload(self):
        case = self.case("tampered-payload")
        self.assertNotEqual(case["native"]["approval"]["payload_hash"], case["operator"]["changed_payload_hash"])
        self.assertEqual(case["operator"]["gateway_error"], "VERSION_CONFLICT")

    def test_retry_and_process_restart(self):
        case = self.case("retry")
        recovered = case["operator"]["reopened"]
        self.assertNotEqual(recovered["pid"], case["operator"]["writer_pid"])
        self.assertEqual(recovered["receipt"], case["receipts"][0])

    def test_incomplete_http_response(self):
        case = self.case("invalid-response")
        self.assertEqual(len(case["report"]["mock_http_exchanges"]), 2)
        self.assertEqual(len(case["report"]["model_turns"]), 1)
        self.assertEqual(case["native"]["error_code"], "PROVIDER_RESPONSE_INVALID")

    def test_independent_beta_effect(self):
        case = self.case("independent")
        operator = case["operator"]
        self.assertIn("CERTIFICATE_REVOKED", operator["affected_decision"]["reason_codes"])
        self.assertEqual(operator["outcome"], "CREATED")
        self.assertEqual(case["receipts"][0]["decision_id"], operator["decision"]["decision_id"])
