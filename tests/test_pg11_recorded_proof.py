"""Corroborate typed Decision coordinates when reading the original VERIFY proof."""

from hashlib import sha256
import json
from unittest import TestCase

from proofgate.commands import CommandRejected
from proofgate_evaluation.pack_decisions import _read_proof


_RECORD = {
    "action_revision": 1,
    "decision_sequence": 2,
    "knowledge_cutoff_sequence": 0,
    "pack_version": 1,
    "evaluation_operation": "VERIFY",
}


def _stored_row(record, proof):
    raw = json.dumps(proof, sort_keys=True, separators=(",", ":"))
    return record | {"evaluation_contract_json": raw,
                     "evaluation_contract_sha256": sha256(raw.encode()).hexdigest()}


class RecordedVerifyProofTests(TestCase):
    def test_exact_record_preserves_both_supported_coverage_contracts(self):
        proof = {"version": 1, "record": _RECORD}
        for section in ({}, {"coverage_contract_version": 2, "selector_dependencies": []}):
            with self.subTest(section=section):
                self.assertEqual(_read_proof(_stored_row(_RECORD, proof | section)), proof | section)

    def test_numeric_aliases_do_not_correspond_to_the_original_decision(self):
        for key, alias in (("action_revision", True), ("decision_sequence", 2.0),
                           ("knowledge_cutoff_sequence", False), ("pack_version", 1.0)):
            with self.subTest(coordinate=key, alias=alias):
                proof = {"version": 1, "record": _RECORD | {key: alias}}
                with self.assertRaisesRegex(CommandRejected, "^EVIDENCE_INTEGRITY$"):
                    _read_proof(_stored_row(_RECORD, proof))
