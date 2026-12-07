"""Check route presentation on the retained, native private publication reports."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from proofgate import demo_v2_publication


_RETAINED = os.environ.get("PROOFGATE_PG12_RETAINED_REPORTS")
_REPORTS = {
    "document-publication-reference.json": "fd9bf221881168e899bb0eb14865bd74758015eb459921311d54187c4e0492bb",
    "document-publication-abstention.json": "0775fed15bbb5c79e043d0c284e4f346e8fbb7de22c1c062ae3c03537cc09295",
}


@unittest.skipUnless(_RETAINED, "requires the two previously admitted and pinned publication reports")
class PrivateRoutePresentationTests(unittest.TestCase):
    def load(self, name):
        raw = (Path(_RETAINED) / name).read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), _REPORTS[name])
        return json.loads(raw)

    def test_no_display_slots_withholds_only_the_native_route(self):
        for name in _REPORTS:
            with self.subTest(report=name):
                source = self.load(name)
                before = deepcopy(source)
                shown = demo_v2_publication._present_document_routes(source, max_display_paths=0)
                self.assertEqual(shown.pop("route_presentation"), {
                    "retained_path_count": 1, "displayed_path_count": 0, "truncated": True,
                })
                expected = deepcopy(before)
                expected["publication"]["native_target"] = None
                self.assertEqual(shown, expected)
                self.assertEqual(source, before)
                self.assertEqual(shown["reference"]["impact_coverage"], "INCOMPLETE")
                self.assertEqual(shown["reference"]["knowledge_cutoff_sequence"],
                                 before["cut"]["knowledge_cutoff_sequence"])

    def test_one_slot_preserves_the_whole_recorded_route_and_all_report_data(self):
        for name in _REPORTS:
            with self.subTest(report=name):
                source = self.load(name)
                before = deepcopy(source)
                for cap in (1, 4):
                    shown = demo_v2_publication._present_document_routes(source, max_display_paths=cap)
                    self.assertEqual(shown.pop("route_presentation"), {
                        "retained_path_count": 1, "displayed_path_count": 1, "truncated": False,
                    })
                    self.assertEqual(shown, before)
                    self.assertEqual(source, before)

    def test_invalid_presentation_budget_does_not_return_a_report(self):
        report = self.load("document-publication-reference.json")
        for cap in (True, -1, None, 1.5):
            with self.subTest(cap=cap), self.assertRaises(ValueError):
                demo_v2_publication._present_document_routes(report, max_display_paths=cap)
