"""Corroborate the documented scenarios against the pinned Relate stores."""

import csv
import json
from pathlib import Path
import unittest

from docs.jury.inspect import inspect_graph


ROOT = Path(__file__).resolve().parents[1]
JURY = ROOT / "docs/jury"
ORIGINAL_SHA256 = "8121516a84b4d23f57dd27e4b6f68b0f23972f0c8b024542bc0412194deae812"
ALFA_V1 = "certificate-supplier-a-v1"
ALFA_V2 = "certificate-supplier-a-v2"


def current_decisions(observations):
    rows = {(row["order_id"], row["sequence"]): row for row in observations["decisions"]}
    return {row["order_id"]: rows[row["order_id"], row["sequence"]] for row in observations["current_decisions"]}


def decision_label(decision):
    return " · ".join((decision["status"], *json.loads(decision["reasons"])))


class JuryPersistentEvidenceTests(unittest.TestCase):
    def test_browser_receipt_report_matches_read_only_native_inspection(self):
        bundled = json.loads((ROOT / "docs/competitive/data/graph-ledger.json").read_bytes())
        self.assertEqual(bundled, inspect_graph(JURY / "taller-norte.rl"))

    def test_readme_claims_match_both_saved_graphs(self):
        pins = {name: digest for digest, name in (line.split() for line in (JURY / "SHA256SUMS").read_text().splitlines())}
        readme = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
        self.assertEqual(pins["taller-norte.rl"], ORIGINAL_SHA256)
        for label, filename in (("Web challenge", "taller-norte-web.rl"), ("Ledger replay", "taller-norte.rl")):
            with self.subTest(scenario=label):
                graph = inspect_graph(JURY / filename)
                observed = graph["observations"]
                current = current_decisions(observed)
                effects, = observed["simulated_effects"]
                self.assertEqual(graph["sha256"], pins[filename])
                self.assertIn(
                    f"| [{label}](docs/jury/{filename}) | `{decision_label(current['OC101'])}` | "
                    f"`{decision_label(current['OC104'])}` | {effects['total']} | {len(graph['receipts'])} |",
                    readme,
                )
                self.assertTrue(all(row["coverage"] == "COMPLETE" for row in current.values()))
                self.assertIn({"replaced": ALFA_V1, "replacement": ALFA_V2}, observed["replacements"])
                if filename == "taller-norte.rl":
                    self.assertEqual(observed["receipt_counts"], [{"order_id": "OC102", "total": 1}])
                    self.assertIn({"order_id": "OC102", "state": "EXECUTED"}, observed["orders"])
                    self.assertLess(current["OC101"]["cutoff"], observed["changes"][-1]["sequence"])
                    self.assertEqual(json.loads(observed["changes"][-1]["details"])["request_id"],
                                     "taller-norte-replacement-publication")

    def test_web_graph_matches_the_shared_renewal_cuts_used_in_browser_parity(self):
        observed = inspect_graph(JURY / "taller-norte-web.rl")["observations"]
        self.assertEqual([(row["event"], row["source"]) for row in observed["changes"]], [
            ("REVOKE_SOURCE", ALFA_V1), ("PUBLISH_SOURCE", "policy-operations-v2"), ("PUBLISH_SOURCE", ALFA_V2),
        ])
        self.assertEqual(observed["oc101_sources"], [
            {"rule": "certificate", "source": ALFA_V2}, {"rule": "policy", "source": "policy-operations-v2"},
        ])
        checks = {row["rule"]: row for row in observed["oc101_checks"]}
        self.assertEqual(checks["certificate"]["outcome"], "PASS")
        self.assertEqual(json.loads(checks["policy"]["observed"]), {
            "amount_cents": 45000, "second_approval_above_cents": 40000,
        })
        approvals = checks["distinct_approvals"]
        self.assertEqual((approvals["outcome"], json.loads(approvals["observed"])["count"],
                          json.loads(approvals["required"])), ("FAIL", 1, 2))

        renewal = observed["changes"][-1]["sequence"]
        before = {row["order_id"]: row for row in observed["decisions"] if row["cutoff"] < renewal}
        after = current_decisions(observed)
        oracle = ROOT / "web/relate-demo/tests/objetivo_116.csv"
        with oracle.open(encoding="utf-8-sig", newline="") as stream:
            expected = [row for row in csv.DictReader(stream) if row["sequence"] == "A" and row["step"] in {"2", "3"}]
        self.assertEqual(len(expected), 8)
        for row in expected:
            with self.subTest(step=row["step"], order=row["order_id"]):
                decision = (before if row["step"] == "2" else after)[row["order_id"]]
                self.assertEqual((decision["status"], "|".join(sorted(json.loads(decision["reasons"])))),
                                 (row["state"], row["active_causes"]))
        self.assertEqual(observed["receipt_counts"], [])
        self.assertEqual(observed["simulated_effects"], [{"total": 0}])
