"""Run the packaged replay CLI against fresh native Relate stores."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import relate

from proofgate.replay_inspect import scenario_snapshot


CHECKOUT = Path(__file__).resolve().parents[1]
EXPECTED = json.loads(
    (CHECKOUT / "pg03/fixtures/expected/results.json").read_text()
)["observations"]
AMOUNTS = {"OC101": 45000, "OC102": 25000, "OC103": 30000, "OC104": 38000}
CERTIFICATE = "certificate-supplier-a-v1"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native_receipts(store_path, session_id):
    with relate.connect(str(store_path), read_only=True) as connection:
        return connection.execute(
            "MATCH (a:Action {session_id:$session})-[:HAS_RECEIPT]->(r:ExecutionReceipt) "
            "RETURN a.action_id AS action_id, r.receipt_id AS receipt_id",
            {"session": session_id},
        ).fetchall()


class ReplayCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="proofgate-cli-"))).resolve()
        self.data_dir = self.root / "data"

    def invoke(self, command, *args, data_dir=None):
        directory = data_dir or self.data_dir
        return subprocess.run(
            [sys.executable, "-B", "-m", "proofgate", command, "--data-dir", str(directory), *args],
            cwd=CHECKOUT, capture_output=True, text=True, timeout=45,
        )

    def successful(self, process):
        self.assertEqual(process.returncode, 0, process.stderr or process.stdout)
        return json.loads(process.stdout)

    def rejected(self, process, *codes):
        self.assertNotEqual(process.returncode, 0, process.stdout)
        error = json.loads(process.stdout)["error"]
        if codes:
            self.assertIn(error["code"], codes)
        self.assertTrue(error["message"])
        return error

    def demo(self, scenario="policy-change", *, data_dir=None):
        process = self.invoke("demo", "--scenario", scenario, "--mode", "replay",
                              data_dir=data_dir)
        report = self.successful(process)
        self.assertTrue(process.stderr.strip())
        self.assertEqual(report["scenario"], scenario)
        self.assertEqual(report["mode"], "replay")
        self.assertIs(report["fictional"], True)
        self.assertNotEqual(report["process_id"], os.getpid())
        root = data_dir or self.data_dir
        store = root / report["store_path"]
        self.assertEqual(store.suffix, ".rl")
        self.assertTrue(store.resolve().is_relative_to(root))
        self.assertGreater(store.stat().st_size, 0)
        self.assertEqual(report["store_sha256"], digest(store))
        self.assertEqual(report["durability"], "full")
        persisted = root / report["report_path"]
        self.assertTrue(persisted.resolve().is_relative_to(root))
        self.assertEqual(json.loads(persisted.read_text()), report)
        return report, store

    def assert_stages(self, report, *names):
        for name in names:
            with self.subTest(stage=name):
                stage = report["stages"][name]
                self.assertEqual(stage["statuses"], EXPECTED[name]["statuses"])
                self.assertIs(stage["comparison"]["matched"], True)
                self.assertEqual(set(stage["decision_ids"]), set(AMOUNTS))

    def test_policy_impact_retains_oc103_and_retry_returns_the_same_native_receipt(self):
        report, store = self.demo()
        self.assert_stages(report, "baseline", "v2-pending", "v2-revalidated")
        baseline, pending, reviewed = (report["stages"][name] for name in
                                       ("baseline", "v2-pending", "v2-revalidated"))
        self.assertEqual(
            {order: record["amount_cents"] for order, record in report["orders"].items()},
            AMOUNTS,
        )
        self.assertIn("policy-operations-v1", baseline["evaluations"]["OC101"]["policy_versions"])
        self.assertEqual(report["orders"]["OC103"]["scope_id"], "SERVICIOS")
        retained = baseline["evaluations"]["OC103"]["decision"]
        self.assertEqual(retained["evaluation_operation"], "VERIFY")
        self.assertEqual(pending["impact"]["coverage_status"], "COMPLETE")
        self.assertEqual(set(pending["candidate_orders"]),
                         set(EXPECTED["v2-pending"]["impacted_order_ids"]))
        self.assertEqual(pending["independent_orders"], ["OC103"])
        self.assertEqual(reviewed["independent_orders"], ["OC103"])
        self.assertEqual(reviewed["mode"], "SELECTIVE")
        self.assertEqual(baseline["decision_ids"]["OC103"], reviewed["decision_ids"]["OC103"])
        for order in ("OC101", "OC102", "OC104"):
            self.assertNotEqual(baseline["decision_ids"][order], reviewed["decision_ids"][order])
        blocked, = (attempt for attempt in report["attempts"]
                    if attempt["order_id"] == "OC101")
        self.assertEqual((blocked["effect_outcome"], blocked["action_state"]), ("NONE", "BLOCKED"))
        self.assertIsNone(blocked["receipt"])
        self.assertIn("APPROVAL_REQUIRED", blocked["decision"]["decision"]["reason_codes"])
        created, retried = (attempt for attempt in report["attempts"]
                            if attempt["order_id"] == "OC102")
        self.assertEqual([created["effect_outcome"], retried["effect_outcome"]],
                         ["CREATED", "EXISTING"])
        self.assertEqual(created["receipt"], retried["receipt"])
        current = created["decision"]["decision"]
        self.assertEqual(current["evaluation_operation"], "EXECUTE")
        self.assertEqual(current["evaluation_principal_id"], "operator")
        self.assertIn("authority-operator-v1", current["evaluation_authority_refs"])
        self.assertIn("policy-operations-v2", created["decision"]["policy_versions"])
        self.assertEqual(report["receipts"], [created["receipt"]])
        self.assertEqual(report["simulated_effect_count"], 1)
        self.assertEqual(report["receipt_count"], 1)
        self.assertEqual(native_receipts(store, report["session_id"]), [{
            "action_id": report["orders"]["OC102"]["action_id"],
            "receipt_id": created["receipt"]["receipt_id"],
        }])
        snapshot = scenario_snapshot(self.data_dir, report["session_id"])
        self.assertEqual((snapshot["receipt_count"], snapshot["simulated_effect_count"]), (1, 1))

    def test_alfa_reaches_two_orders_by_native_paths_in_another_session(self):
        policy, _ = self.demo()
        report, store = self.demo("certificate-revocation", data_dir=self.root / "alfa")
        self.assertNotEqual(policy["session_id"], report["session_id"])
        self.assert_stages(report, "baseline", "alfa-pending", "alfa-revalidated")
        pending = report["stages"]["alfa-pending"]
        self.assertEqual(pending["impact"]["coverage_status"], "COMPLETE")
        affected = set(EXPECTED["alfa-pending"]["impacted_order_ids"])
        self.assertEqual(set(pending["candidate_orders"]), affected)
        self.assertEqual(set(pending["independent_orders"]), set(AMOUNTS) - affected)
        actions = {report["orders"][order]["action_id"] for order in affected}
        paths = [record for record in pending["impact"]["path_records"]
                 if record["cause"] == "DEPENDENCY" and record["edges"]
                 and record["edges"][-1]["target"] == {"label": "SourceVersion", "id": CERTIFICATE}]
        self.assertEqual({record["action_id"] for record in paths}, actions)
        self.assertIs(pending["certificate_paths_verified"], True)
        route_shape = ["VERIFIED_BY", "DEPENDS_ON", "DEPENDS_ON", "DEPENDS_ON", "DEPENDS_ON"]
        routed = {record["action_id"] for record in paths
                  if [edge["relation"] for edge in record["edges"]] == route_shape}
        self.assertEqual(routed, actions)
        with relate.connect(str(store), read_only=True) as connection:
            rows = connection.execute(
                "MATCH (a:Action {session_id:$session})-[:VERIFIED_BY]->"
                "(:Decision)-[:DEPENDS_ON]->(:CheckResult {rule_id:'quote'})"
                "-[:DEPENDS_ON]->(:CheckResult {rule_id:'supplier'})"
                "-[:DEPENDS_ON]->(:CheckResult {rule_id:'certificate'})"
                "-[:DEPENDS_ON]->(c:SourceVersion {source_version_id:$certificate}) "
                "RETURN DISTINCT a.action_id AS action_id",
                {"session": report["session_id"], "certificate": CERTIFICATE},
            ).fetchall()
        self.assertEqual({row["action_id"] for row in rows}, actions)
        self.assertEqual(native_receipts(store, report["session_id"]), [])
        self.assertEqual(report["simulated_effect_count"], 0)
        snapshot = scenario_snapshot(self.root / "alfa", report["session_id"])
        self.assertEqual((snapshot["receipt_count"], snapshot["simulated_effect_count"]), (0, 0))

    def test_another_process_reads_unchanged_history_after_reset(self):
        report, store = self.demo()
        before = digest(store)
        action_id = report["orders"]["OC102"]["action_id"]
        inspect = self.successful(self.invoke("inspect", "--action-id", action_id))
        self.assertEqual((inspect["session_id"], inspect["order_id"], inspect["state"]),
                         (report["session_id"], "OC102", "EXECUTED"))
        self.assertEqual(inspect["receipt_id"], report["receipts"][0]["receipt_id"])
        self.assertGreaterEqual(len(inspect["decisions"]), 3)
        self.assertNotEqual(inspect["process_id"], report["process_id"])
        self.assertEqual(inspect["store_sha256"], before)
        self.assertEqual(digest(store), before)
        repeated, repeated_store = self.demo()
        self.assertNotEqual(repeated["session_id"], report["session_id"])
        self.assertEqual(repeated["previous_session_id"], report["session_id"])
        self.assertIs(repeated["created_session"], True)
        self.assertNotEqual(repeated_store, store)
        self.assertNotEqual(repeated["receipts"][0]["receipt_id"], inspect["receipt_id"])
        self.assertEqual(digest(store), before)

        reset = self.successful(self.invoke("reset-scenario"))
        self.assertEqual(reset["previous_session_id"], repeated["session_id"])
        self.assertNotIn(reset["session_id"], (report["session_id"], repeated["session_id"]))
        self.assertIs(reset["created_session"], True)
        self.assertTrue((self.data_dir / reset["store_path"]).is_file())
        self.rejected(self.invoke("inspect", "--action-id", action_id), "REFERENCE_MISSING")
        old = self.successful(self.invoke("inspect", "--action-id", action_id,
                                          "--session-id", report["session_id"]))
        self.assertNotEqual(old.pop("process_id"), inspect.pop("process_id"))
        self.assertEqual(old, inspect)
        self.assertEqual(digest(store), before)



if __name__ == "__main__":
    unittest.main()
