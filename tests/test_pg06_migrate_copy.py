"""Exercise detached migration of a genuine ProofGate Relate evidence bundle."""

from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import relate

from proofgate_execution.ledger import ExecutionStore, _inspect_layout
from proofgate_graph.schema import GraphSchemaMismatch

from test_pg32_isolation import LocalServer, binding, local_ports, projection


CHECKOUT = Path(__file__).resolve().parents[1]
LEGACY = "proofgate.graph.v1"
PREVIEW = "proofgate.graph.v2"
LEGACY_ENTITIES = (
    "Action", "PurchaseProposal", "ScopeRegistry", "Source", "SourceVersion",
    "Approval", "CheckResult", "Decision", "ChangeEvent", "ProofGateSession",
    "ExecutionReceipt", "ExecutionKey", "SimulatedExecution",
)
PREVIEW_UNIQUE_KEYS = {
    "proofgate_preview_revision_identity": ("workspace_id", "session_id", "revision_id"),
    "proofgate_preview_proposal_revision": ("workspace_id", "session_id", "logical_proposal_id", "revision"),
}


def command(*args):
    return subprocess.run([sys.executable, "-B", "-m", "proofgate", *map(str, args)],
                          cwd=CHECKOUT, capture_output=True, timeout=90, check=False)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def inventory(directory):
    return {p.relative_to(directory).as_posix(): digest(p) for p in directory.rglob("*") if p.is_file()}


def rows(connection, query):
    return connection.execute(query).data()


def json_counter(records):
    return Counter(json.dumps(record, sort_keys=True, ensure_ascii=False) for record in records)


def node_rows(connection, label):
    return [row["document"] for row in rows(connection, f"MATCH (n:{label}) RETURN properties(n) AS document")]


def revision_links(connection, target, id_field):
    output = {}
    for origin, relation, field in (("Action", "EXECUTES", "action_id"), ("Approval", "APPROVES", "approval_id")):
        output[relation] = json_counter(rows(
            connection, f"MATCH (n:{origin})-[:{relation}]->(r:{target}) "
            f"RETURN n.{field} AS id, r.{id_field} AS revision_id",
        ))
    return output


def stable_edges(connection):
    graph = rows(connection, "MATCH (a)-[r]->(b) "
                 "RETURN labels(a) AS from_labels, properties(a) AS from_node, type(r) AS relation, "
                 "properties(r) AS edge, labels(b) AS to_labels, properties(b) AS to_node")
    return json_counter(row for row in graph if row["relation"] not in {"EXECUTES", "APPROVES"})


class MigrateCopyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg06-"))).resolve()
        self.data = self.root / "operational-fixture"
        self.demo = self.success(command("demo", "--scenario", "policy-change", "--mode", "replay",
                                        "--data-dir", self.data))
        receipt, = self.demo["receipts"]
        self.receipt = receipt
        self.assertEqual(receipt["effective_at"], "2026-11-22T12:01:00Z")
        self.operational = self.data / self.demo["store_path"]
        server = LocalServer(self.data, local_ports()[0])
        with server.running():
            code, exported = projection(server, "reviewer", "POST", "/exports",
                                        body={"decision_id": receipt["decision_id"]})
            self.assertEqual(code, 201, exported)
        self.source = self.data / "exports" / exported["export_id"]
        self.manifest_sha = exported["manifest_sha256"]
        self.assertEqual(digest(self.source / "manifest.json"), self.manifest_sha)
        self.source_before = inventory(self.source)
        self.live_before = digest(self.operational)
        self.active_before = (self.data / "active.json").read_bytes()

    def success(self, process):
        self.assertEqual(process.returncode, 0, (process.stdout + process.stderr).decode(errors="replace"))
        return json.loads(process.stdout)

    def migrate(self, output, *, source=None, manifest_sha=None):
        if source is None:
            source = self.source
        if manifest_sha is None:
            manifest_sha = self.manifest_sha
        return command("migrate-copy", "--input-bundle", source, "--manifest-sha256", manifest_sha,
                       "--output", output)

    def assert_source_unchanged(self):
        self.assertEqual(inventory(self.source), self.source_before)
        self.assertEqual(digest(self.operational), self.live_before)
        self.assertEqual((self.data / "active.json").read_bytes(), self.active_before)

    def native_constraints(self, preview):
        constraints = {row["name"]: row for row in rows(preview, "SHOW CONSTRAINTS")}
        indexes = {row["name"]: row for row in rows(preview, "SHOW INDEXES")}
        for name, fields in PREVIEW_UNIQUE_KEYS.items():
            constraint, index = constraints[name], indexes[name]
            self.assertEqual((constraint["type"], constraint["labelsOrTypes"], tuple(constraint["properties"])),
                             ("NODE_PROPERTY_UNIQUENESS", ["ActionRevision"], fields))
            self.assertEqual((index["state"], index["type"], index["owningConstraint"]),
                             ("ONLINE", "RANGE", name))

    def assert_revisions(self, original, preview, workspace_id, session_id, *, revision_count):
        self.assertEqual(node_rows(original, "ActionRevision"), [])
        native = node_rows(preview, "ActionRevision")
        expected = []
        for legacy in node_rows(original, "PurchaseProposal"):
            self.assertEqual(sha256(legacy["canonical_payload"].encode()).hexdigest(), legacy["payload_hash"])
            expected.append({
                "workspace_id": workspace_id,
                "session_id": session_id,
                "revision_id": legacy["proposal_revision_id"],
                "logical_proposal_id": legacy["proposal_id"],
                "revision": legacy["action_revision"],
                **{key: legacy[key] for key in ("canonical_payload", "payload_hash", "schema_version", "scope_id")},
            })
        self.assertEqual(len(native), revision_count)
        self.assertEqual(json_counter(native), json_counter(expected))
        self.assertEqual(revision_links(preview, "PurchaseProposal", "proposal_revision_id"),
                         {"EXECUTES": Counter(), "APPROVES": Counter()})
        self.assertEqual(revision_links(preview, "ActionRevision", "revision_id"),
                         revision_links(original, "PurchaseProposal", "proposal_revision_id"))
        return {row["revision_id"]: row["revision_id"] for row in expected}

    def assert_native_history(self, target, *, revision_count=4):
        with relate.connect(str(self.source / "store.rl"), read_only=True) as original, \
                relate.connect(str(target), read_only=True) as preview:
            marker, = node_rows(original, "ProofGateSession")
            self.assertEqual(marker["id"], self.demo["session_id"])
            self.assertIsNone(_inspect_layout(original.execute))
            self.assertEqual([n["version"] for n in node_rows(original, "ProofGateSchema")], [LEGACY])
            self.assertEqual([n["version"] for n in node_rows(preview, "ProofGateSchema")], [PREVIEW])
            revisions = self.assert_revisions(original, preview, marker["workspace_id"], marker["id"],
                                              revision_count=revision_count)
            self.native_constraints(preview)
            for label in LEGACY_ENTITIES:
                with self.subTest(label=label):
                    self.assertEqual(json_counter(node_rows(preview, label)), json_counter(node_rows(original, label)))
            self.assertEqual(stable_edges(original), stable_edges(preview))
            receipt, = node_rows(preview, "ExecutionReceipt")
            self.assertEqual({key: receipt.get(key) for key in self.receipt}, self.receipt)
            return revisions

    def record_evidence(self, output, replay):
        value = os.environ.get("PROOFGATE_PG06_ARTIFACT_DIR")
        if value is None:
            return
        root = Path(value)
        root.mkdir(mode=0o700)
        shutil.copytree(output, root / "preview")
        shutil.copytree(self.source, root / "original-dossier")
        (root / "legacy-replay.json").write_text(json.dumps(replay, indent=2, sort_keys=True) + "\n")

    def test_migrate_copy_retargets_revisions_and_preserves_real_ledger_and_replay(self):
        output = self.root / "preview"
        result = self.success(self.migrate(output))
        self.assertEqual((result["status"], result["source_schema"], result["target_schema"]),
                         ("validated_preview", LEGACY, PREVIEW))
        self.assertEqual(set(inventory(output)), {"store.rl", "id-map.json", "migration-report.json"})
        report = json.loads((output / "migration-report.json").read_bytes())
        self.assertEqual(result, report)
        self.assertEqual(report["session_id"], self.demo["session_id"])
        manifest = json.loads((self.source / "manifest.json").read_bytes())
        self.assertEqual(report["workspace_id"], manifest["workspace_id"])
        self.assertEqual(report["source_workspace_id"], manifest["workspace_id"])
        self.assertEqual(report["source_manifest_sha256"], self.manifest_sha)
        self.assertEqual(report["source_store_sha256"], self.source_before["store.rl"])
        self.assertEqual(report["rollback_ref"], {"manifest_sha256": self.manifest_sha,
                                                  "store_sha256": self.source_before["store.rl"]})
        self.assertEqual(report["activation"], "none")
        self.assertEqual(report["ledger_before"], report["ledger_after"])
        for ledger in (report["ledger_before"], report["ledger_after"]):
            self.assertEqual((ledger["receipts"], ledger["effects"]), (1, 1))
            self.assertEqual(ledger["idempotency_keys"], 2)
        target = output / "store.rl"
        before = digest(target)
        self.assertEqual(report["target_store_sha256"], before)
        expected_revisions = self.assert_native_history(target)
        self.assertEqual(report["id_map"], expected_revisions)
        self.assertEqual(json.loads((output / "id-map.json").read_bytes()), expected_revisions)
        self.assertEqual(report["graph_after"]["nodes"] - report["graph_before"]["nodes"], 4)
        self.assertEqual(report["graph_after"]["edges"], report["graph_before"]["edges"])
        with self.assertRaises(GraphSchemaMismatch):
            ExecutionStore(target, self.demo["session_id"])
        self.assertEqual(digest(target), before)

        legacy = self.success(command("replay", "--bundle", self.source, "--output", self.root / "legacy"))
        self.assertEqual((legacy["status"], legacy["differences"]), ("passed", []))
        self.assertEqual(legacy["receipt"], self.receipt)
        self.assertEqual(legacy["ledger_before"], {"receipts": 1, "effects": 1})
        self.assertEqual(legacy["ledger_after"], legacy["ledger_before"])
        self.assert_source_unchanged()
        self.record_evidence(output, legacy)

    def post(self, server, alias, path, body, expected_status):
        status, result = projection(server, alias, "POST", path, body=body)
        self.assertEqual(status, expected_status, result)
        return result

    def replace_oc101(self, server, prior):
        lines = [{"line_id": "item-1", "description": "Insumo industrial ficticio",
                  "quantity": 1, "unit_price_cents": 40000}]
        self.post(server, "publisher", "/sources/quote-OC101-base/versions", {
            "source_version_id": "quote-OC101-revised-v2",
            "kind": "QUOTE",
            "valid_from": "2026-11-22T12:01:00Z",
            "supersedes_version_id": "quote-OC101-base-v1",
            "content": {"supplier_id": "supplier-a", "currency": "USD", "lines": lines, "amount_cents": 40000},
        }, 201)
        return self.post(server, "operator", f"/proposals/{prior['proposal_id']}/revisions", {
            "expected_revision": prior["action_revision"],
            "expected_payload_hash": prior["payload_hash"],
            "purchase": {"order_id": "OC101", "scope_id": "OPERACIONES", "supplier_id": "supplier-a",
                         "quote_version_id": "quote-OC101-revised-v2", "currency": "USD", "lines": lines},
        }, 201)

    def prepare_multi_revision(self):
        prior = self.demo["orders"]["OC101"]
        old_decision = prior["current_decision_id"]
        server = LocalServer(self.data, local_ports()[0])
        with server.running():
            current = self.replace_oc101(server, prior)
            self.assertEqual(current["previous_action_id"], prior["action_id"])
            self.assertEqual(current["proposal_id"], prior["proposal_id"])
            self.assertEqual(current["action_revision"], 2)
            self.assertNotEqual(current["action_id"], prior["action_id"])
            self.assertNotEqual(current["payload_hash"], prior["payload_hash"])
            path = f"/actions/{current['action_id']}/verify"
            denied = self.post(server, "operator", path, binding(current), 200)
            self.assertEqual(denied["status"], "BLOCKED")
            self.assertIn("APPROVAL_REQUIRED", denied["reason_codes"])
            approval = self.post(server, "approver_b", "/approvals", binding(current) | {
                "action_id": current["action_id"], "proposal_id": current["proposal_id"], "intent": "APPROVE",
            }, 201)
            decision = self.post(server, "operator", path, binding(current), 200)
            self.assertEqual(decision["status"], "VALIDATED")
            self.assertIn("policy-operations-v2", decision["policy_versions"])
            export = self.post(server, "reviewer", "/exports", {"decision_id": old_decision}, 201)

        self.assertEqual(inventory(self.source), self.source_before)
        self.source = self.data / "exports" / export["export_id"]
        self.manifest_sha = export["manifest_sha256"]
        self.assertEqual(digest(self.source / "manifest.json"), self.manifest_sha)
        self.source_before = inventory(self.source)
        self.live_before = digest(self.operational)
        self.assertEqual((self.data / "active.json").read_bytes(), self.active_before)
        return prior, current, old_decision, decision["decision_id"], approval["approval_id"]

    def assert_multiple_bindings(self, target, prior, current, old_decision, new_decision, new_approval):
        params = {"proposal": prior["proposal_id"]}
        with relate.connect(str(target), read_only=True) as connection:
            linked = connection.execute(
                "MATCH (a:Action {proposal_id:$proposal})-[:EXECUTES]->(r:ActionRevision) "
                "RETURN properties(a) AS action, properties(r) AS revision", params,
            ).data()
            approvals = connection.execute(
                "MATCH (x:Approval)-[:APPROVES]->(r:ActionRevision {logical_proposal_id:$proposal}) "
                "RETURN x.actor_id AS actor, x.approval_id AS approval, x.payload_hash AS hash, "
                "r.revision_id AS revision_id, r.revision AS number", params,
            ).data()
            decisions = connection.execute(
                "MATCH (a:Action {proposal_id:$proposal})-[:VERIFIED_BY]->(d:Decision) "
                "RETURN a.action_id AS action, d.decision_id AS decision, d.payload_hash AS hash, "
                "d.action_revision AS revision, d.status AS status", params,
            ).data()

        self.assertEqual(len(linked), 2)
        indexed = {row["revision"]["revision"]: row for row in linked}
        expected = ((prior, 1, "CANCELLED", 45000, "quote-OC101-base-v1"),
                    (current, 2, "VALIDATED", 40000, "quote-OC101-revised-v2"))
        for action, number, state, amount, quote in expected:
            row = indexed[number]
            self.assertEqual((row["action"]["action_id"], row["action"]["state"]), (action["action_id"], state))
            revision = row["revision"]
            self.assertEqual(revision["payload_hash"], action["payload_hash"])
            payload = json.loads(revision["canonical_payload"])
            self.assertEqual((payload["amount_cents"], payload["quote_version_id"]), (amount, quote))
        self.assertNotEqual(indexed[1]["revision"]["revision_id"], indexed[2]["revision"]["revision_id"])
        self.assertEqual({(row["actor"], row["number"], row["hash"]) for row in approvals},
                         {("approver_a", 1, prior["payload_hash"]), ("approver_b", 2, current["payload_hash"])})
        self.assertEqual(len(approvals), 2)
        granted, = (row for row in approvals if row["approval"] == new_approval)
        self.assertEqual(granted["revision_id"], indexed[2]["revision"]["revision_id"])
        for action, decision_id, status in ((prior, old_decision, "BLOCKED"), (current, new_decision, "VALIDATED")):
            self.assertIn({"action": action["action_id"], "decision": decision_id, "hash": action["payload_hash"],
                           "revision": action["action_revision"], "status": status}, decisions)

    def test_migrate_copy_keeps_two_revisions_of_the_same_logical_proposal(self):
        identity = self.prepare_multi_revision()
        output = self.root / "preview-with-history"
        report = self.success(self.migrate(output))
        self.assertEqual((report["status"], report["target_schema"], report["activation"]),
                         ("validated_preview", PREVIEW, "none"))
        self.assertEqual(report["graph_after"]["nodes"] - report["graph_before"]["nodes"], 5)
        self.assertEqual(report["graph_after"]["edges"], report["graph_before"]["edges"])
        target = output / "store.rl"
        before = digest(target)
        revisions = self.assert_native_history(target, revision_count=5)
        self.assertEqual(report["id_map"], revisions)
        self.assertEqual(json.loads((output / "id-map.json").read_bytes()), revisions)
        self.assert_multiple_bindings(target, *identity)
        self.assertEqual(digest(target), before)
        self.assertEqual(report["ledger_before"], report["ledger_after"])
        self.assertEqual((report["ledger_after"]["receipts"], report["ledger_after"]["effects"]), (1, 1))
        historical = self.success(command("replay", "--bundle", self.source, "--output", self.root / "old-revision"))
        self.assertEqual(historical["decision_id"], identity[2])
        self.assertEqual(historical["differences"], [])
        self.assertIsNone(historical["receipt"])
        self.assertEqual(historical["ledger_before"], {"receipts": 1, "effects": 1})
        self.assertEqual(historical["ledger_after"], historical["ledger_before"])
        self.assert_source_unchanged()
        self.record_evidence(output, historical)

    def test_failure_after_closed_native_preview_leaves_no_partial_output(self):
        from proofgate_evidence.integrity import EvidenceError
        from proofgate_graph import migration

        output = self.root / "abort-before-publication"
        initial = set(self.root.iterdir())

        def fail_before_publish(staging, destination):
            self.assertEqual(destination, output)
            with relate.connect(str(staging / "store.rl"), read_only=True) as native:
                self.assertEqual([row["version"] for row in node_rows(native, "ProofGateSchema")], [PREVIEW])
                self.assertEqual(len(node_rows(native, "ActionRevision")), 4)
                self.assertEqual(len(node_rows(native, "ExecutionReceipt")), 1)
            self.assertEqual(set(inventory(staging)), {"store.rl", "id-map.json", "migration-report.json"})
            raise OSError("injected before atomic publication")

        with patch.object(migration, "publish_directory", side_effect=fail_before_publish) as gate:
            with self.assertRaises(EvidenceError) as error:
                migration.migrate_closed_copy(self.source, output, expected_manifest_sha256=self.manifest_sha)
        self.assertEqual(error.exception.code, "MIGRATION_PUBLICATION_UNCERTAIN")
        gate.assert_called_once()
        self.assertFalse(output.exists())
        self.assertEqual(set(self.root.iterdir()), initial)
        self.assert_source_unchanged()

    def assert_rejected(self, attempt):
        self.assertEqual(attempt.returncode, 1, (attempt.stdout + attempt.stderr).decode(errors="replace"))
        result = json.loads(attempt.stdout)
        self.assertEqual(result["status"], "error")
        self.assertNotEqual(result["error"]["code"], "MIGRATION_UNAVAILABLE")
        return result["error"]["code"]

    def test_rejects_untrusted_digest_and_foreign_workspace_without_overwrite_or_activation(self):
        wrong_digest = self.root / "wrong-digest"
        self.assertEqual(self.assert_rejected(self.migrate(wrong_digest, manifest_sha="0" * 64)),
                         "SOURCE_MANIFEST_MISMATCH")
        self.assertFalse(wrong_digest.exists())

        live_destination = self.data / "would-activate"
        self.assertEqual(self.assert_rejected(self.migrate(live_destination)), "MIGRATION_DESTINATION_WORKSPACE")
        self.assertFalse(live_destination.exists())

        protected = self.root / "existing"
        protected.mkdir()
        (protected / "sentinel.txt").write_bytes(b"existing caller data")
        prior = inventory(protected)
        self.assertEqual(self.assert_rejected(self.migrate(protected)), "OUTPUT_EXISTS")
        self.assertEqual(inventory(protected), prior)

        foreign = self.root / "relabeled-copy"
        shutil.copytree(self.source, foreign)
        manifest_path = foreign / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        manifest["workspace_id"] = "f" * 32
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
        before = inventory(foreign)
        output = self.root / "wrong-workspace"
        self.assertEqual(self.assert_rejected(self.migrate(output, source=foreign, manifest_sha=digest(manifest_path))),
                         "MIGRATION_CONTEXT_MISMATCH")
        self.assertFalse(output.exists())
        self.assertEqual(inventory(foreign), before)
        self.assert_source_unchanged()


if __name__ == "__main__":
    unittest.main()
