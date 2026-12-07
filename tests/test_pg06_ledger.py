"""Reject inconsistent idempotency rows in detached native migration fixtures."""

from dataclasses import replace
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from proofgate.storage import RelateStore
from proofgate_evidence.integrity import MANIFEST, STORE, write_json
from proofgate_execution.ledger import KeyBinding

from test_pg06_migrate_copy import command, digest, inventory


def successful(process):
    if process.returncode:
        raise AssertionError((process.stdout + process.stderr).decode(errors="replace"))
    return json.loads(process.stdout)


class MigrationLedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = cls.enterClassContext(TemporaryDirectory(prefix="pg06-native-key-"))
        cls.root = Path(directory).resolve()
        operating = cls.root / "synthetic-operating"
        demo = successful(command("demo", "--scenario", "policy-change", "--mode", "replay",
                                  "--data-dir", operating))
        (receipt,) = demo["receipts"]
        cls.original = cls.root / "pristine-dossier"
        successful(command("export", "--data-dir", operating, "--decision-id", receipt["decision_id"],
                           "--output", cls.original))
        cls.pristine = inventory(cls.original)
        cls.held_action = demo["orders"]["OC101"]["action_id"]
        cls.session = demo["session_id"]

    def migrate(self, source, output):
        return command("migrate-copy", "--input-bundle", source, "--manifest-sha256",
                       digest(source / MANIFEST), "--output", output)

    def key_for_held_action(self, connection):
        (row,) = connection.execute(
            "MATCH (k:ExecutionKey {session_id:$session, action_id:$action}) "
            "RETURN properties(k) AS binding",
            {"session": self.session, "action": self.held_action},
        ).data()
        fields = row["binding"].copy()
        fingerprint = fields.pop("fingerprint")
        binding = KeyBinding(**fields)
        self.assertEqual(binding.fingerprint, fingerprint)
        return binding

    def corrupt_owned_copy(self, name, alter):
        source = self.root / f"source-{name}"
        shutil.copytree(self.original, source)
        store = source / STORE
        with RelateStore._open(store) as connection:
            key = self.key_for_held_action(connection)
            changed = alter(key)
            affected = connection.execute(
                "MATCH (k:ExecutionKey {session_id:$session, key_hash:$key}) "
                "SET k += $changes RETURN properties(k) AS binding",
                {"session": self.session, "key": key.key_hash, "changes": changed},
            ).data()
            self.assertEqual(len(affected), 1)
            self.assertEqual({field: affected[0]["binding"][field] for field in changed}, changed)
        manifest = source / MANIFEST
        document = json.loads(manifest.read_bytes())
        (entry,) = [entry for entry in document["files"] if entry["path"] == STORE]
        entry.update(size_bytes=store.stat().st_size, sha256=digest(store))
        write_json(manifest, document, replace=True)
        return source

    def assert_rejected(self, name, alter):
        source = self.corrupt_owned_copy(name, alter)
        frozen_copy = inventory(source)
        output = self.root / f"output-{name}"
        failure = self.migrate(source, output)
        result = json.loads(failure.stdout)
        with self.subTest(assertion="rejection"):
            self.assertEqual(failure.returncode, 1, (failure.stdout + failure.stderr).decode(errors="replace"))
            self.assertEqual((result["status"], result["error"]["code"]),
                             ("error", "MIGRATION_SOURCE_LEDGER_INTEGRITY"))
        with self.subTest(assertion="no preview publication"):
            self.assertFalse(output.exists())
        self.assertEqual(inventory(source), frozen_copy)
        self.assertEqual(inventory(self.original), self.pristine)

    def test_migration_keeps_valid_held_key_without_a_receipt(self):
        output = self.root / "valid-preview"
        result = successful(self.migrate(self.original, output))
        self.assertEqual(result["ledger_after"], result["ledger_before"])
        self.assertEqual({field: result["ledger_before"][field] for field in
                          ("receipts", "effects", "idempotency_keys")},
                         {"receipts": 1, "effects": 1, "idempotency_keys": 2})
        with RelateStore._open(output / STORE, read_only=True) as connection:
            binding = self.key_for_held_action(connection)
            self.assertEqual(binding.action_id, self.held_action)
            rows = connection.execute(
                "MATCH (a:Action {session_id:$session, action_id:$action})-[:HAS_RECEIPT]->(r:ExecutionReceipt) "
                "RETURN r.receipt_id AS receipt",
                {"session": self.session, "action": self.held_action},
            ).data()
        self.assertEqual(rows, [])
        self.assertEqual(inventory(self.original), self.pristine)

    def test_migration_rejects_fingerprint_mismatch_for_held_key(self):
        self.assert_rejected("fingerprint", lambda key: {"fingerprint": "0" * 64})

    def test_migration_rejects_incompatible_key_revision_and_payload(self):
        for field, alter in (
            ("revision", lambda key: replace(key, action_revision=key.action_revision + 1)),
            ("payload", lambda key: replace(key, payload_hash="0" * 64)),
        ):
            with self.subTest(field=field):
                self.assert_rejected(field, lambda key: alter(key).record())
