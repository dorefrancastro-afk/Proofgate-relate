"""Check the isolated publication owner, its native decisions and its filesystem commit boundary."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate.commands import CommandRejected
from proofgate_execution.local_publication import _commit_publication, digest
from scripts import fc_domain_context as ctx
from scripts import fc_domain_demo as gate


class LocalPublicationTests(unittest.TestCase):
    def root(self, domain, **kwargs):
        root = Path(self.enterContext(TemporaryDirectory())) / "workspace"
        gate.operate("init", root, domain, **kwargs)
        return root

    def test_two_domains_revalidate_and_recover_after_reopening(self):
        for domain in ("devops", "document"):
            with self.subTest(domain=domain):
                root = self.root(domain)
                old = gate.operate("verify", root, domain)
                self.assertEqual(old["decision"], "VALIDATED")
                gate.operate("change", root, domain, state="invalid")
                blocked = gate.operate("execute", root, domain)
                self.assertEqual(blocked["decision"], "BLOCKED")
                self.assertEqual(gate.operate("recover", root, domain)["status"], "ABSENT")
                if domain == "document":
                    with self.assertRaisesRegex(CommandRejected, "PAYLOAD_CHANGED"):
                        gate.operate("execute", root, domain, expected=old["payload_sha256"])
                self.assertEqual(list((root / "release").iterdir()), [])
                gate.operate("change", root, domain, state="valid")
                with ThreadPoolExecutor(max_workers=3) as workers:
                    replies = list(workers.map(lambda _: gate.operate("execute", root, domain), range(3)))
                self.assertEqual(sorted(r["status"] for r in replies), ["CREATED", "EXISTING", "EXISTING"])
                receipt = replies[0]["receipt"]
                self.assertTrue(all(reply["receipt"] == receipt for reply in replies))
                self.assertEqual(gate.operate("recover", root, domain)["receipt"], receipt)
                folder, = list((root / "release").iterdir())
                self.assertEqual(digest((folder / receipt["file"]).read_bytes()), receipt["artifact_sha256"])
                with ctx.native(root) as (_, catalog, _):
                    self.assertEqual(catalog._execute("MATCH (r:JuryLocalReceipt)-[:AUTHORIZED_BY]->"
                                     "(p:JuryPublicationAuthorization)-[:DEPENDS_ON]->(d:Decision) "
                                     "RETURN count(r) AS n"), [{"n": 1}])

    def test_crash_before_publication_cannot_resume_stale_decision(self):
        root = self.root("devops")
        with patch("proofgate_execution.local_publication.os.rename", side_effect=OSError("interrupted")):
            with self.assertRaisesRegex(OSError, "interrupted"):
                gate.operate("execute", root, "devops")
        self.assertFalse(list((root / "release").iterdir()))
        gate.operate("change", root, "devops", state="invalid")
        self.assertEqual(gate.operate("execute", root, "devops")["decision"], "BLOCKED")
        self.assertEqual(gate.operate("recover", root, "devops")["status"], "ABSENT")

    def test_response_loss_after_atomic_effect_recovers_graph_index(self):
        root = self.root("document")
        with patch.object(gate, "corroborate", side_effect=OSError("lost response")):
            with self.assertRaisesRegex(OSError, "lost response"):
                gate.operate("execute", root, "document")
        existing = gate.operate("recover", root, "document")
        self.assertEqual(existing["status"], "EXISTING")
        self.assertEqual(gate.operate("execute", root, "document")["receipt"], existing["receipt"])
        folder, = list((root / "release").iterdir())
        (folder / "document.txt").write_bytes(b"changed")
        with self.assertRaisesRegex(CommandRejected, "CORRUPT_PUBLICATION"):
            gate.operate("recover", root, "document")

    def test_relocated_or_duplicated_release_is_not_a_canonical_effect(self):
        from shutil import copytree
        root = self.root("document")
        receipt = gate.operate("execute", root, "document")["receipt"]
        target = root / "release" / receipt["effect_id"]
        other = root / "release" / ("1" * 64)
        target.rename(other)
        with self.assertRaisesRegex(CommandRejected, "MISBOUND_PUBLICATION"):
            gate.operate("recover", root, "document")
        copytree(other, target)
        with self.assertRaisesRegex(CommandRejected, "MISBOUND_PUBLICATION"):
            gate.operate("execute", root, "document")

    def test_noncanonical_receipt_bytes_and_orphan_graph_index_are_rejected(self):
        root = self.root("document")
        receipt = gate.operate("execute", root, "document")["receipt"]
        path = root / "release" / receipt["effect_id"] / "receipt.json"
        original = path.read_bytes()
        path.write_bytes(b"{ " + original[1:])
        with self.assertRaisesRegex(CommandRejected, "CORRUPT_PUBLICATION"):
            gate.operate("recover", root, "document")
        path.write_bytes(original)
        with ctx.native(root) as (store, catalog, _):
            with store._transaction():
                catalog._execute("MATCH (:JuryLocalReceipt)-[e:AUTHORIZED_BY]->(:JuryPublicationAuthorization) DELETE e")
        with self.assertRaisesRegex(CommandRejected, "UNPROVEN_LOCAL_RECEIPT"):
            gate.operate("recover", root, "document")

    def test_direct_writer_rejects_unproven_decision_and_input_tampering(self):
        root = self.root("devops")
        with ctx.native(root) as (_, catalog, _):
            with self.assertRaisesRegex(CommandRejected, "UNPROVEN_LOCAL_RECEIPT"):
                _commit_publication(root, catalog, {"decision_id": "missing", "action_id": "fake",
                                    "payload_sha256": "0" * 64}, b"invalid")
        env = gate.operate("inspect", root, "devops")
        path = root / "inputs" / env["artifact_sha256"]
        path.write_bytes(b"wrong")
        with self.assertRaisesRegex(CommandRejected, "ARTIFACT_MISMATCH"):
            gate.operate("execute", root, "devops")
        self.assertFalse(list((root / "release").iterdir()))

    def test_expired_scoped_authority_and_changed_key_bindings_fail_closed(self):
        root = self.root("document")
        old = gate.operate("execute", root, "document", key="owner-key")
        gate.operate("change", root, "document", state="invalid")
        gate.operate("change", root, "document", state="valid")
        with self.assertRaisesRegex(CommandRejected, "IDEMPOTENCY_KEY_CONFLICT"):
            gate.operate("execute", root, "document", key="owner-key")
        later = ctx.now() + timedelta(days=2)
        with patch.object(ctx, "now", return_value=later):
            with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"):
                gate.operate("execute", root, "document")
        self.assertEqual(len(list((root / "release").iterdir())), 1)
        self.assertEqual(old["status"], "CREATED")

    def test_pinned_transitive_snapshots_govern_actual_local_lockfile(self):
        from proofgate import fc_transitive
        for artifact, expected in zip(fc_transitive.ARTIFACTS, ("CREATED", "BLOCKED", "CREATED"), strict=True):
            with self.subTest(artifact=artifact):
                root = self.root("devops", artifact_id=artifact)
                self.assertEqual(gate.operate("verify", root, "devops")["decision"], "VALIDATED")
                gate.operate("change", root, "devops", state="invalid")
                result = gate.operate("execute", root, "devops")
                self.assertEqual(result["status"], expected)
                if expected == "CREATED":
                    folder, = list((root / "release").iterdir())
                    self.assertEqual((folder / "artifact.json").read_bytes(), fc_transitive.snapshot(artifact))
                else:
                    self.assertFalse(list((root / "release").iterdir()))
                with self.assertRaisesRegex(CommandRejected, "CANNOT_ROLL_BACK_PUBLIC_ADVISORY"):
                    gate.operate("change", root, "devops", state="valid")
