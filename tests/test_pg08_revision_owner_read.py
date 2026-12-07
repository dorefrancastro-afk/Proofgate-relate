"""Read exact revision ownership from the sealed neutral Relate fixture."""

from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import SessionInfo
from proofgate.session_read import _read_current_session
from proofgate_graph.versioned import VersionedCatalog
from proofgate_proposals.pack_actions import read_action


_FIXTURE = os.environ.get("PROOFGATE_PG08_SEALED_REVISION_PAIR")
_STORE = "b1f38e280ff24e4a88c07e6d80777e0a.rl"
_REPORT = "8ae3273046214b909cf060506b12dd55.json"
_STORE_SHA = "35a533bf274000001521c5fa995f77263dae2fd5b6bfc48b370a7795fa9fc7a4"
_REPORT_SHA = "6d164c8e7a26e6652b9bb191f15d57c04c92ac1c00ff17bb98d10c904ba21f79"


@unittest.skipUnless(_FIXTURE, "sealed revision fixture not provisioned")
class RevisionOwnerReadTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(_FIXTURE)
        source = self.root / _STORE
        report_path = self.root / "reports" / _REPORT
        self.assertEqual(sha256(source.read_bytes()).hexdigest(), _STORE_SHA)
        raw = report_path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), _REPORT_SHA)
        report = json.loads(raw)
        self.assertEqual(report["evidence_origin"], "fictional_fixture")
        self.session = SessionInfo(report["session_id"], source, "full", 1, report["workspace_id"])
        self.scope = report["scope_id"]
        self.prior = report["baseline"]["A1"]
        self.current = report["targeted_verification"]["A2_with_support"]
        self.addCleanup(lambda: self.assertEqual(sha256(source.read_bytes()).hexdigest(), _STORE_SHA))
        self.addCleanup(lambda: self.assertEqual(sha256(report_path.read_bytes()).hexdigest(), _REPORT_SHA))

    def read(self, subject, *, observation=None, scope=None):
        scope = self.scope if scope is None else scope
        with SessionCatalog(self.root)._read_existing_lease() as lease:
            with _read_current_session(lease, self.session) as (native, _):
                store = SimpleNamespace(_session_id=self.session.session_id, _in_transaction=native._transaction_open(),
                                        _execute=native.execute)
                catalog = VersionedCatalog(store, self.session.workspace_id)
                if observation is None:
                    return read_action(catalog, subject["action_id"], scope)
                execute = catalog._execute

                def observe(query, **parameters):
                    return observation(query, execute(query, **parameters))

                with patch.object(catalog, "_execute", side_effect=observe):
                    return read_action(catalog, subject["action_id"], scope)

    def test_native_revisions_keep_their_exact_owners_and_payloads(self):
        observed = []
        for expected in (self.prior, self.current):
            action = self.read(expected)
            self.assertEqual((action.action_id, action.revision_id, action.action_revision, action.payload_hash),
                             (expected["action_id"], expected["revision_id"], expected["action_revision"],
                              expected["payload_hash"]))
            observed.append(action)
        self.assertEqual(observed[1].previous_action_id, observed[0].action_id)
        self.assertEqual(observed[0].state, "CANCELLED")
        with self.assertRaisesRegex(CommandRejected, "REFERENCE_MISSING"):
            self.read(self.current, scope="OTHER")

    def test_rejects_absent_discordant_or_duplicate_incoming_owner(self):
        for case in ("absent", "discordant", "duplicate"):
            with self.subTest(case=case):
                def observe_owner(query, rows):
                    if "AS same_owner" not in query:
                        return rows
                    [row] = rows
                    self.assertIs(row["same_owner"], True)
                    if case == "duplicate":
                        return [row, row | {"same_owner": False}]
                    return [row | {"same_owner": None if case == "absent" else False}]

                with self.assertRaisesRegex(CommandRejected, "INTEGRITY_ERROR"):
                    self.read(self.current, observation=observe_owner)
