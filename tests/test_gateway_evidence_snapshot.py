"""Verify evidence reuse inside a command and fresh authorization on the next command."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate.replay_runtime import ReplayFailure, ReplayRuntime, create_session
from proofgate.replay_seed import load_fixture, seed_replay
from proofgate_benchmark.native import _binding
from proofgate_execution import ExecuteActionCommand, ExecutionCoordinator, RecoverExecution
from proofgate_execution.changes import RevokeSource
from proofgate_graph.history import Ref
from proofgate_resolution.storage import EvidenceReader


class ExecutionEvidenceSnapshotTests(unittest.TestCase):
    def test_warm_owner_rechecks_revocations_and_reopens_one_receipt(self):
        bundle = load_fixture()
        with TemporaryDirectory() as temp:
            root = Path(temp)
            _, session = create_session(root)
            runtime = ReplayRuntime(root, session.session_id, bundle)
            rows = seed_replay(runtime, bundle, "policy-change")
            beta = (*_binding(rows["OC102"]), "fc-beta")
            alfa = (*_binding(rows["OC101"]), "fc-alfa")
            reads = []
            load = EvidenceReader.events

            def record(reader, cutoff):
                reads.append((reader, cutoff))
                return load(reader, cutoff)

            with runtime.worker(ExecutionCoordinator) as owner:
                with patch.object(EvidenceReader, "events", record):
                    created = runtime.send(owner, ExecuteActionCommand(*beta))
                self.assertEqual(created.effect_outcome, "CREATED")
                self.assertGreater(len(reads), 0)
                self.assertEqual(len(reads), len(set(reads)))
                with self.assertRaises(ReplayFailure) as rejected:
                    runtime.send(owner, ExecuteActionCommand(*beta), actor="agent")
                self.assertEqual(rejected.exception.code, "UNAUTHORIZED")
                runtime.set_time(bundle.base["clock"]["t1"])
                runtime.send(owner, RevokeSource(Ref("SourceVersion", "certificate-supplier-a-v1")), actor="publisher")
                blocked = runtime.send(owner, ExecuteActionCommand(*alfa))
                self.assertEqual((blocked.effect_outcome, blocked.receipt), ("NONE", None))
                self.assertIn("CERTIFICATE_REVOKED", blocked.decision.decision.reason_codes)
            with runtime.worker(ExecutionCoordinator) as fresh:
                recovered = runtime.send(fresh, RecoverExecution(*beta))
                self.assertEqual((recovered.effect_outcome, recovered.receipt), ("EXISTING", created.receipt))
