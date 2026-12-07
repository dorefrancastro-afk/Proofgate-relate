"""Reopen the native PG-11 selector fixture through the PG-13 reader."""

from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate_graph.history import Ref
from proofgate_graph.schema_v2 import read_graph
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits
from proofgate_proposals.pack_actions import read_action
from proofgate_revalidation.pack_original_verify import _inspect_prior_verify
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_document_core as document
from test_pg11_native_selector_chain import INDEX_END, run_selector_chain_verify, selector_chain_sources


def _closed_snapshot(case, action):
    info = case.info
    with SessionCatalog(case.root) as lease:
        path = lease.store_path(info.session_id, existing=True)
        with VersionedStore._open(path, read_only=True) as native:
            VersionedStore.check_workspace(native, info.session_id, info.workspace_id)
            (row,) = native.execute(
                "MATCH (a:Action {workspace_id:$workspace,session_id:$session,action_id:$action})"
                "-[:VERIFIED_BY]->(d:Decision) "
                "RETURN a.current_decision_id AS current, properties(d) AS saved",
                {"workspace": info.workspace_id, "session": info.session_id, "action": action.action_id},
            ).data()
            graph = read_graph(native.execute, info.session_id, info.workspace_id, preview=True)
            return row, graph.summary(), graph.ledger()


def _read_prior(testcase, case, action, instants):
    # Reopen the exact bytes on a disposable copy. Relate may alter physical
    # housekeeping bytes when opening the normal owner connection.
    origin = case.info.store_path
    with TemporaryDirectory(dir=case.root.parent, prefix="selector-original-read-") as directory:
        root = Path(directory) / "workspace"
        copytree(case.root, root)
        copied = root / origin.relative_to(case.root)
        testcase.assertEqual(sha256(copied.read_bytes()).digest(), sha256(origin.read_bytes()).digest())
        with SessionCatalog(root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            session = runtime.open()
            try:
                store = runtime.store
                catalog = store.versioned_catalog(session.workspace_id)
                with store._read_transaction():
                    reader = EvidenceReader(store)
                    reopened = read_action(catalog, action.action_id, action.scope_id)
                    cutoff = reader.cutoff()
                    return tuple(
                        _inspect_prior_verify(catalog, reader, reopened, WorkCut(at, cutoff),
                                              case.settings.anchors, PackImpactLimits())
                        for at in instants
                    )
            finally:
                runtime.close()


class NativeSelectorHistoryTests(unittest.TestCase):
    def test_reopened_chain_keeps_original_cut_at_the_exclusive_bound(self):
        case, action, verify = run_selector_chain_verify(self)
        self.assertEqual(verify.status, "VALIDATED")
        before = _closed_snapshot(case, action)
        origin_digest = sha256(case.info.store_path.read_bytes()).digest()
        row, _, ledger = before
        saved = row["saved"]
        self.assertEqual((row["current"], saved["decision_id"]), (verify.decision_id, verify.decision_id))
        self.assertEqual((ledger["receipts"], ledger["effects"], ledger["idempotency_keys"]), (0, 0, 0))
        raw = saved["evaluation_contract_json"]
        self.assertEqual(sha256(raw.encode()).hexdigest(), saved["evaluation_contract_sha256"])
        proof = json.loads(raw)
        temporal = proof["verify_temporal_evidence"]
        diagnostic = proof["verify_selector_chain_diagnostics"]
        self.assertEqual((temporal["version"], temporal["reuse_evidence"]), (2, "INCOMPLETE"))
        self.assertEqual((diagnostic["version"], diagnostic["reuse_evidence"]), (2, "INCOMPLETE"))
        self.assertEqual(diagnostic["cut"], temporal["cut"])
        self.assertEqual(diagnostic["decision"], {"label": "Decision", "id": verify.decision_id})

        bound = utc_time(INDEX_END)
        before_bound, at_bound = _read_prior(self, case, action, (bound - timedelta(microseconds=1), bound))
        self.assertEqual(sha256(case.info.store_path.read_bytes()).digest(), origin_digest)
        self.assertEqual(_closed_snapshot(case, action), before)
        cut = WorkCut(document.T0, saved["knowledge_cutoff_sequence"])
        self.assertEqual(temporal["cut"], {
            "workspace_id": case.info.workspace_id, "session_id": case.info.session_id,
            "scope_id": action.scope_id, "effective_at": saved["effective_at"],
            "knowledge_cutoff_sequence": cut.recorded_sequence,
        })
        expected_sources = tuple((Ref("SourceVersion", source.source_version_id), source.content_hash)
                                 for source in selector_chain_sources())
        direct_rule = next(row for row in temporal["rules"] if row["rule_id"] == "exact_document_review")

        for result, state in ((before_bound, "BEFORE_OBSERVED_BOUND"), (at_bound, "RECHECK_DUE")):
            with self.subTest(state=state):
                self.assertEqual((result.status, result.temporal_status, result.selector_chain_status),
                                 ("MATCHED_INCOMPLETE", "MATCHED", "MATCHED"))
                self.assertEqual((result.decision_id, result.cut), (verify.decision_id, cut))
                self.assertEqual(
                    (result.target.action_id, result.target.revision_id, result.target.action_revision,
                     result.target.payload_hash),
                    (action.action_id, action.revision_id, action.action_revision, action.payload_hash),
                )
                registry, review = result.selector_chains
                for chain, name, sources in (
                    (registry, "document_registry", expected_sources[1:]),
                    (review, "document_review", expected_sources),
                ):
                    self.assertEqual((chain.evidence_type, chain.status, chain.recheck_at),
                                     (name, state, INDEX_END))
                    self.assertIsNone(chain.reason)
                    self.assertEqual(tuple((source.reference, source.sha256) for source in chain.sources), sources)
                self.assertEqual(registry.rule_bindings, ())
                (binding,) = review.rule_bindings
                self.assertEqual((binding.rule_id, binding.rule_version, binding.pack_digest),
                                 ("exact_document_review", 1, action.pack_digest))
                self.assertEqual((binding.anchor.decision.id, binding.anchor.check.id, binding.coverage_sha256),
                                 (verify.decision_id, direct_rule["check_id"], direct_rule["coverage_sha256"]))


if __name__ == "__main__":
    unittest.main()
