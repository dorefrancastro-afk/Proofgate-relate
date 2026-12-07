"""Project causal routes from an original native VERIFY without requiring a time bound."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate.demo_v2_publication import _reference_action
from proofgate_evaluation.coordinator import _grant
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest
from proofgate_revalidation.pack_original_verify import _native_grant_digests
from proofgate_revalidation.pack_shadow import _reference
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_document_core as document
import test_pg11_native_selector_chain as chain
from test_pg13_native_selector_history import _closed_snapshot


def _review_reference(root, case, action):
    """Use only the existing fixture VERIFY grant inside a native read transaction."""
    with SessionCatalog(root) as lease:
        runtime = _SessionRuntime(lease, VersionedStore)
        session = runtime.open()
        try:
            store = runtime.store
            catalog = store.versioned_catalog(session.workspace_id)
            with store._read_transaction():
                reader = EvidenceReader(store)
                cut = WorkCut(utc_time(chain.INDEX_END), reader.cutoff())
                scope = action.scope_id
                anchors = case.settings.anchors
                source = case.settings.authority_sources[document.AUTHOR, scope]
                context = TrustedContext(session.workspace_id, session.session_id, document.AUTHOR,
                                         frozenset({scope}), "VERIFY")
                grants = _grant(reader, source, document.AUTHOR, "VERIFY", scope,
                                cut.effective_at, cut.recorded_sequence, anchors)
                authority = _native_grant_digests(
                    catalog, (Ref("SourceVersion", identity) for identity in grants), scope,
                )
                request = PackImpactRequest("fixture-selector-route-report", scope, action.pack_id, cut)
                reference, _ = _reference(
                    catalog, reader, anchors, context, cut, request, action.action_id, PackImpactLimits(), authority,
                )
                return reference
        finally:
            runtime.close()


def _path_wire(path):
    return [{
        "source": {"label": source_label, "id": source},
        "relation": relation,
        "target": {"label": target_label, "id": target},
    } for source_label, source, relation, target_label, target in path]


class NativeHistoricalSelectorRoutesTests(unittest.TestCase):
    def test_original_native_routes_survive_no_temporal_bound_and_read_only_projection(self):
        case, action, verify = chain.run_selector_chain_verify(self, index_end=None)
        self.assertEqual(verify.status, "VALIDATED")
        origin = case.info.store_path
        digest = sha256(origin.read_bytes()).digest()
        original = _closed_snapshot(case, action)
        row, _, ledger = original
        decision = row["saved"]
        proof = json.loads(decision["evaluation_contract_json"])
        (check_id, check_row_sha256), = proof["checks"]
        (coverage,) = proof["verify_rule_coverage"]["rules"]

        with TemporaryDirectory(dir=case.root.parent, prefix="pg16-selector-routes-") as temporary:
            root = Path(temporary) / "workspace"
            copytree(case.root, root)
            self.assertEqual(sha256((root / origin.relative_to(case.root)).read_bytes()).digest(), digest)
            reference = _review_reference(root, case, action)
        pack, cut = chain.selector_chain_pack(), reference.expected_coverage.cut
        report = _reference_action(reference, pack, cut)

        self.assertEqual(sha256(origin.read_bytes()).digest(), digest)
        self.assertEqual(_closed_snapshot(case, action), original)
        self.assertEqual(row["current"], verify.decision_id)
        self.assertEqual((ledger["idempotency_keys"], ledger["receipts"], ledger["effects"]), (0, 0, 0))
        self.assertEqual((report["action_id"], report["revision_id"], report["payload_hash"]),
                         (action.action_id, action.revision_id, action.payload_hash))
        (check,) = report["checks"]
        self.assertEqual((check["outcome"], check["schedule"], check["rule_coverage"]["status"]),
                         ("PASS", "RECOMPUTE", "STABLE"))
        self.assertEqual(check["historical_selector_chains"], {
            "status": "INCOMPLETE", "original_verify": None, "chains": [],
        })

        routed = check["historical_selector_routes"]
        self.assertEqual(routed["status"], "OBSERVED")
        self.assertNotEqual(decision["effective_at"], check["rule_coverage"]["expected_current"]["cut"]["effective_at"])
        self.assertEqual(routed["original_verify"], {
            "decision_id": verify.decision_id, "check_id": check_id, "check_row_sha256": check_row_sha256,
            "rule_sha256": proof["planned_inputs"][0]["rule_sha256"], "rule_version": 1,
            "pack_digest": decision["pack_digest"], "coverage_sha256": coverage["coverage_sha256"],
            "verify_paths_sha256": sha256(document.canonical(proof["paths"])).hexdigest(),
            "cut": {
                "effective_at": decision["effective_at"],
                "knowledge_cutoff_sequence": str(decision["knowledge_cutoff_sequence"]),
            },
        })
        self.assertEqual(routed["dependencies"], proof["selector_dependencies"])
        self.assertEqual(
            [(item["depth"], item["child"]["id"], item["parent"]["id"]) for item in routed["dependencies"]],
            [(0, chain.REVIEW_ID, chain.REGISTRY_ID), (1, chain.REGISTRY_ID, chain.INDEX_ID)],
        )
        prefix = [
            ["Action", action.action_id, "VERIFIED_BY", "Decision", verify.decision_id],
            ["Decision", verify.decision_id, "DEPENDS_ON", "CheckResult", check_id],
        ]
        sources = {chain.REVIEW_ID, chain.REGISTRY_ID, chain.INDEX_ID}
        expected = [_path_wire(route) for route in proof["paths"]
                    if len(route) == 3 and route[:2] == prefix
                    and route[-1][:4] == ["CheckResult", check_id, "DEPENDS_ON", "SourceVersion"]
                    and route[-1][4] in sources]
        self.assertEqual({path[-1]["target"]["id"] for path in expected}, sources)
        self.assertEqual(routed["paths"], expected)

        prior = reference.prior_verify
        (observation,) = prior.selector_routes
        paths = observation.paths
        anchor = observation.binding.anchor
        wrong_decision = replace(anchor, decision=Ref("Decision", "a" * 32))
        wrong_cut = replace(anchor, cut=replace(anchor.cut, knowledge_cutoff_sequence=0))
        withheld = {"status": "INCOMPLETE", "original_verify": None, "dependencies": [], "paths": []}
        cases = {
            "absent": (),
            "missing source route": (replace(observation, paths=paths[:-1]),),
            "duplicated source route": (replace(observation, paths=paths[:-1] + paths[:1]),),
            "duplicated rule": (observation, observation),
            "other original decision": (replace(observation, binding=replace(observation.binding,
                                                                           anchor=wrong_decision)),),
            "other original cut": (replace(observation, binding=replace(observation.binding, anchor=wrong_cut)),),
        }
        for reason, observations in cases.items():
            with self.subTest(reason=reason):
                altered = replace(reference, prior_verify=replace(prior, selector_routes=observations))
                (row,) = _reference_action(altered, pack, cut)["checks"]
                self.assertEqual(row, check | {"historical_selector_routes": withheld})
