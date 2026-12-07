"""Compare expected selector coverage with the original native VERIFY in the private reference."""

from hashlib import sha256
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.coordinator import _SessionRuntime
from proofgate_evaluation.coordinator import _grant
from proofgate_graph.history import Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_impact.pack_impact import PackImpactLimits, PackImpactRequest
from proofgate_revalidation.pack_original_verify import _native_grant_digests
from proofgate_revalidation.pack_shadow import _reference
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut

import test_pg11_document_core as document
import test_pg11_native_selector_chain as chain
import test_pg13_native_selector_history as history


class ReferenceSelectorCoverageTests(TestCase):
    def test_unchanged_selector_coverage_is_stable_and_recomputes(self):
        case, action, verify = chain.run_selector_chain_verify(self)
        self.assertEqual(verify.status, "VALIDATED")
        origin = case.info.store_path
        digest = sha256(origin.read_bytes()).digest()
        before = history._closed_snapshot(case, action)

        with TemporaryDirectory(dir=case.root.parent, prefix="selector-reference-") as directory:
            root = Path(directory) / "workspace"
            copytree(case.root, root)
            copied = root / origin.relative_to(case.root)
            self.assertEqual(sha256(copied.read_bytes()).digest(), digest)
            with SessionCatalog(root) as lease:
                runtime = _SessionRuntime(lease, VersionedStore)
                session = runtime.open()
                try:
                    store = runtime.store
                    catalog = store.versioned_catalog(session.workspace_id)
                    with store._read_transaction():
                        reader = EvidenceReader(store)
                        cut = WorkCut(document.T0, reader.cutoff())
                        # Exercise only the reference primitive with its existing
                        # VERIFY authority. No impact request is admitted or dispatched.
                        scope = action.scope_id
                        context = TrustedContext(session.workspace_id, session.session_id, document.AUTHOR,
                                                 frozenset({scope}), "VERIFY")
                        anchors = case.settings.anchors
                        source = case.settings.authority_sources[document.AUTHOR, scope]
                        grants = _grant(reader, source, document.AUTHOR, "VERIFY", scope,
                                        cut.effective_at, cut.recorded_sequence, anchors)
                        authority = _native_grant_digests(
                            catalog, (Ref("SourceVersion", identity) for identity in grants), scope,
                        )
                        request = PackImpactRequest("fixture-selector-reference", scope, action.pack_id, cut)
                        reference, checks = _reference(
                            catalog, reader, anchors, context, cut, request, action.action_id, PackImpactLimits(),
                            authority,
                        )
                finally:
                    runtime.close()

        self.assertEqual(sha256(origin.read_bytes()).digest(), digest)
        self.assertEqual(history._closed_snapshot(case, action), before)
        self.assertEqual(reference.prior_verify.decision_id, verify.decision_id)
        expected = reference.expected_coverage
        self.assertTrue(expected.complete)
        self.assertEqual(expected.coverage_version, 2)
        self.assertEqual(tuple(item.parent.id for item in expected.selector_dependencies),
                         (chain.REGISTRY_ID, chain.INDEX_ID))
        (comparison,) = reference.coverage_comparison
        self.assertEqual((comparison.rule_id, comparison.status), ("exact_document_review", "STABLE"))
        self.assertEqual(comparison.historical_sha256, comparison.expected_current_sha256)
        self.assertIsNotNone(comparison.historical_sha256)
        self.assertEqual(checks, (expected.checks[0].check.id,))
        self.assertEqual(tuple(step.status for step in reference.rule_schedule.steps), ("RECOMPUTE",))
