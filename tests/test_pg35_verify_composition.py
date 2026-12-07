"""Check the existing VERIFY composition with inert storage and persistence."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch, sentinel

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, SessionInfo
from proofgate_evaluation import pack_preparation
from proofgate_graph.source_binding import RevisionBinding
from proofgate_packs import catalog
from proofgate_proposals.pack_actions import PackAction
from proofgate_resolution.pg35_admissions import OwnerEvidenceAdmissions


class VerifyCustodyCompositionTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 29, tzinfo=timezone.utc)
        self.workspace = "1" * 32
        self.session = "fixture-session"
        self.scope = "DOCUMENTS"
        self.actor = "fictional-operator"
        self.binding = RevisionBinding(
            "17", "example/fiction", "document-release", "2" * 40, "3" * 40,
            "4" * 64, "5" * 64, "fixture-config", "review",
        )
        body = {"target": self.binding.target, "commit": self.binding.commit_sha,
                "artifact_digest": self.binding.artifact_sha256, "config_revision": self.binding.config_revision,
                "environment": self.binding.environment}
        raw = json.dumps({"action_type": "review_document", "schema_id": "document", "schema_version": 1,
                          "payload": body}, sort_keys=True, separators=(",", ":"))
        self.action = PackAction("fictional", 1, "6" * 64, self.scope, "review_document", "document", 1,
                                 raw, sha256(raw.encode()).hexdigest(), self.workspace, self.session,
                                 "fictional-action", "fictional-proposal", "fictional-revision", 1,
                                 "PROPOSED", None)
        self.admissions = OwnerEvidenceAdmissions(self.workspace, self.session, self.scope, (), ())
        self.target = catalog.VerifyEvidenceTarget(
            self.workspace, self.session, self.scope, self.action.action_id, self.action.revision_id,
            self.action.action_revision, self.action.payload_hash, self.binding,
        )
        self.command = catalog.VerifyPackAction(self.action.action_id, 1, self.action.payload_hash, self.scope)
        self.context = TrustedContext(self.workspace, self.session, self.actor, frozenset({self.scope}), "VERIFY")

    def owner(self, targets, admissions):
        path = Path(__file__).resolve()
        settings = catalog.CatalogSettings(
            CoordinatorConfig(path), lambda: self.now, {(self.actor, self.scope): "fixture-grant"}, (),
            owner_admissions=admissions, verify_evidence_targets=targets,
        )
        owner = catalog.CatalogCoordinator(settings, Mock(side_effect=AssertionError("store must remain inert")))
        owner._state = Lifecycle.READY
        owner._session = SessionInfo(self.session, path, "full", 0, self.workspace)
        return owner

    def run_inert(self, owner, command=None):
        store = SimpleNamespace(_in_transaction=False)

        @contextmanager
        def transaction():
            self.assertFalse(store._in_transaction)
            store._in_transaction = True
            try:
                yield
            finally:
                store._in_transaction = False

        store._transaction = transaction
        native = SimpleNamespace(_store=store, _context={"workspace": self.workspace, "session": self.session})
        store.versioned_catalog = Mock(return_value=native)
        reader = Mock(store=store)
        reader.cutoff.return_value = 7
        reader.events.return_value = []
        runtime = SimpleNamespace(workspace_id=self.workspace, store=store)
        reply = owner.submit(CommandEnvelope("fixture-verify", self.session, command or self.command), self.context)
        with ExitStack() as patches:
            def mock(target, **kwargs):
                return patches.enter_context(patch(target, **kwargs))

            mock("proofgate_packs.catalog.EvidenceReader", return_value=reader)
            mock("proofgate_evaluation.pack_preparation.EvidenceReader", return_value=reader)
            mock("proofgate_packs.catalog._grant", return_value=("fixture-authority",))
            mock("proofgate_approvals.pack_authority.read_action", return_value=self.action)
            mock("proofgate_evaluation.pack_preparation.read_action", return_value=self.action)
            mock("proofgate_proposals.operations._require_open_action")
            plan = SimpleNamespace(effective_at=self.now.isoformat().replace("+00:00", "Z"))
            mock("proofgate_packs.catalog._resolve_catalog", return_value=plan)
            mock("proofgate_evaluation.pack_preparation._checked_plan")
            mock("proofgate_evaluation.pack_preparation._select_evidence", return_value={})
            mock("proofgate_evaluation.pack_preparation._native_approvals", return_value=(None, ()))
            resolution = mock("proofgate_evaluation.pack_preparation.Resolution", wraps=pack_preparation.Resolution)
            evaluate = mock("proofgate_evaluation.pack_preparation.evaluate_plan", return_value=sentinel.evaluation)
            mock("proofgate_evaluation.pack_decisions.pack_check_ids", return_value={})
            coverage = mock("proofgate_evaluation.pack_decisions.build_pack_coverage_plan",
                            return_value=sentinel.coverage)
            persist = mock("proofgate_evaluation.pack_decisions.persist_pack_evaluation", return_value=sentinel.reply)
            owner._run_request(runtime, owner._queue.popleft())
        return reply.result(0), resolution, evaluate, coverage, persist

    def assert_binding(self, targets, admissions, expected_binding, expected_admissions):
        result, resolution, evaluate, coverage, persist = self.run_inert(self.owner(targets, admissions))
        self.assertEqual((result.status, result.value), (ResultStatus.SUCCEEDED, sentinel.reply))
        self.assertIs(resolution.call_args.kwargs.get("owner_admissions"), expected_admissions)
        self.assertEqual(resolution.call_args.args[1:3], (self.now, 7))
        self.assertIs(evaluate.call_args.kwargs["required_binding"], expected_binding)
        self.assertIs(coverage.call_args.kwargs.get("required_binding"), expected_binding)
        cut = coverage.call_args.kwargs["evidence_cut"]
        self.assertEqual((cut.workspace_id, cut.session_id, cut.scope_id, cut.effective_at,
                          cut.knowledge_cutoff_sequence),
                         (self.workspace, self.session, self.scope, "2026-11-29T00:00:00Z", 7))
        prepared = persist.call_args.args[1]
        self.assertEqual((prepared.action, prepared.cut.effective_at, prepared.cut.recorded_sequence),
                         (self.action, self.now, 7))
        self.assertIs(persist.call_args.args[2], sentinel.coverage)

    def test_exact_owner_binding_reaches_resolution_predicates_and_coverage_at_one_cut(self):
        self.assert_binding((self.target,), self.admissions, self.binding, self.admissions)

    def test_absent_or_different_owner_binding_preserves_existing_evaluation(self):
        cases = (((), self.admissions), ((self.target,), None),
                 ((self.target,), replace(self.admissions, session_id="other-session")),
                 ((self.target,), replace(self.admissions, scope_id="OTHER")))
        for targets, admissions in cases:
            with self.subTest(targets=targets, admissions=admissions):
                self.assert_binding(targets, admissions, None, None)
        for field, value in (("workspace_id", "8" * 32), ("session_id", "other-session"),
                             ("scope_id", "OTHER"), ("action_id", "other-action"),
                             ("revision_id", "other-revision"), ("action_revision", 2),
                             ("payload_hash", "8" * 64)):
            with self.subTest(field=field):
                self.assert_binding((replace(self.target, **{field: value}),), self.admissions, None, None)

    def test_inconsistent_revision_facts_are_rejected_before_evaluation(self):
        target = replace(self.target, binding=replace(self.binding, artifact_sha256="8" * 64))
        result, resolution, evaluate, coverage, persist = self.run_inert(self.owner((target,), self.admissions))
        self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "VERIFY_EVIDENCE_TARGET_MISMATCH"))
        for seam in (resolution, evaluate, coverage, persist):
            seam.assert_not_called()

    def test_untrusted_scope_and_wrong_revision_still_fail_before_evaluation(self):
        owner = self.owner((self.target,), self.admissions)
        context = replace(self.context, scopes=frozenset({"OTHER"}))
        envelope = CommandEnvelope("wrong-scope", self.session, self.command)
        result = owner.submit(envelope, context).result(0)
        self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "UNAUTHORIZED"))
        self.assertFalse(owner._queue)
        result, resolution, evaluate, coverage, persist = self.run_inert(
            owner, replace(self.command, action_revision=2),
        )
        self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "PAYLOAD_CHANGED"))
        for seam in (resolution, evaluate, coverage, persist):
            seam.assert_not_called()

    def test_invalid_owner_configuration_rejects_before_startup(self):
        for targets, admissions in (((self.target, self.target), self.admissions),
                                    ((replace(self.target, action_revision=True),), self.admissions),
                                    ((self.target,), object())):
            with self.subTest(targets=targets, admissions=admissions), self.assertRaises(ValueError):
                self.owner(targets, admissions)


if __name__ == "__main__":
    unittest.main()
