from dataclasses import replace
from hashlib import sha256
import json
import unittest

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_intake import ReplacePackAction
from proofgate_resolution.storage import EvidenceReader

import test_pg11_document_core as document_fixture
import test_pg11_pack_preparation as fixture
from test_pg33_catalog import authority, pack_version
from test_pg34_declarative import changed_documents

from proofgate_execution.pack_inspection import InspectCurrentTarget, inspect_current_target


OPERATOR = "pg14-fixture-operator"
OPERATOR_SOURCE = "pg14-operator-grant"
OPERATOR_VERSION = "pg14-operator-grant-v1"
REVOKER = "pg14-fixture-revoker"
REVOKER_VERSION = "pg14-revoker-grant-v1"


class CurrentInspectionTests(unittest.TestCase):
    def setUp(self):
        self.case = fixture.PreparePackEvaluationTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.case.publish(authority(OPERATOR_SOURCE, OPERATOR_VERSION, OPERATOR, fixture.SCOPE, ["EXECUTE"]))
        self.pack = load_pack(fixture.CHECKOUT / "app/fixtures/packs/devops/1")
        self.action, self.plan = self.case.action_and_plan(
            "devops", "deploy_application", fixture._DEP102, pack=self.pack,
        )
        self.request = InspectCurrentTarget(self.action.action_id, self.action.action_revision,
                                            self.action.payload_hash, self.action.scope_id)
        self.context = TrustedContext(self.action.workspace_id, self.action.session_id,
                                      OPERATOR, frozenset({fixture.SCOPE}), "EXECUTE")
        self.operator_sources = {(OPERATOR, fixture.SCOPE): OPERATOR_SOURCE}

    def inspect_in(self, catalog, *, request=None, context=None, clock=None):
        return inspect_current_target(
            catalog, request or self.request, context or self.context,
            operator_sources=self.operator_sources, anchors=self.case.anchors,
            clock=clock or (lambda: self.case.time),
        )

    def inspect(self, *, transaction="read", **options):
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            if transaction == "none":
                return self.inspect_in(catalog, **options)
            with (store._read_transaction() if transaction == "read" else store._transaction()):
                return self.inspect_in(catalog, **options)

    def assert_no_mutation(self, before):
        current = fixture.native_audit(self.case.info.store_path)
        self.assertEqual(current, before)
        self.assertEqual({key: current["counts"][key] for key in
                          ("Decision", "ExecutionKey", "ExecutionReceipt", "SimulatedExecution")},
                         dict.fromkeys(("Decision", "ExecutionKey", "ExecutionReceipt", "SimulatedExecution"), 0))

    def test_exact_action_authority_active_catalog_and_fresh_cut_without_effect(self):
        before = fixture.native_audit(self.case.info.store_path)
        ticks = []
        def clock():
            ticks.append(fixture.T0)
            return fixture.T0
        found = self.inspect(clock=clock)
        self.assertEqual(ticks, [fixture.T0])
        self.assertEqual(found.cut.effective_at, fixture.T0)
        self.assertEqual(found.cut.recorded_sequence, self.plan.knowledge_cutoff_sequence)
        self.assertEqual(found.action, self.action)
        self.assertEqual(found.catalog, self.plan)
        self.assertEqual(found.adapter, ("simulated_deployment", 1))
        self.assertIn(OPERATOR_VERSION, found.authority_version_ids)
        self.assert_no_mutation(before)

    def test_native_purchases_and_devops_use_the_same_inspection_contract(self):
        purchase, plan = self.case.action_and_plan("compras", "purchase_order", fixture.purchase())
        request = InspectCurrentTarget(purchase.action_id, purchase.action_revision, purchase.payload_hash,
                                       purchase.scope_id)
        before = fixture.native_audit(self.case.info.store_path)
        path = self.case.info.store_path
        with self.case.native() as store:
            original = sha256(path.read_bytes()).hexdigest()
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._read_transaction():
                observations = (self.inspect_in(catalog, request=request), self.inspect_in(catalog))
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), original)
        self.assertEqual(tuple(item.adapter for item in observations),
                         (("simulated_purchase", 1), ("simulated_deployment", 1)))
        self.assertEqual(tuple(item.action for item in observations), (purchase, self.action))
        self.assertEqual(observations[0].catalog, plan)
        self.assertEqual(observations[0].cut, observations[1].cut)
        self.assertEqual(observations[0].authority_version_ids, observations[1].authority_version_ids)
        self.assert_no_mutation(before)

    def test_registered_verification_only_document_never_becomes_a_simulation_target(self):
        pack = document_fixture.document_pack()
        document, plan = self.case.action_and_plan(
            document_fixture.PACK, document_fixture.ACTION, json.loads(document_fixture._draft(0)), pack=pack,
        )
        self.assertEqual((plan.pack_id, plan.pack_digest), (pack.pack_id, pack.digest))
        request = InspectCurrentTarget(document.action_id, document.action_revision,
                                       document.payload_hash, document.scope_id)
        before = fixture.native_audit(self.case.info.store_path)
        with self.case.native() as store:
            path = self.case.info.store_path
            original = sha256(path.read_bytes()).hexdigest()
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._read_transaction():
                self.assertIn(OPERATOR_VERSION, self.inspect_in(catalog).authority_version_ids)
                with self.assertRaises(CommandRejected) as rejected:
                    self.inspect_in(catalog, request=request)
                self.assertEqual(rejected.exception.code, "ADAPTER_NOT_EXECUTABLE")
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), original)
        self.assert_no_mutation(before)

    def test_hash_revision_scopes_and_principal_cannot_forge_admission(self):
        before = fixture.native_audit(self.case.info.store_path)
        cases = (
            (replace(self.request, action_revision=2), self.context, "PAYLOAD_CHANGED"),
            (replace(self.request, action_revision=True), self.context, "INVALID_COMMAND"),
            (replace(self.request, payload_hash="0" * 64), self.context, "PAYLOAD_CHANGED"),
            (replace(self.request, scope_id="SERVICIOS"), self.context, "UNAUTHORIZED"),
            (self.request, replace(self.context, workspace_id="0" * 32), "SESSION_MISMATCH"),
            (self.request, replace(self.context, session_id="different"), "SESSION_MISMATCH"),
            (self.request, replace(self.context, operation="VERIFY"), "UNAUTHORIZED"),
            (replace(self.request, action_id="does-not-exist"),
             replace(self.context, principal_id=fixture.ACTOR), "UNAUTHORIZED"),
        )
        for request, context, code in cases:
            with self.subTest(code=code, request=request, context=context):
                with self.assertRaisesRegex(CommandRejected, code):
                    self.inspect(request=request, context=context)
        self.assert_no_mutation(before)

    def schedule(self, pack):
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            self.case.call(owner, ActivatePack(pack, fixture.SCOPE, 1, fixture.T1),
                           "PUBLISH_PACK", fixture.PUBLISHER)
        finally:
            owner.shutdown()

    def test_new_native_pack_is_visible_only_at_its_effective_instant(self):
        self.schedule(pack_version(self.pack, 2))
        before = fixture.native_audit(self.case.info.store_path)
        previous = self.inspect()
        self.case.time = fixture.T1
        latest = self.inspect()
        self.assertEqual((previous.catalog.pack_version, latest.catalog.pack_version), (1, 2))
        self.assertEqual(previous.cut.recorded_sequence, latest.cut.recorded_sequence)
        self.assertGreater(latest.cut.recorded_sequence, self.plan.knowledge_cutoff_sequence)
        self.assertEqual(latest.action.revision_id, self.action.revision_id)
        self.assert_no_mutation(before)

    def test_live_schema_change_cannot_reinterpret_old_payload(self):
        self.schedule(changed_documents(self.pack, {
            "actions/deploy-application.schema.json": {"schema_version": 2},
        }))
        before = fixture.native_audit(self.case.info.store_path)
        self.assertEqual(self.inspect().catalog.pack_version, 1)
        self.case.time = fixture.T1
        with self.assertRaisesRegex(CommandRejected, "ACTION_SCHEMA_MISMATCH"):
            self.inspect()
        self.assert_no_mutation(before)

    def test_native_payload_bytes_are_checked_even_with_original_hash_metadata(self):
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.action.workspace_id)
            with store._transaction():
                rows = catalog._execute(
                    "MATCH (v:ActionRevision {workspace_id:$workspace,session_id:$session,revision_id:$id}) "
                    "SET v.canonical_payload=$payload RETURN v.payload_hash AS digest",
                    id=self.action.revision_id, payload="{}",
                )
        self.assertEqual(rows, [{"digest": self.action.payload_hash}])
        before = fixture.native_audit(self.case.info.store_path)
        with self.assertRaisesRegex(CommandRejected, "INTEGRITY_ERROR"):
            self.inspect()
        self.assert_no_mutation(before)

    def test_revoked_native_execute_grant_denies_at_current_cut(self):
        self.case.publish(authority("pg14-revoker-grant", REVOKER_VERSION, REVOKER, fixture.SCOPE,
                                    ["REVOKE_AUTHORITY"]))
        prior = self.inspect()
        with self.case.native() as store:
            _record_event(History(store), ChangeEvent(
                "pg14-controlled-authority-revocation", "REVOKE_AUTHORITY",
                Ref("SourceVersion", OPERATOR_VERSION), REVOKER, fixture.START, fixture.START,
                EvidenceReader(store).cutoff() + 1,
                fixture.canonical({"authority_version_id": REVOKER_VERSION,
                                   "invalidate_prior_approvals": False}).decode(),
            ))
        before = fixture.native_audit(self.case.info.store_path)
        self.assertGreater(before["counts"]["ChangeEvent"], prior.cut.recorded_sequence)
        with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"):
            self.inspect()
        self.assert_no_mutation(before)

    def test_old_revision_cancels_on_supported_native_replacement(self):
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            new_payload = fixture._DEP102 | {"artifact_digest": "b" * 64}
            command = ReplacePackAction(self.action.action_id, fixture.SCOPE, self.action.action_revision,
                                        self.action.payload_hash, fixture.canonical(new_payload))
            replacement = self.case.call(owner, command, "REPLACE")
        finally:
            owner.shutdown()
        before = fixture.native_audit(self.case.info.store_path)
        with self.assertRaisesRegex(CommandRejected, "ACTION_TERMINAL"):
            self.inspect()
        request = InspectCurrentTarget(replacement.action_id, replacement.action_revision,
                                       replacement.payload_hash, replacement.scope_id)
        self.assertEqual(self.inspect(request=request).action.previous_action_id, self.action.action_id)
        self.assert_no_mutation(before)

    def test_requires_read_transaction_and_a_trusted_clock(self):
        before = fixture.native_audit(self.case.info.store_path)
        for transaction in ("none", "write"):
            with self.subTest(transaction=transaction):
                with self.assertRaisesRegex(CommandRejected, "READ_TRANSACTION_REQUIRED"):
                    self.inspect(transaction=transaction)
        with self.assertRaisesRegex(CommandRejected, "CLOCK_UNAVAILABLE"):
            self.inspect(clock=lambda: None)
        self.assert_no_mutation(before)
