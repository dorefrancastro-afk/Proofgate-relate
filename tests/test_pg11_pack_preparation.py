"""Verify the owner assembles declarative inputs from one native Relate cut."""
from contextlib import contextmanager
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_evaluation.pack_preparation import BoundEvidenceSource, prepare_pack_evaluation
from proofgate_graph import EvidenceBinding, EvidenceOrigin, PublishBoundSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings, CompileCatalogPlan
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

from test_pg08_intake import ACTOR, ACTOR_GRANT, native_audit, purchase, source
from test_pg09_pack_approvals import _DEP102, _DEP102_BINDING, _ENGINEER, _SECURITY, approvals_pack, grant_id, seed_approvals
from test_pg33_catalog import ANCHOR_ACTOR, ANCHOR_ID, CHECKOUT, PUBLISHER, PUBLISH_GRANT, SCOPE, START, T0, T1, canonical
from test_pg34_declarative import changed_documents, changed_pack


class PreparePackEvaluationTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="pg11-preparation-"))).resolve()
        self.root = root / "workspace"
        self.info, self.anchors = seed_approvals(self.root)
        self.time = T0
        self.settings = CatalogSettings(
            CoordinatorConfig(self.root), lambda: self.time,
            {(PUBLISHER, SCOPE): PUBLISH_GRANT, (ACTOR, SCOPE): ACTOR_GRANT,
             (_ENGINEER, SCOPE): grant_id(_ENGINEER), (_SECURITY, SCOPE): grant_id(_SECURITY)}, self.anchors,
        )

    @contextmanager
    def native(self):
        with SessionCatalog(self.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            try:
                runtime.open()
                yield runtime.store
            finally:
                runtime.close()

    def publish(self, version):
        with self.native() as store:
            store.publish_source_version(version)
            _record_event(History(store), ChangeEvent(
                f"pg11-source-{version.source_version_id}", "PUBLISH_SOURCE",
                Ref("SourceVersion", version.source_version_id), ANCHOR_ACTOR, START, START,
                EvidenceReader(store).cutoff() + 1, canonical({"authority_version_id": ANCHOR_ID}).decode(),
            ))
        return version

    def report(self, revision, method="fictional_fixture"):
        extra = (dict(workflow_id="1", run_id="2", job_id="3", head_sha=revision.commit_sha)
                 if method == "github_actions" else {})
        origin = EvidenceOrigin(method, "fixture/pg11-report", START, "6" * 64, **extra)
        payload = {**_DEP102, "artifact_digest": revision.artifact_sha256, "report_id": "fixture-pg11-ci",
                   "result": "PASS", "coverage_pct": 92}
        raw = canonical({"revision": asdict(revision), "origin": asdict(origin), "payload": payload})
        digest = sha256(raw).hexdigest()
        binding = EvidenceBinding(self.info.workspace_id, self.info.session_id, SCOPE, revision, origin, digest)
        return self.publish(PublishBoundSourceVersion(
            "pg11-ci", "pg11-ci-v1", raw.decode(), digest, "TEST_REPORT", SCOPE, START, None,
            origin.method, evidence_binding=binding,
        ))

    def call(self, owner, command, operation, actor=ACTOR):
        session = owner.session
        context = TrustedContext(session.workspace_id, session.session_id, actor, frozenset({SCOPE}), operation)
        result = owner.submit(CommandEnvelope(uuid4().hex, session.session_id, command), context).result(timeout=10)
        self.assertEqual(result.status, ResultStatus.SUCCEEDED, result)
        return result.value

    def action_and_plan(self, pack_id, action_type, body, *, approvals=False, pack=None):
        pack = pack or load_pack(CHECKOUT / "app/fixtures/packs" / pack_id / "1")
        if approvals:
            pack = approvals_pack(pack)
        owner = CatalogCoordinator.start(self.settings)
        try:
            self.assertEqual(owner.state, Lifecycle.READY)
            self.call(owner, ActivatePack(pack, SCOPE, None), "PUBLISH_PACK", PUBLISHER)
            action = self.call(owner, ProposePackAction(pack_id, SCOPE, action_type, canonical(body)), "PROPOSE")
            if approvals:
                command = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, SCOPE)
                for actor in (_ENGINEER, _SECURITY):
                    self.call(owner, command, "APPROVE", actor)
            plan = self.call(owner, CompileCatalogPlan(pack_id, SCOPE, action_type, body.get("environment")),
                             "COMPILE_POLICY")
        finally:
            owner.shutdown()
        return action, plan

    def prepare(self, action, plan, **options):
        with self.native() as store:
            catalog = store.versioned_catalog(self.info.workspace_id)
            with store._read_transaction():
                cut = owner_cut(EvidenceReader(store), lambda: self.time)
                return prepare_pack_evaluation(catalog, action, plan, cut, self.anchors, **options)

    def test_native_quote_follows_exact_intake_pin_and_cannot_be_overridden(self):
        body = purchase() | {"quote_version_id": "pg11-quote-native-v1"}
        fields = {name: body[name] for name in ("supplier_id", "currency", "lines")}
        quote = source("pg11-quote-native", body["quote_version_id"], "QUOTE", fields | {"amount_cents": 25000})
        quote = self.publish(replace(quote, origin="fictional_fixture"))
        action, plan = self.action_and_plan("compras", "purchase_order", body)
        before = native_audit(self.info.store_path)
        result = self.prepare(action, plan)
        self.assertEqual(result.evaluation.outcome, "PASS")
        selected = dict(result.evidence)["quote"]
        self.assertEqual(selected.resolution.selected_version_id, quote.source_version_id)
        self.assertEqual(selected.version.content_hash, quote.content_hash)
        self.assertEqual(before, native_audit(self.info.store_path))
        with self.assertRaisesRegex(CommandRejected, "INVALID_EVIDENCE_SELECTION"):
            self.prepare(action, plan, sources=(BoundEvidenceSource("quote", "other"),))

    def linked_purchase(self, supplier_origin, *, revoke=False):
        pack = load_pack(CHECKOUT / "app/fixtures/packs/compras/1")
        with_selectors = changed_documents(pack, {
            "evidence/quote.schema.json": {"selection": {"mode": "ACTION_VERSION", "field": "quote_version_id"}},
            "evidence/supplier.schema.json": {"selection": {"mode": "ACTION_SOURCE", "field": "supplier_id"}},
            "evidence/certificate.schema.json": {"selection": {
                "mode": "EVIDENCE_SOURCE", "evidence_type": "supplier", "field": "certificate_source_id",
            }},
            "rules/quote-present.json": {"inputs": {
                "value": {"source": "evidence", "type": "certificate", "field": "supplier_id"},
            }},
        })
        body = purchase() | {"supplier_id": "pg11-linked-supplier", "quote_version_id": "pg11-linked-quote-v1"}
        drafts = (
            (source("pg11-linked-supplier", "pg11-linked-supplier-v1", "SUPPLIER", {
                "display_name": "Attached fixture", "enabled": True, "certificate_source_id": "pg11-linked-cert",
            }), supplier_origin),
            (source("pg11-linked-cert", "pg11-linked-cert-v1", "CERTIFICATE", {
                "display_name": "Fixture certificate", "supplier_id": body["supplier_id"],
            }), "fictional_fixture"),
            (source("pg11-linked-quote", body["quote_version_id"], "QUOTE", {
                **{name: body[name] for name in ("supplier_id", "currency", "lines")},
                "amount_cents": 25000,
            }), "fictional_fixture"),
        )
        for draft, origin in drafts:
            self.publish(replace(draft, origin=origin))
        if revoke:
            self.revoke_linked_certificate()
        return self.action_and_plan("compras", "purchase_order", body, pack=with_selectors)

    def revoke_linked_certificate(self):
        actor = "pg11-fixture-revoker"
        grant = self.publish(source(actor, f"{actor}-v1", "AUTHORITY", {
            "actor_id": actor, "operations": ["REVOKE_SOURCE"],
        }))
        with self.native() as store:
            _record_event(History(store), ChangeEvent(
                "pg11-certificate-revocation", "REVOKE_SOURCE", Ref("SourceVersion", "pg11-linked-cert-v1"),
                actor, START, START, EvidenceReader(store).cutoff() + 1,
                canonical({"authority_version_id": grant.source_version_id}).decode(),
            ))

    def test_declared_link_resolves_native_supplier_before_certificate(self):
        action, plan = self.linked_purchase("fictional_fixture")
        before = native_audit(self.info.store_path)
        result = self.prepare(action, plan)
        selected = dict(result.evidence)
        self.assertEqual(result.evaluation.outcome, "PASS")
        self.assertEqual(selected["supplier"].resolution.selected_version_id, "pg11-linked-supplier-v1")
        self.assertEqual(selected["certificate"].resolution.selected_version_id, "pg11-linked-cert-v1")
        self.assertEqual(before, native_audit(self.info.store_path))

    def test_unapproved_upstream_origin_cannot_supply_certificate_identity(self):
        action, plan = self.linked_purchase("fixture:unapproved-origin")
        result = self.prepare(action, plan)
        selected = dict(result.evidence)["certificate"]
        self.assertEqual(result.evaluation.outcome, "UNKNOWN")
        self.assertIsNone(selected.version)
        self.assertEqual(selected.resolution.reasons, ("EVIDENCE_LINK_UNPROVEN",))

    def test_revoked_linked_certificate_transfers_native_witness(self):
        action, plan = self.linked_purchase("fictional_fixture", revoke=True)
        prepared = self.prepare(action, plan)
        self.assertEqual(prepared.evaluation.outcome, "FAIL")
        certificate = dict(prepared.evidence)["certificate"]
        self.assertEqual(certificate.resolution.status, "REVOKED")
        self.assertEqual(certificate.version.source_version_id, "pg11-linked-cert-v1")
        self.assertEqual(certificate.revocation.verdict, "AUTHORIZED")
        self.assertEqual(certificate.revocation.event.event_id, "pg11-certificate-revocation")
        failed = next(item.check for item in prepared.evaluation.checks if item.check.outcome == "FAIL")
        self.assertEqual(failed.reason_codes, ("CERTIFICATE_REVOKED",))
        self.assertEqual(failed.input_refs, (Ref("SourceVersion", "pg11-linked-cert-v1"),))

    def test_scope_selector_cannot_take_governance_from_a_global_version(self):
        pack = load_pack(CHECKOUT / "app/fixtures/packs/compras/1")
        with_policy = changed_documents(pack, {
            "evidence/quote.schema.json": {"selection": {"mode": "ACTION_VERSION", "field": "quote_version_id"}},
            "evidence/policy.schema.json": {"selection": {
                "mode": "SCOPE_SOURCE", "sources": {SCOPE: "pg11-policy", "SERVICIOS": "service-policy"},
            }},
            "rules/quote-present.json": {"inputs": {
                "value": {"source": "evidence", "type": "policy", "field": "scope_id"},
            }},
        })
        declaration = source("pg11-policy", "pg11-policy-v1", "POLICY", {
            "scope_id": SCOPE, "second_approval_above_cents": 40000,
        })
        self.publish(replace(declaration, scope_id=None, origin="fictional_fixture"))
        action, plan = self.action_and_plan("compras", "purchase_order", purchase(), pack=with_policy)
        selected = dict(self.prepare(action, plan).evidence)["policy"]
        self.assertIsNone(selected.version)
        self.assertEqual(selected.resolution.reasons, ("EVIDENCE_SCOPE_UNPROVEN",))

    def test_real_preparation_has_the_report_approval_and_primary_grant_refs(self):
        report = self.report(_DEP102_BINDING)
        action, plan = self.action_and_plan("devops", "deploy_application", _DEP102, approvals=True)
        before = native_audit(self.info.store_path)
        result = self.prepare(action, plan, sources=(BoundEvidenceSource("test_report", "pg11-ci"),),
                              required_binding=_DEP102_BINDING)
        self.assertEqual(result.evaluation.outcome, "PASS")
        self.assertIs(result.plan, plan)
        self.assertEqual(result.cut.recorded_sequence, plan.knowledge_cutoff_sequence)
        self.assertEqual(dict(result.evidence)["test_report"].version.content_hash, report.content_hash)
        self.assertEqual({item.actor_id for item in result.approval_snapshot.witnesses}, {_ENGINEER, _SECURITY})
        for witness in result.approval_snapshot.witnesses:
            primary = dict(result.approval_grants)[witness.approval_ref]
            self.assertEqual(primary.id, f"{grant_id(witness.actor_id)}-v1")
            self.assertIn(primary, witness.authority_refs)
        self.assertEqual(before, native_audit(self.info.store_path))

    def test_missing_and_nonfixture_evidence_are_unknown(self):
        self.report(_DEP102_BINDING, "github_actions")
        action, plan = self.action_and_plan("devops", "deploy_application", _DEP102)
        for selection, reason in (((), "EVIDENCE_MISSING"),
                                  ((BoundEvidenceSource("test_report", "pg11-ci"),), "EVIDENCE_ORIGIN_UNVERIFIED")):
            with self.subTest(selection=selection):
                result = self.prepare(action, plan, sources=selection, required_binding=_DEP102_BINDING)
                self.assertEqual(result.evaluation.outcome, "UNKNOWN")
                self.assertIn(reason, {reason for item in result.evaluation.checks for reason in item.check.reason_codes})
                self.assertTrue(all(selected.version is None for _, selected in result.evidence))

    def test_native_same_sha_artifact_mismatch_is_confirmed_with_exact_witness(self):
        observed = replace(_DEP102_BINDING, artifact_sha256="a" * 64)
        version = self.report(observed)
        action, plan = self.action_and_plan("devops", "deploy_application", _DEP102)
        result = self.prepare(action, plan, sources=(BoundEvidenceSource("test_report", "pg11-ci"),),
                              required_binding=_DEP102_BINDING)
        self.assertEqual(result.evaluation.outcome, "FAIL")
        check = next(item.check for item in result.evaluation.checks if item.check.outcome == "FAIL")
        self.assertEqual(check.reason_codes, ("DRIFT_BINDING_MISMATCH",))
        self.assertIn(Ref("SourceVersion", version.source_version_id), check.input_refs)

    def activate_next_plan(self, pack):
        owner = CatalogCoordinator.start(self.settings)
        try:
            self.call(owner, ActivatePack(pack, SCOPE, 1, effective_at=T1), "PUBLISH_PACK", PUBLISHER)
            self.time = T1
            return self.call(owner, CompileCatalogPlan("devops", SCOPE, "deploy_application", "production"),
                             "COMPILE_POLICY")
        finally:
            owner.shutdown()

    def test_new_native_policy_with_unchanged_action_schema_uses_new_rule_version(self):
        self.report(_DEP102_BINDING)
        action, previous = self.action_and_plan("devops", "deploy_application", _DEP102)
        pack = load_pack(CHECKOUT / "app/fixtures/packs/devops/1")
        newer = changed_pack(pack, "rules/coverage-min.json", version=2,
                             params={"minimum": 95, "unit": "percent"})
        plan = self.activate_next_plan(newer)
        options = {"sources": (BoundEvidenceSource("test_report", "pg11-ci"),),
                   "required_binding": _DEP102_BINDING}
        with self.assertRaisesRegex(CommandRejected, "CATALOG_PLAN_MISMATCH"):
            self.prepare(action, previous, **options)
        result = self.prepare(action, plan, **options)
        self.assertEqual((result.action.pack_version, result.plan.pack_version), (1, 2))
        coverage = next(rule for rule in result.evaluation.checks if rule.rule_id == "coverage_min")
        self.assertEqual((coverage.version, coverage.check.outcome, coverage.check.required_value), (2, "FAIL", 95))

    def test_new_active_action_schema_does_not_reinterpret_existing_payload(self):
        action, _ = self.action_and_plan("devops", "deploy_application", _DEP102)
        pack = load_pack(CHECKOUT / "app/fixtures/packs/devops/1")
        newer = changed_documents(pack, {"actions/deploy-application.schema.json": {"schema_version": 2}})
        plan = self.activate_next_plan(newer)
        before = native_audit(self.info.store_path)
        with self.assertRaisesRegex(CommandRejected, "ACTION_SCHEMA_MISMATCH"):
            self.prepare(action, plan)
        self.assertEqual(before, native_audit(self.info.store_path))

    def test_same_scope_forged_or_stale_plan_is_rejected(self):
        action, plan = self.action_and_plan("devops", "deploy_application", _DEP102)
        for altered in (replace(plan, rules=plan.rules[:-1]), replace(plan, knowledge_cutoff_sequence=0)):
            with self.subTest(plan=altered), self.assertRaisesRegex(CommandRejected, "CATALOG_PLAN_MISMATCH"):
                self.prepare(action, altered)
        with self.assertRaisesRegex(CommandRejected, "ACTION_CONTEXT_MISMATCH"):
            self.prepare(replace(action, workspace_id="2" * 32), plan)
