"""Exercise the actual scoped owner intake for the two configured action types."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate_graph.commands import PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import VersionedStore
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CatalogSettings
from proofgate_proposals.pack_intake import ProposePackAction, ReplacePackAction

from test_pg33_catalog import (
    ANCHOR_ACTOR, ANCHOR_ID, CHECKOUT, PUBLISHER, PUBLISH_GRANT, SCOPE, SOURCE_GRANT, SOURCE_ONLY, START, T0,
    authority, canonical, seed_workspace,
)


ACTOR = "fixture-intake-operator"
ACTOR_GRANT = "pg08-proposal-authority"
SUPPLIER = "supplier-pg08-fixture"
QUOTE = "quote-pg08-fixture-v1"
REVISED_QUOTE = "quote-pg08-revised-v1"
ORDER = "OC-PG08-FIXTURE"
LEDGER = ("Approval", "Decision", "ExecutionKey", "ExecutionReceipt", "SimulatedExecution")


def purchase():
    return {
        "order_id": ORDER, "scope_id": SCOPE, "supplier_id": SUPPLIER, "quote_version_id": QUOTE, "currency": "USD",
        "lines": [
            {"line_id": "item-1", "description": "Fictitious parts", "quantity": 2, "unit_price_cents": 11000},
            {"line_id": "item-2", "description": "Fictitious shipping", "quantity": 1, "unit_price_cents": 3000},
        ],
    }


def revised_purchase():
    body = purchase()
    body["quote_version_id"] = REVISED_QUOTE
    body["lines"][1]["unit_price_cents"] = 4500
    return body


def deployment(artifact="a" * 64):
    return {"target": "pg08-fixture-target", "commit": "1" * 40, "artifact_digest": artifact,
            "config_revision": "pg08-production-v1", "environment": "production"}


def source(source_id, version_id, kind, body):
    content = canonical(body)
    return PublishSourceVersion(source_id, version_id, content.decode("utf-8"), sha256(content).hexdigest(),
                                kind, SCOPE, START, None, "fixture:PG08")


def seed_intake(directory):
    info, anchors = seed_workspace(directory)
    grant = authority(ACTOR_GRANT, f"{ACTOR_GRANT}-v1", ACTOR, SCOPE, ["PROPOSE", "REPLACE"])
    supplier = source(SUPPLIER, f"{SUPPLIER}-v1", "SUPPLIER", {
        "display_name": "Fictitious supplier", "enabled": True, "certificate_source_id": "fixture-certificate",
    })
    quotes = tuple(source(source_id, body["quote_version_id"], "QUOTE",
                          {key: body[key] for key in ("supplier_id", "currency", "lines")} | {"amount_cents": amount})
                   for source_id, body, amount in (("quote-pg08-fixture", purchase(), 25000),
                                                   ("quote-pg08-revised", revised_purchase(), 26500)))
    with SessionCatalog(directory) as lease:
        runtime = _SessionRuntime(lease, VersionedStore)
        runtime.open()
        try:
            for sequence, draft in enumerate((grant, supplier, *quotes), 4):
                runtime.store.publish_source_version(draft)
                _record_event(History(runtime.store), ChangeEvent(
                    f"pg08-fixture-publication-{sequence}", "PUBLISH_SOURCE", Ref("SourceVersion", draft.source_version_id),
                    ANCHOR_ACTOR, START, START, sequence, canonical({"authority_version_id": ANCHOR_ID}).decode(),
                ))
        finally:
            runtime.close()
    return info, anchors


def native_audit(path):
    with relate.connect(str(path), read_only=True) as connection:
        actions = connection.execute(
            "MATCH (a:Action)-[:EXECUTES]->(v:ActionRevision) RETURN properties(a) AS action, properties(v) AS revision "
            "ORDER BY v.revision",
        ).data()
        history = connection.execute(
            "MATCH (v:ActionRevision)-[:SUPERSEDES]->(old:ActionRevision) "
            "RETURN v.revision_id AS current, old.revision_id AS previous",
        ).data()
        approvals = connection.execute(
            "MATCH (a:Approval)-[:APPROVES]->(v:ActionRevision) "
            "RETURN a.approval_id AS approval, v.revision_id AS revision",
        ).data()
        counts = {label: connection.execute(f"MATCH (n:{label}) RETURN count(n) AS count").data()[0]["count"]
                  for label in ("Action", "ActionRevision", "ChangeEvent", *LEDGER)}
    return {"actions": actions, "history": history, "approvals": approvals, "counts": counts}


def record(name, observed):
    destination = os.environ.get("PROOFGATE_PG08_INTAKE_ARTIFACT_DIR")
    if destination is None:
        return
    root = Path(destination)
    root.mkdir(mode=0o700, exist_ok=True)
    with (root / f"{name}.json").open("x", encoding="utf-8") as artifact:
        artifact.write(json.dumps(observed, sort_keys=True, indent=2) + "\n")


class PackIntakeTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="pg08-intake-"))).resolve()
        self.directory = root / "workspace"
        self.info, anchors = seed_intake(self.directory)
        fixtures = CHECKOUT / "app/fixtures/packs"
        self.purchase_pack = load_pack(fixtures / "compras/1")
        self.deploy_pack = load_pack(fixtures / "devops/1")
        self.settings = CatalogSettings(CoordinatorConfig(self.directory), lambda: T0, {
            (PUBLISHER, SCOPE): PUBLISH_GRANT, (SOURCE_ONLY, SCOPE): SOURCE_GRANT, (ACTOR, SCOPE): ACTOR_GRANT,
        }, anchors)
        with self.worker() as owner:
            for pack in (self.purchase_pack, self.deploy_pack):
                activated = self.success(self.submit(owner, ActivatePack(pack, SCOPE, None), "PUBLISH_PACK", actor=PUBLISHER))
                self.assertEqual((activated["status"], activated["digest"]), ("ACTIVE", pack.digest))

    @contextmanager
    def worker(self):
        owner = CatalogCoordinator.start(self.settings, store_factory=VersionedStore)
        try:
            self.assertEqual(owner.state, Lifecycle.READY, owner.startup_error)
            yield owner
        finally:
            owner.shutdown()

    def submit(self, owner, work, operation, *, actor=ACTOR, scopes=frozenset({SCOPE})):
        info = owner.session
        context = TrustedContext(info.workspace_id, info.session_id, actor, scopes, operation)
        return owner.submit(CommandEnvelope(uuid4().hex, info.session_id, work), context).result(timeout=15)

    def success(self, result):
        self.assertEqual(result.status, ResultStatus.SUCCEEDED, result.code)
        return result.value

    def rejected(self, result, code):
        self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, code))
        self.assertIsNone(result.value)

    def assert_no_effects(self, observed):
        self.assertEqual({key: observed["counts"][key] for key in LEDGER}, dict.fromkeys(LEDGER, 0))

    def assert_payload(self, action, pack, kind, schema, body):
        expected = canonical({"action_type": kind, "schema_id": schema, "schema_version": 1, "payload": body})
        self.assertEqual((action.pack_id, action.pack_version, action.scope_id), (pack.pack_id, 1, SCOPE))
        self.assertEqual(action.canonical_payload.encode("utf-8"), expected)
        self.assertEqual(action.payload_hash, sha256(expected).hexdigest())

    def test_purchase_admission_reconciles_versioned_quote_and_derives_total(self):
        body = purchase()
        dto = ProposePackAction(self.purchase_pack.pack_id, SCOPE, "purchase_order", canonical(body))
        with self.worker() as owner:
            action = self.success(self.submit(owner, dto, "PROPOSE"))
        expected = body | {"amount_cents": 25000, "schema_version": "proofgate.purchase.v1"}
        self.assert_payload(action, self.purchase_pack, "purchase_order", "proofgate.purchase.v1", expected)
        self.assertEqual((action.action_revision, action.state, action.previous_action_id), (1, "PROPOSED", None))
        observed = native_audit(self.info.store_path)
        native, = observed["actions"]
        self.assertEqual(native["action"]["action_id"], action.action_id)
        self.assertEqual(native["revision"]["revision_id"], action.revision_id)
        self.assertEqual(native["revision"]["canonical_payload"], action.canonical_payload)
        self.assertEqual(native["revision"]["payload_hash"], action.payload_hash)
        self.assertEqual((observed["counts"]["Action"], observed["counts"]["ActionRevision"]), (1, 1))
        self.assert_no_effects(observed)
        record("purchase-native", observed)

    def test_purchase_replacement_matches_second_quote_and_preserves_history(self):
        original, revised = purchase(), revised_purchase()
        with self.worker() as owner:
            first = ProposePackAction(self.purchase_pack.pack_id, SCOPE, "purchase_order", canonical(original))
            prior = self.success(self.submit(owner, first, "PROPOSE"))
            change = ReplacePackAction(prior.action_id, SCOPE, 1, prior.payload_hash, canonical(revised))
            current = self.success(self.submit(owner, change, "REPLACE"))
        for action, body, amount in ((prior, original, 25000), (current, revised, 26500)):
            expected = body | {"amount_cents": amount, "schema_version": "proofgate.purchase.v1"}
            self.assert_payload(action, self.purchase_pack, "purchase_order", "proofgate.purchase.v1", expected)
        self.assertEqual((current.action_revision, current.previous_action_id), (2, prior.action_id))
        self.assertEqual(current.logical_proposal_id, prior.logical_proposal_id)
        self.assertNotEqual(current.action_id, prior.action_id)
        self.assertNotEqual(current.payload_hash, prior.payload_hash)
        observed = native_audit(self.info.store_path)
        old, new = observed["actions"]
        self.assertEqual((old["action"]["state"], new["action"]["state"]), ("CANCELLED", "PROPOSED"))
        self.assertEqual((old["revision"]["canonical_payload"], new["revision"]["canonical_payload"]),
                         (prior.canonical_payload, current.canonical_payload))
        self.assertEqual(observed["history"], [{"current": current.revision_id, "previous": prior.revision_id}])
        self.assertEqual(observed["approvals"], [])
        self.assert_no_effects(observed)
        record("purchase-replacement-native", observed)

    def test_purchase_rejects_unpublished_and_mismatched_quote_untrusted_total_and_context(self):
        before = native_audit(self.info.store_path)
        mismatch = purchase()
        mismatch["lines"][0]["quantity"] = 3
        rows = [
            (mismatch, SCOPE, ACTOR, "QUOTE_MISMATCH"),
            (purchase() | {"quote_version_id": "unpublished-quote"}, SCOPE, ACTOR, "REFERENCE_MISSING"),
            (purchase() | {"amount_cents": 25000}, SCOPE, ACTOR, "INVALID_PAYLOAD"),
            (purchase() | {"scope_id": "SERVICIOS"}, SCOPE, ACTOR, "PAYLOAD_SCOPE_MISMATCH"),
            (purchase(), "SERVICIOS", ACTOR, "UNAUTHORIZED"),
            (purchase(), SCOPE, SOURCE_ONLY, "UNAUTHORIZED"),
        ]
        rejected = []
        with self.worker() as owner:
            for body, scope, actor, code in rows:
                with self.subTest(code=code, actor=actor, scope=scope):
                    dto = ProposePackAction(self.purchase_pack.pack_id, scope, "purchase_order", canonical(body))
                    result = self.submit(owner, dto, "PROPOSE", actor=actor)
                    self.rejected(result, code)
                    rejected.append({"code": result.code, "status": result.status})
            missing_pack = ProposePackAction("inactive-fixture-pack", SCOPE, "purchase_order", canonical(purchase()))
            result = self.submit(owner, missing_pack, "PROPOSE")
            self.rejected(result, "CATALOG_NOT_ACTIVE")
            rejected.append({"code": result.code, "status": result.status})
        observed = native_audit(self.info.store_path)
        self.assertEqual(before, observed)
        self.assertEqual(observed["actions"], [])
        self.assert_no_effects(observed)
        record("rejected-purchase", {"results": rejected, "before": before, "after": observed})

    def test_deployment_material_digest_replaces_revision_without_inheriting_state_or_effect(self):
        before, after = deployment(), deployment("b" * 64)
        with self.worker() as owner:
            dto = ProposePackAction(self.deploy_pack.pack_id, SCOPE, "deploy_application", canonical(before))
            prior = self.success(self.submit(owner, dto, "PROPOSE"))
            change = ReplacePackAction(prior.action_id, SCOPE, prior.action_revision, prior.payload_hash, canonical(after))
            current = self.success(self.submit(owner, change, "REPLACE"))
            stale = ReplacePackAction(current.action_id, SCOPE, prior.action_revision, prior.payload_hash, canonical(before))
            stale_result = self.submit(owner, stale, "REPLACE")
            self.rejected(stale_result, "VERSION_CONFLICT")
            retarget = ReplacePackAction(current.action_id, SCOPE, current.action_revision, current.payload_hash,
                                         canonical(after | {"target": "different-fixture-target"}))
            retarget_result = self.submit(owner, retarget, "REPLACE")
            self.rejected(retarget_result, "VERSION_CONFLICT")
        for action, payload in ((prior, before), (current, after)):
            self.assert_payload(action, self.deploy_pack, "deploy_application", "proofgate.devops-fiction.v2", payload)
        self.assertEqual((prior.action_revision, current.action_revision), (1, 2))
        self.assertNotEqual(current.action_id, prior.action_id)
        self.assertNotEqual(current.revision_id, prior.revision_id)
        self.assertNotEqual(current.payload_hash, prior.payload_hash)
        self.assertEqual(current.logical_proposal_id, prior.logical_proposal_id)
        self.assertEqual(current.previous_action_id, prior.action_id)
        self.assertEqual(current.state, "PROPOSED")

        observed = native_audit(self.info.store_path)
        old, latest = observed["actions"]
        self.assertEqual((old["action"]["state"], latest["action"]["state"]), ("CANCELLED", "PROPOSED"))
        self.assertEqual((old["revision"]["canonical_payload"], latest["revision"]["canonical_payload"]),
                         (prior.canonical_payload, current.canonical_payload))
        self.assertEqual(observed["history"], [{"current": current.revision_id, "previous": prior.revision_id}])
        self.assertEqual((observed["counts"]["Action"], observed["counts"]["ActionRevision"]), (2, 2))
        self.assert_no_effects(observed)
        record("deployment-native", observed | {
            "rejected_cas": {"code": stale_result.code, "status": stale_result.status},
            "rejected_retarget": {"code": retarget_result.code, "status": retarget_result.status},
        })


if __name__ == "__main__":
    unittest.main()
