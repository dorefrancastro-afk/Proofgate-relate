"""Proof of immutable pack actions on a closed and reopened native v2 store."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandRejected
from proofgate.coordinator import _SessionRuntime
from proofgate_graph.versioned import VersionedCatalog, VersionedStore
from proofgate_packs import load_pack
from proofgate_proposals.pack_actions import create_action, read_action, replace_action
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut
from test_pg08_pack_payload import deployment, purchase, raw, revised_pack


SCOPE = "OPERACIONES"
ACTOR = "operator"
AT = datetime(2026, 11, 22, 12, tzinfo=timezone.utc)
PACKS = Path(__file__).resolve().parents[1] / "app" / "fixtures" / "packs"


class NativePackActionTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(self.enterContext(TemporaryDirectory(prefix="pg08-pack-actions-"))).resolve()
        self.path = scratch / "catalog"
        self.path.mkdir(mode=0o700)
        self.purchase_pack = load_pack(PACKS / "compras" / "1")
        self.deploy_pack = load_pack(PACKS / "devops" / "1")

    @contextmanager
    def owner(self):
        with SessionCatalog(self.path) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                yield runtime.store, runtime.store.versioned_catalog(info.workspace_id)
            finally:
                runtime.close()

    def canonical(self, payload, *, purchase_action=False, pack=None):
        default = self.purchase_pack if purchase_action else self.deploy_pack
        action = "purchase_order" if purchase_action else "deploy_application"
        return canonicalize_pack_payload(pack or default, action_type=action, scope_id=SCOPE, payload=raw(payload))

    @staticmethod
    def cut(store):
        return owner_cut(EvidenceReader(store), lambda: AT)

    def create(self, store, catalog, candidate, key="new"):
        with store._transaction():
            return create_action(catalog, candidate, key, ACTOR, cut=self.cut(store))

    def replace(self, store, catalog, old, candidate, key="replace", material=("lines",)):
        with store._transaction():
            return replace_action(catalog, candidate, old.action_id, old.action_revision, old.payload_hash,
                                  key, ACTOR, material, cut=self.cut(store))

    def assert_rejected(self, code, call, *args, **kwargs):
        with self.assertRaises(CommandRejected) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    @staticmethod
    def counts(catalog):
        labels = ("Action", "ActionRevision", "Approval", "ChangeEvent", "ExecutionReceipt", "SimulatedExecution")
        return tuple(catalog._execute(f"MATCH (n:{label}) RETURN count(n) AS n")[0]["n"] for label in labels)

    def test_material_purchase_revision_preserves_old_payload_and_native_approval_edge(self):
        first = self.canonical(purchase(), purchase_action=True)
        body = purchase()
        body["lines"][0]["unit_price_cents"] += 5
        later = self.canonical(body, purchase_action=True)
        with self.owner() as (store, catalog):
            old = self.create(store, catalog, first)
            with store._transaction():
                catalog._execute(
                    "MATCH (v:ActionRevision {revision_id:$revision}) "
                    "CREATE (a:Approval {session_id:$session,approval_id:'prior-approval'})-[:APPROVES]->(v)",
                    revision=old.revision_id,
                )
            new = self.replace(store, catalog, old, later)
            self.assertEqual((new.previous_action_id, new.logical_proposal_id), (old.action_id, old.logical_proposal_id))
            self.assertEqual((new.action_revision, new.state), (2, "PROPOSED"))
            self.assertNotEqual(new.action_id, old.action_id)
            self.assertNotEqual(new.payload_hash, old.payload_hash)
            self.assertEqual(json.loads(old.canonical_payload)["payload"]["amount_cents"], 850)
            self.assertEqual(json.loads(new.canonical_payload)["payload"]["amount_cents"], 860)
        with self.owner() as (store, catalog), store._read_transaction():
            previous = read_action(catalog, old.action_id, SCOPE)
            current = read_action(catalog, new.action_id, SCOPE)
            self.assertEqual((previous.state, previous.canonical_payload), ("CANCELLED", old.canonical_payload))
            self.assertEqual(current, new)
            self.assertEqual(catalog._execute(
                "MATCH (n:ActionRevision)-[:SUPERSEDES]->(o:ActionRevision) "
                "RETURN n.revision_id AS next, o.revision_id AS prior",
            ), [{"next": new.revision_id, "prior": old.revision_id}])
            self.assertEqual(catalog._execute(
                "MATCH (p:Approval)-[:APPROVES]->(v:ActionRevision) RETURN v.revision_id AS revision",
            ), [{"revision": old.revision_id}])
            self.assertEqual(self.counts(catalog), (2, 2, 1, 2, 0, 0))

    def test_exact_retry_after_reopen_and_conflicting_request_are_durable(self):
        draft = self.canonical(deployment())
        modified = self.canonical(deployment() | {"artifact_digest": "c" * 64})
        with self.owner() as (store, catalog):
            old = self.create(store, catalog, draft)
            new = self.replace(store, catalog, old, modified, material=("artifact_digest",))
        with self.owner() as (store, catalog):
            self.assertEqual(self.create(store, catalog, draft), old)
            self.assertEqual(self.replace(store, catalog, old, modified, material=("artifact_digest",)), new)
            self.assert_rejected("VERSION_CONFLICT", self.create, store, catalog, modified)
            self.assert_rejected("VERSION_CONFLICT", self.replace, store, catalog, old, modified,
                                 key="stale", material=("artifact_digest",))
            with store._read_transaction():
                self.assertEqual(self.counts(catalog), (2, 2, 0, 2, 0, 0))

    def test_pack_binding_change_replaces_identical_payload_but_same_binding_does_not(self):
        draft = self.canonical(deployment())
        next_pack = revised_pack(self.deploy_pack)
        bound = self.canonical(deployment(), pack=next_pack)
        self.assertEqual(draft.payload_hash, bound.payload_hash)
        with self.owner() as (store, catalog):
            old = self.create(store, catalog, draft)
            unchanged = self.replace(store, catalog, old, draft, key="same", material=("target",))
            self.assertEqual(unchanged, old)
            new = self.replace(store, catalog, old, bound, key="pack-change", material=("target",))
            self.assertEqual((new.action_revision, new.pack_version), (2, next_pack.version))
            self.assertEqual(new.payload_hash, old.payload_hash)
            self.assertNotEqual(new.pack_digest, old.pack_digest)
            self.assertEqual(self.replace(store, catalog, old, draft, key="same", material=("target",)), old)
            with store._read_transaction():
                self.assertEqual(self.counts(catalog), (2, 2, 0, 3, 0, 0))

    def test_crossed_scope_and_terminal_action_do_not_create_new_revision(self):
        draft = self.canonical(deployment())
        with self.owner() as (store, catalog):
            old = self.create(store, catalog, draft)
            with store._read_transaction():
                self.assert_rejected("REFERENCE_MISSING", read_action, catalog, old.action_id, "SERVICIOS")
            self.assert_rejected("REFERENCE_MISSING", self.replace, store, catalog, old,
                                 replace(draft, scope_id="SERVICIOS"))
            with store._transaction():
                catalog._execute("MATCH (a:Action {action_id:$id}) SET a.state='EXECUTED'", id=old.action_id)
            self.assert_rejected("ACTION_TERMINAL", self.replace, store, catalog, old, draft)
            with store._read_transaction():
                self.assertEqual(self.counts(catalog), (1, 1, 0, 1, 0, 0))

    def test_failure_after_staging_rolls_back_revision_state_links_and_request(self):
        draft = self.canonical(deployment())
        modified = self.canonical(deployment() | {"artifact_digest": "c" * 64})
        with self.owner() as (store, catalog):
            old = self.create(store, catalog, draft)
            with self.assertRaisesRegex(RuntimeError, "stop after native writes"):
                with store._transaction():
                    staged = replace_action(catalog, modified, old.action_id, 1, old.payload_hash,
                                            "repair", ACTOR, ("artifact_digest",), cut=self.cut(store))
                    self.assertEqual(staged.action_revision, 2)
                    raise RuntimeError("stop after native writes")
        with self.owner() as (store, catalog):
            with store._read_transaction():
                self.assertEqual(read_action(catalog, old.action_id, SCOPE), old)
                self.assertEqual(self.counts(catalog), (1, 1, 0, 1, 0, 0))
            self.assertEqual(self.replace(store, catalog, old, modified, key="repair", material=("artifact_digest",)),
                             staged)

    def test_reopened_document_rejects_missing_or_discordant_predecessor_evidence(self):
        pack = load_pack(PACKS / "fixture_document" / "1")
        scope = "DOCUMENTS"
        body = {"document_id": "fixture-document", "review_version_id": "fixture-review"}

        def document(digest):
            return canonicalize_pack_payload(
                pack, action_type="verify_publication", scope_id=scope, payload=raw(body | {"document_digest": digest}),
            )

        with self.owner() as (store, catalog):
            old = self.create(store, catalog, document("a" * 64))
            new = self.replace(store, catalog, old, document("b" * 64), material=("document_digest",))

        def previous_action(rows, **replacement):
            # Only substitute columns that the lineage reader actually requested.
            return [row | {"action": row["action"] | replacement} if "action" in row else row for row in rows]

        with SessionCatalog(self.path) as lease:
            path = lease.store_path(new.session_id, existing=True)
            before = sha256(path.read_bytes()).hexdigest()
            with VersionedStore._open(path, read_only=True) as connection:
                connection.autocommit = False
                try:
                    VersionedStore.check_workspace(connection, new.session_id, new.workspace_id)
                    view = SimpleNamespace(_session_id=new.session_id, _in_transaction=True,
                                           _execute=connection.execute)
                    catalog = VersionedCatalog(view, new.workspace_id)
                    self.assertEqual(read_action(catalog, new.action_id, scope), new)
                    self.assertEqual(read_action(catalog, old.action_id, scope), replace(old, state="CANCELLED"))
                    native = catalog._execute
                    variants = (
                        ("no predecessor", lambda rows: []),
                        ("ambiguous predecessor", lambda rows: rows * 2),
                        ("no prior action", lambda rows: [row | {"action": None} for row in rows]),
                        ("other scope", lambda rows: previous_action(rows, scope_id="OTHER_DOCUMENTS")),
                        ("different hash", lambda rows: previous_action(rows, payload_hash="0" * 64)),
                        ("different target ID", lambda rows: previous_action(rows, revision_id="0" * 32)),
                        ("different revision", lambda rows: previous_action(rows, action_revision=2)),
                        ("non-integer revision", lambda rows: previous_action(rows, action_revision=True)),
                    )
                    for kind, change in variants:
                        with self.subTest(kind=kind):
                            def observe(query, **parameters):
                                rows = native(query, **parameters)
                                return change(rows) if "[:SUPERSEDES]" in query else rows

                            with patch.object(catalog, "_execute", side_effect=observe):
                                self.assert_rejected("INTEGRITY_ERROR", read_action, catalog, new.action_id, scope)
                    self.assertEqual(read_action(catalog, new.action_id, scope), new)
                finally:
                    connection.rollback()
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), before)

    def test_missing_native_predecessor_makes_replacement_unreadable(self):
        draft = self.canonical(deployment())
        changed = self.canonical(deployment() | {"commit": "d" * 40})
        with self.owner() as (store, catalog):
            old = self.create(store, catalog, draft)
            new = self.replace(store, catalog, old, changed, material=("commit",))
            with store._transaction():
                catalog._execute(
                    "MATCH (:ActionRevision {revision_id:$revision})-[r:SUPERSEDES]->() DELETE r",
                    revision=new.revision_id,
                )
        with self.owner() as (store, catalog), store._read_transaction():
            self.assert_rejected("INTEGRITY_ERROR", read_action, catalog, new.action_id, SCOPE)
