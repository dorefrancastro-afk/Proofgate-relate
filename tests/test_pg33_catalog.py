"""Exercise the owner-thread pack catalog using real scoped Relate fixtures."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.catalog import SessionCatalog
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate.coordinator import CoordinatorConfig, Lifecycle, _SessionRuntime
from proofgate_graph.commands import PublishSourceVersion
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_graph.versioned import CatalogRef, VersionedStore
from proofgate_packs import load_pack, validate_pack
from proofgate_packs import catalog, manifest as pack_manifest
from proofgate_packs.catalog import (
    ActivatePack, CatalogCoordinator, CatalogSettings, CompileCatalogPlan, DiscoverPacks, ResolveCatalog,
)
from proofgate_resolution.model import AuthorityAnchor
from proofgate_resolution.work_unit import WorkCut


CHECKOUT = Path(__file__).resolve().parents[1]
SCOPE = "OPERACIONES"
PUBLISHER = "fixture-pack-publisher"
SOURCE_ONLY = "fixture-source-publisher"
REVIEWER = "fixture-reviewer"
ANCHOR_ACTOR = "fixture-bootstrap"
ANCHOR_ID = "pg33-bootstrap-v1"
PUBLISH_GRANT = "pg33-publish-pack"
SOURCE_GRANT = "pg33-publish-source"
START = "2026-11-22T12:00:00Z"
T0 = datetime.fromisoformat(START)
T1 = T0 + timedelta(minutes=10)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def seal_manifest(manifest):
    manifest.pop("manifest_sha256")
    manifest["manifest_sha256"] = sha256(canonical(manifest)).hexdigest()
    return canonical(manifest)


def pack_version(pack, version):
    manifest = pack.manifest
    manifest["version"] = version
    return validate_pack(seal_manifest(manifest), dict(pack.files))


def forged_operator_pack(pack):
    manifest = pack.manifest
    files = dict(pack.files)
    path = manifest["rules"][0]
    rule = json.loads(files[path])
    rule["operator"] = {"id": "unknown_operator", "version": 1}
    files[path] = canonical(rule)
    manifest["files"][path] = sha256(files[path]).hexdigest()
    raw_manifest = seal_manifest(manifest)
    return replace(pack, digest=manifest["manifest_sha256"], manifest_bytes=raw_manifest,
                   files=tuple(sorted(files.items())))


def record_negative(name, observation):
    destination = os.environ.get("PROOFGATE_PG33_NEGATIVE_DIR")
    if destination is None:
        return
    folder = Path(destination)
    folder.mkdir(mode=0o700, exist_ok=True)
    with (folder / f"{name}.json").open("x", encoding="utf-8") as output:
        output.write(json.dumps(observation, indent=2, sort_keys=True) + "\n")


def authority(source_id, version, actor, scope, operations):
    raw = canonical({"actor_id": actor, "operations": operations})
    return PublishSourceVersion(source_id, version, raw.decode(), sha256(raw).hexdigest(),
                                "AUTHORITY", scope, START, None, "fixture:PG33")


def seed_workspace(directory):
    directory.mkdir(mode=0o700)
    root = authority("pg33-bootstrap", ANCHOR_ID, ANCHOR_ACTOR, None, ["PUBLISH_SOURCE"])
    pack = authority(PUBLISH_GRANT, f"{PUBLISH_GRANT}-v1", PUBLISHER, SCOPE, ["PUBLISH_PACK"])
    source = authority(SOURCE_GRANT, f"{SOURCE_GRANT}-v1", SOURCE_ONLY, SCOPE, ["PUBLISH_SOURCE"])
    with SessionCatalog(directory) as lease:
        runtime = _SessionRuntime(lease, VersionedStore)
        info = runtime.open()
        try:
            for sequence, draft in enumerate((root, pack, source), 1):
                runtime.store.publish_source_version(draft)
                _record_event(History(runtime.store), ChangeEvent(
                    f"pg33-authority-publication-{sequence}", "PUBLISH_SOURCE",
                    Ref("SourceVersion", draft.source_version_id), ANCHOR_ACTOR, START, START, sequence,
                    canonical({"authority_version_id": ANCHOR_ID}).decode(),
                ))
        finally:
            runtime.close()
    return info, (AuthorityAnchor(ANCHOR_ID, root.content_hash),)


def observe_catalog(path):
    with relate.connect(str(path), read_only=True) as native:
        packs = native.execute(
            "MATCH (p:DomainPackVersion) RETURN properties(p) AS node ORDER BY p.logical_id,p.version",
        ).data()
        activations = native.execute(
            "MATCH (e:ChangeEvent {event_type:'PUBLISH_PACK'})-[:TARGETS]->(p:DomainPackVersion) "
            "RETURN properties(e) AS event, p.logical_id AS target_id, p.version AS target_version "
            "ORDER BY e.recorded_sequence",
        ).data()
        counts = {label: native.execute(f"MATCH (n:{label}) RETURN count(n) AS n").data()[0]["n"]
                  for label in ("DomainPackVersion", "PolicyVersion", "RuleVersion", "ChangeEvent",
                                "Action", "Decision", "ExecutionReceipt", "SimulatedExecution", "ExecutionKey")}
    return {"packs": packs, "activations": activations, "counts": counts}


class CatalogActivationContractTests(unittest.TestCase):
    def test_unconfirmed_publication_history_cannot_authorize_a_write_or_retry(self):
        pack = load_pack(CHECKOUT / "app/fixtures/packs/compras/3")
        command = ActivatePack(pack, SCOPE, None)
        cut = WorkCut(T0, 4)
        owner_view, reader = object(), object()
        accepted = {"version": pack.version, "digest": pack.digest, "actor_id": PUBLISHER}
        for stream in ((), (accepted,)):
            with (
                self.subTest(existing=bool(stream)),
                patch.object(catalog, "_events", return_value={pack.pack_id: stream}),
                patch.object(catalog, "_publication_links_agree", return_value=False) as corroborate,
                patch.object(catalog, "_put_pack") as store,
                patch.object(catalog, "_record_activation") as journal,
                patch.object(catalog, "_stored_pack") as read_retry,
            ):
                with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
                    catalog._activation(owner_view, command, PUBLISHER, PUBLISH_GRANT, (ANCHOR_ID,), cut, reader, ())
                corroborate.assert_called_once_with(owner_view, SCOPE, cut.recorded_sequence,
                                                    {pack.pack_id: stream}, pack_id=pack.pack_id)
                store.assert_not_called()
                journal.assert_not_called()
                read_retry.assert_not_called()


class PackCatalogTests(unittest.TestCase):
    def test_native_catalog_uses_declared_selector_format_before_resolving_or_compiling(self):
        original = load_pack(CHECKOUT / "app/fixtures/packs/fixture_document/1")
        # Adapt only the fictional pack to the scope of this catalog fixture.
        manifest = json.loads(canonical(original.manifest).replace(b'"DOCUMENTS"', canonical(SCOPE)))
        files = {name: raw.replace(b'"DOCUMENTS"', canonical(SCOPE)) for name, raw in original.files}
        path = manifest["action_types"]["verify_publication"]["schema"]
        schema = json.loads(files[path])
        schema["payload"]["properties"]["environment"] = {"type": "string", "format": "sha256"}
        files[path] = canonical(schema)
        manifest["files"] = {name: sha256(raw).hexdigest() for name, raw in files.items()}
        pack = validate_pack(seal_manifest(manifest), files)
        valid = "a" * 64

        with self.worker() as owner:
            event = self.activation(owner, pack, None, T0)
        before = observe_catalog(self.info.store_path)
        target = (pack.pack_id, SCOPE, "verify_publication")
        with self.worker() as owner:
            for environment in (None, valid):
                with self.subTest(environment=environment):
                    resolved = self.success(self.submit(owner, ResolveCatalog(*target, environment),
                                                        actor=REVIEWER, operation="RESOLVE_CATALOG"))
                    self.assertEqual((resolved["status"], resolved["scope_revision"]), ("RESOLVED", event["event_id"]))
                    self.assertEqual(len(resolved["applicable_rule_versions"]), 2)
                    compiled = self.success(self.submit(owner, CompileCatalogPlan(*target, environment),
                                                        actor=REVIEWER, operation="COMPILE_POLICY"))
                    self.assertEqual((compiled.environment, compiled.scope_revision), (environment, event["event_id"]))
                    self.assertEqual(len(compiled.rules), 2)
            for environment in ("production", valid.upper(), " " + valid):
                with self.subTest(environment=environment):
                    resolved = self.success(self.submit(owner, ResolveCatalog(*target, environment),
                                                        actor=REVIEWER, operation="RESOLVE_CATALOG"))
                    self.assertEqual((resolved["status"], resolved["reasons"]), ("UNKNOWN", ("SELECTOR_INPUT_INVALID",)))
                    self.assertEqual(resolved["applicable_rule_versions"], ())
                    self.assertEqual(resolved["rejected_selectors"], ())
                    compiled = self.submit(owner, CompileCatalogPlan(*target, environment),
                                           actor=REVIEWER, operation="COMPILE_POLICY")
                    self.assertEqual((compiled.status, compiled.code, compiled.value),
                                     (ResultStatus.REJECTED, "SELECTOR_INPUT_INVALID", None))
        self.assertEqual(observe_catalog(self.info.store_path), before)

    def test_publication_rejects_claimed_approvals_source_without_writes(self):
        from test_pg34_declarative import compare_purchase

        legacy = compare_purchase(
            self.purchase, "distinct_approvals", {"approvals": {"source": "action", "field": "approvals"}},
            {"minimum": 2, "roles": ["approver"]},
            {"approvals": {"type": "array", "items": {"type": "string"}, "maxItems": 4}},
        )
        with self.worker() as owner:
            result = self.submit(owner, ActivatePack(legacy, SCOPE, None, T0))
            self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "UNTRUSTED_APPROVAL_INPUT"))
        self.assertEqual(observe_catalog(self.info.store_path), self.initial)

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="proofgate-pg33-"))).resolve()
        self.directory = self.root / "workspace"
        self.time = T0
        self.info, self.anchors = seed_workspace(self.directory)
        fixtures = CHECKOUT / "app/fixtures/packs"
        self.purchase = load_pack(fixtures / "compras/1")
        self.deploy = load_pack(fixtures / "devops/1")
        self.initial = observe_catalog(self.info.store_path)

    def settings(self, directory, anchors):
        return CatalogSettings(CoordinatorConfig(directory), lambda: self.time,
                               {(PUBLISHER, SCOPE): PUBLISH_GRANT, (SOURCE_ONLY, SCOPE): SOURCE_GRANT},
                               anchors)

    @contextmanager
    def worker(self, *, directory=None, anchors=None):
        settings = self.settings(directory or self.directory, anchors or self.anchors)
        owner = CatalogCoordinator.start(settings, store_factory=VersionedStore)
        try:
            self.assertEqual(owner.state, Lifecycle.READY, owner.startup_error)
            yield owner
        finally:
            owner.shutdown()

    def submit(self, owner, payload, *, actor=PUBLISHER, scopes=frozenset({SCOPE}), workspace=None,
               session=None, operation=None):
        active = owner.session
        if operation is None:
            operation = "DISCOVER_PACKS" if isinstance(payload, DiscoverPacks) else "PUBLISH_PACK"
        context = TrustedContext(workspace or active.workspace_id, session or active.session_id,
                                 actor, scopes, operation)
        return owner.submit(CommandEnvelope(uuid4().hex, active.session_id, payload), context).result(timeout=15)

    def success(self, result):
        self.assertEqual(result.status, ResultStatus.SUCCEEDED, result.code)
        return result.value

    def discover(self, owner, scope=SCOPE):
        rows = self.success(self.submit(owner, DiscoverPacks(scope), actor=REVIEWER, scopes=frozenset({scope})))
        return {row["pack_id"]: row for row in rows}

    def activation(self, owner, pack, expected, at, *, status="ACTIVE"):
        record = self.success(self.submit(owner, ActivatePack(pack, SCOPE, expected, at)))
        self.assertEqual(tuple(record[key] for key in ("pack_id", "version", "digest", "scope_id", "status")),
                         (pack.pack_id, pack.version, pack.digest, SCOPE, status))
        self.assertIn(f"{PUBLISH_GRANT}-v1", record["authority_version_ids"])
        self.assertEqual(datetime.fromisoformat(record["effective_at"]), at)
        return record

    def assert_discovery(self, owner, purchase, deploy):
        found = self.discover(owner)
        self.assertEqual(set(found), {purchase.pack_id, deploy.pack_id})
        for pack, action in ((purchase, "purchase_order"), (deploy, "deploy_application")):
            row = found[pack.pack_id]
            self.assertEqual((row["version"], row["digest"], row["status"]), (pack.version, pack.digest, "ACTIVE"))
            self.assertEqual(tuple(row["action_types"]), (action,))

    def assert_events(self, native, expected):
        self.assertEqual(len(native["activations"]), len(expected))
        self.assertEqual(len(native["packs"]), len(expected))
        prior = {}
        for row, observed in zip(expected, native["activations"], strict=True):
            event = observed["event"]
            for key in ("event_id", "digest", "version", "scope_id", "recorded_sequence", "pack_id", "effective_at"):
                self.assertEqual(event[key], row[key])
            self.assertEqual(event["actor_id"], PUBLISHER)
            self.assertEqual(tuple(json.loads(event["authority_version_ids"])), tuple(row["authority_version_ids"]))
            self.assertEqual(event.get("previous_version"), prior.get(row["pack_id"]))
            prior[row["pack_id"]] = row["version"]
            self.assertEqual((observed["target_id"], observed["target_version"]), (row["pack_id"], row["version"]))
        by_identity = {(row["pack_id"], row["version"]): row for row in expected}
        for item in native["packs"]:
            fields = item["node"]
            self.assertEqual(fields["workspace_id"], self.info.workspace_id)
            self.assertEqual(fields["session_id"], self.info.session_id)
            self.assertEqual(sha256(fields["canonical"].encode()).hexdigest(), fields["sha256"])
            manifest = json.loads(json.loads(fields["canonical"])["manifest"])
            row = by_identity[fields["logical_id"], fields["version"]]
            self.assertEqual(manifest["manifest_sha256"], row["digest"])
        self.assertEqual(native["counts"]["ChangeEvent"], self.initial["counts"]["ChangeEvent"] + len(expected))
        for label in ("Action", "Decision", "ExecutionReceipt", "SimulatedExecution", "ExecutionKey"):
            self.assertEqual(native["counts"][label], 0)

    def record_lifecycle(self, native):
        folder = os.environ.get("PROOFGATE_PG33_ARTIFACT_DIR")
        if folder is None:
            return
        root = Path(folder)
        root.mkdir(mode=0o700)
        (root / "observed.json").write_text(json.dumps(native, indent=2, sort_keys=True) + "\n")
        with (root / "catalog.rl").open("xb") as store:
            store.write(self.info.store_path.read_bytes())

    def test_two_packs_are_scoped_and_a_scheduled_version_survives_reopen(self):
        v2 = pack_version(self.purchase, 2)
        v3 = pack_version(self.purchase, 3)
        with self.worker() as owner:
            self.assertEqual(self.discover(owner), {})
            purchase = self.activation(owner, self.purchase, None, T0)
            deploy = self.activation(owner, self.deploy, None, T0)
            retry = self.activation(owner, self.purchase, None, T0)
            self.assertEqual(retry, purchase)
            stale = self.submit(owner, ActivatePack(v2, SCOPE, None, T0))
            self.assertEqual((stale.status, stale.code), (ResultStatus.REJECTED, "VERSION_CONFLICT"))
            scheduled = self.activation(owner, v2, 1, T1, status="SCHEDULED")
            for effective in (T1 - timedelta(seconds=1), T1):
                with self.subTest(effective=effective):
                    conflict = self.submit(owner, ActivatePack(v3, SCOPE, 2, effective))
                    self.assertEqual((conflict.status, conflict.code),
                                     (ResultStatus.REJECTED, "CATALOG_EFFECTIVE_CONFLICT"))
            self.assert_discovery(owner, self.purchase, self.deploy)
            self.assertEqual(self.discover(owner, "SERVICIOS"), {})

        with self.worker() as reopened:
            self.assertEqual((reopened.session.workspace_id, reopened.session.session_id),
                             (self.info.workspace_id, self.info.session_id))
            self.time = T1 - timedelta(microseconds=1)
            self.assert_discovery(reopened, self.purchase, self.deploy)
            self.time = T1
            self.assert_discovery(reopened, v2, self.deploy)
        durable = observe_catalog(self.info.store_path)
        self.assert_events(durable, (purchase, deploy, scheduled))
        self.record_lifecycle(durable)

        second = self.root / "second"
        info, anchors = seed_workspace(second)
        self.assertNotEqual(info.workspace_id, self.info.workspace_id)
        with self.worker(directory=second, anchors=anchors) as independent:
            self.assertEqual(self.discover(independent), {})
            denied = self.submit(independent, ActivatePack(self.purchase, SCOPE, None, T1),
                                 workspace=self.info.workspace_id)
            self.assertEqual(denied.status, ResultStatus.REJECTED)
        self.assertEqual(observe_catalog(info.store_path)["packs"], [])

    def test_source_only_authority_and_crossed_context_do_not_mutate_catalog(self):
        payload = ActivatePack(self.purchase, SCOPE, None, T0)
        with self.worker() as owner:
            self.assertEqual(self.discover(owner), {})
            for context, code in (
                ({"actor": SOURCE_ONLY}, "UNAUTHORIZED"),
                ({"scopes": frozenset({"SERVICIOS"})}, "UNAUTHORIZED"),
                ({"workspace": "f" * 32}, "SESSION_MISMATCH"),
                ({"session": "e" * 32}, "SESSION_MISMATCH"),
                ({"operation": "DISCOVER_PACKS"}, "UNAUTHORIZED"),
            ):
                with self.subTest(context=context):
                    rejected = self.submit(owner, payload, **context)
                    self.assertEqual((rejected.status, rejected.code), (ResultStatus.REJECTED, code))
            foreign_scope = self.submit(owner, ActivatePack(self.purchase, "SERVICIOS", None, T0),
                                        scopes=frozenset({"SERVICIOS"}))
            self.assertEqual(foreign_scope.status, ResultStatus.REJECTED)
            self.assertEqual(self.discover(owner), {})
        self.assertEqual(observe_catalog(self.info.store_path), self.initial)

    def test_forged_validated_pack_cannot_bypass_operator_validation(self):
        forged = forged_operator_pack(self.purchase)
        self.assertIs(type(forged), type(self.purchase))
        self.assertNotEqual(forged.digest, self.purchase.digest)
        with self.worker() as owner:
            result = self.submit(owner, ActivatePack(forged, SCOPE, None, T0))
            self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "OPERATOR_UNKNOWN"))
            self.assertEqual(self.discover(owner), {})
        observed = observe_catalog(self.info.store_path)
        self.assertEqual(observed, self.initial)
        record_negative("forged-validated-pack", {
            "operation": "PUBLISH_PACK", "config_sha256": forged.digest,
            "result": result.status, "error": result.code,
            "before_counts": self.initial["counts"], "after_counts": observed["counts"],
        })

    def test_registry_loss_after_reopen_requires_review_without_writing(self):
        with self.worker() as owner:
            active = self.activation(owner, self.purchase, None, T0)
            self.assertEqual(tuple(active["action_types"]), ("purchase_order",))
        before = observe_catalog(self.info.store_path)
        operators = dict(pack_manifest.OPERATORS)
        del operators["exists", 1]
        with patch.object(pack_manifest, "OPERATORS", operators), self.worker() as reopened:
            rows = self.discover(reopened)
            self.assertEqual(set(rows), {self.purchase.pack_id})
            current = rows[self.purchase.pack_id]
            self.assertEqual(current, active | {"action_types": (), "status": "REVIEW_REQUIRED"})
        observed = observe_catalog(self.info.store_path)
        self.assertEqual(observed, before)
        record_negative("operator-missing-after-reopen", {
            "operation": "DISCOVER_PACKS", "removed_operator": ["exists", 1],
            "previous_discovery": active, "incompatible_discovery": current,
            "before_counts": before["counts"], "after_counts": observed["counts"],
        })

    def test_missing_recorded_authority_fails_closed_after_owner_reopen(self):
        with self.worker() as owner:
            active = self.activation(owner, self.purchase, None, T0)
            self.assertEqual(self.discover(owner), {self.purchase.pack_id: active})
        original = observe_catalog(self.info.store_path)
        original_hash = sha256(self.info.store_path.read_bytes()).hexdigest()
        fixture = self.root / "without-authority"
        shutil.copytree(self.directory, fixture)
        with SessionCatalog(fixture) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            copy = runtime.open()
            try:
                with runtime.store._transaction():
                    rows = runtime.store._execute(
                        "MATCH (e:ChangeEvent {event_id:$event,session_id:$session,event_type:'PUBLISH_PACK'}) "
                        "SET e.authority_version_ids=$authority RETURN e.authority_version_ids AS authority",
                        {"event": active["event_id"], "session": copy.session_id, "authority": "[]"},
                    ).data()
                    self.assertEqual(rows, [{"authority": "[]"}])
            finally:
                runtime.close()

        modified = observe_catalog(copy.store_path)
        original_link, = original["activations"]
        modified_link, = modified["activations"]
        self.assertEqual(modified_link, original_link | {
            "event": original_link["event"] | {"authority_version_ids": "[]"},
        })
        self.assertEqual(modified["packs"], original["packs"])
        self.assertEqual(modified["counts"], original["counts"])
        with self.worker(directory=fixture) as reopened:
            discovery = self.submit(reopened, DiscoverPacks(SCOPE), actor=REVIEWER)
            publish = self.submit(reopened, ActivatePack(self.deploy, SCOPE, None, T0))
            for result in (discovery, publish):
                self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "CATALOG_AUTHORITY_UNVERIFIED"))
                self.assertIsNone(result.value)
        observed = observe_catalog(copy.store_path)
        self.assertEqual(observed, modified)
        self.assertEqual(observe_catalog(self.info.store_path), original)
        self.assertEqual(sha256(self.info.store_path.read_bytes()).hexdigest(), original_hash)
        self.assertEqual((observed["counts"]["ExecutionReceipt"], observed["counts"]["SimulatedExecution"]), (0, 0))
        record_negative("missing-recorded-authority", {
            "event_id": active["event_id"], "authority_before": active["authority_version_ids"],
            "authority_after": json.loads(modified_link["event"]["authority_version_ids"]),
            "discovery": {"status": discovery.status, "code": discovery.code, "value": discovery.value},
            "subsequent_publish": {"status": publish.status, "code": publish.code, "value": publish.value},
            "before_counts": modified["counts"], "after_counts": observed["counts"],
            "original_store_sha256": original_hash,
        })

    def test_fault_after_native_version_staging_rolls_back_catalog_and_event(self):
        def abort_after_staging(staged, event):
            ref = CatalogRef("DomainPackVersion", self.purchase.pack_id, 1)
            version = staged.get(ref)
            self.assertIsNotNone(version)
            self.assertEqual(event["pack_id"], self.purchase.pack_id)
            self.assertEqual(event["recorded_sequence"], 4)
            self.assertTrue(version.references)
            raise CommandRejected("INJECTED_CATALOG_FAILURE")

        with self.worker() as owner:
            payload = ActivatePack(self.purchase, SCOPE, None, T0)
            with patch.object(catalog, "_record_activation", side_effect=abort_after_staging) as gate:
                rejected = self.submit(owner, payload)
            gate.assert_called_once()
            self.assertEqual((rejected.status, rejected.code), (ResultStatus.REJECTED, "INJECTED_CATALOG_FAILURE"))
            self.assertEqual(self.discover(owner), {})
        self.assertEqual(observe_catalog(self.info.store_path), self.initial)
        with self.worker() as reopened:
            approved = self.activation(reopened, self.purchase, None, T0)
        self.assert_events(observe_catalog(self.info.store_path), (approved,))


if __name__ == "__main__":
    unittest.main()
