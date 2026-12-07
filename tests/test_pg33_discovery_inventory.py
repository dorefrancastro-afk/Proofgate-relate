"""Exercise scoped catalog discovery over the sealed neutral Relate fixture."""

from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgate.catalog import SessionCatalog
from proofgate.catalog_cli import _BOOTSTRAP_ACTOR, _authority
from proofgate.commands import CommandRejected
from proofgate.coordinator import SessionInfo
from proofgate.session_read import _read_current_session
from proofgate_evidence.historical import _HistoricalStore
from proofgate_graph.versioned import VersionedCatalog
from proofgate_packs.catalog import (
    CompileCatalogPlan, ResolveCatalog, _discover, _event_identity, _resolve_catalog,
)
from proofgate_resolution import AuthorityAnchor
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import WorkCut


FIXTURE = os.environ.get("PROOFGATE_PG33_SEALED_CATALOG")
_STORE = "aa11aa4dbc37485fa53635f4e8c140fb.rl"
_REPORT = "f614700c657e4e19ae313d55a6ee1b7c.json"
_STORE_SHA = "4371e41d7102d7e8f84280a39dd4c5f00bb07a35353831ac0418e08f63532db5"
_REPORT_SHA = "31c0da13e42876a95e16316ed93cd15d49cb0d20855b72112a29afe5dc4ae3c8"


class _CatalogReadStore(_HistoricalStore):
    @property
    def _in_transaction(self):
        return self.connection._transaction_open()


@unittest.skipUnless(FIXTURE, "sealed documentary catalog fixture not provisioned")
class DiscoveryInventoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(FIXTURE)
        source = self.root / _STORE
        report_path = self.root / "reports" / _REPORT
        self.assertEqual(sha256(source.read_bytes()).hexdigest(), _STORE_SHA)
        raw = report_path.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), _REPORT_SHA)
        report = json.loads(raw)
        self.assertEqual(report["evidence_origin"], "fictional_fixture")
        self.session = SessionInfo(report["session_id"], source, "full", 1, report["workspace_id"])
        self.scoped = report["scope_id"]
        self.activation = report["activation"]
        cut = self.activation["recorded_sequence"]
        self.at = WorkCut(datetime.fromisoformat(self.activation["effective_at"]), cut)
        self.before = WorkCut(self.at.effective_at, cut - 1)
        bootstrap = _authority(_BOOTSTRAP_ACTOR, _BOOTSTRAP_ACTOR, None, "PUBLISH_SOURCE")
        self.anchors = (AuthorityAnchor(bootstrap.source_version_id, bootstrap.content_hash),)
        self.addCleanup(lambda: self.assertEqual(sha256(report_path.read_bytes()).hexdigest(), _REPORT_SHA))
        self.addCleanup(lambda: self.assertEqual(sha256(source.read_bytes()).hexdigest(), _STORE_SHA))

    def read(self, cut, *, scope=None, observation=None, command=None):
        scope = self.scoped if scope is None else scope
        with SessionCatalog(self.root)._read_existing_lease() as lease:
            with _read_current_session(lease, self.session) as (native, _):
                store = _CatalogReadStore(self.session.session_id, native)
                catalog = VersionedCatalog(store, self.session.workspace_id)
                reader = EvidenceReader(store)

                def read_catalog():
                    if command is None:
                        return _discover(catalog, scope, cut, reader, self.anchors)
                    return _resolve_catalog(catalog, command, cut, reader, self.anchors)

                if observation is None:
                    return read_catalog()
                execute = catalog._execute

                def observe(query, **parameters):
                    return observation(query, execute(query, **parameters))

                with patch.object(catalog, "_execute", side_effect=observe):
                    return read_catalog()

    def test_native_discovery_preserves_scope_and_known_cut(self):
        expected = self.activation | {"action_types": tuple(self.activation["action_types"]),
                                     "authority_version_ids": tuple(self.activation["authority_version_ids"])}
        self.assertEqual(self.read(self.at), (expected,))
        self.assertEqual(self.read(self.before), ())
        self.assertEqual(self.read(self.at, scope="OTHER"), ())

    def test_discovery_withholds_catalog_when_linked_publication_loses_its_scope(self):
        for scope in ("OTHER", None):
            with self.subTest(declared_scope=scope):
                def drifted_scope(query, rows):
                    if "OPTIONAL MATCH (e)-[:TARGETS]->(v)" in query:
                        self.assertEqual([row["event"]["event_id"] for row in rows], [self.activation["event_id"]])
                        return []
                    if "<-[:TARGETS]-(e:ChangeEvent)" in query:
                        [row] = rows
                        event = row["event"].copy()
                        self.assertEqual(event["event_id"], self.activation["event_id"])
                        if scope is None:
                            event.pop("scope_id")
                        else:
                            event["scope_id"] = scope
                        return [row | {"event": event}]
                    return rows

                with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
                    self.read(self.at, observation=drifted_scope)

    def test_discovery_withholds_catalog_when_linked_publication_has_no_sequence(self):
        def lost_sequence(query, rows):
            if "<-[:TARGETS]-(e:ChangeEvent)" in query:
                [row] = rows
                return [row | {"event": row["event"] | {"recorded_sequence": None}}]
            return rows

        with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
            self.read(self.at, observation=lost_sequence)

    def test_discovery_withholds_catalog_when_target_version_is_not_an_integer(self):
        for version in (True, 1.0):
            with self.subTest(version=version, kind=type(version).__name__):
                def invalid_version(query, rows):
                    if "<-[:TARGETS]-(e:ChangeEvent)" in query:
                        [row] = rows
                        return [row | {"target_version": version}]
                    return rows

                with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
                    self.read(self.at, observation=invalid_version)

    def test_discovery_withholds_catalog_with_duplicate_reverse_witness(self):
        def duplicated_link(query, rows):
            if "<-[:TARGETS]-(e:ChangeEvent)" in query:
                self.assertEqual(len(rows), 1)
                return rows * 2
            return rows

        with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
            self.read(self.at, observation=duplicated_link)

    def named_command(self, command_type=ResolveCatalog, **kwargs):
        pack = self.activation["pack_id"]
        (action,) = self.activation["action_types"]
        return command_type(pack, self.scoped, action, **kwargs)

    def test_resolve_and_compile_named_publication_at_native_cut(self):
        request = self.named_command()
        selection = self.read(self.at, command=request)
        self.assertEqual((selection["status"], selection["scope_revision"], selection["pack_version"],
                          selection["pack_digest"], selection["knowledge_cutoff_sequence"]),
                         ("RESOLVED", self.activation["event_id"], self.activation["version"],
                          self.activation["digest"], self.at.recorded_sequence))
        self.assertTrue(selection["applicable_rule_versions"])
        plan = self.read(self.at, command=self.named_command(CompileCatalogPlan))
        self.assertEqual((plan.pack_id, plan.pack_version, plan.pack_digest, plan.scope_revision,
                          plan.knowledge_cutoff_sequence), (request.pack_id, selection["pack_version"],
                          selection["pack_digest"], selection["scope_revision"], self.at.recorded_sequence))
        self.assertEqual(tuple((rule.rule_id, rule.version) for rule in plan.rules),
                         tuple((rule["rule_id"], rule["version"]) for rule in selection["applicable_rule_versions"]))

        historical = replace(request, knowledge_cutoff_sequence=self.before.recorded_sequence)
        pre_effective = replace(self.at, effective_at=self.at.effective_at - timedelta(microseconds=1))
        for cut, command in ((self.at, historical), (pre_effective, request),
                             (self.at, replace(request, scope_id="OTHER"))):
            with self.subTest(cut=cut, request=command):
                missing = self.read(cut, command=command)
                self.assertEqual((missing["status"], missing["reasons"]), ("UNKNOWN", ("CATALOG_NOT_ACTIVE",)))
                self.assertIsNone(missing["pack_version"])

    def test_named_resolution_does_not_fall_back_when_a_later_link_has_discordant_scope(self):
        request = self.named_command()
        known = replace(self.at, recorded_sequence=self.at.recorded_sequence + 1)

        def hidden_successor(query, rows):
            if "<-[:TARGETS]-(e:ChangeEvent)" not in query:
                return rows
            [row] = rows
            version = row["target_version"] + 1
            event_id = _event_identity(self.session.workspace_id, self.session.session_id,
                                       self.scoped, request.pack_id, version)
            event = row["event"] | {"event_id": event_id, "scope_id": "OTHER",
                                    "recorded_sequence": known.recorded_sequence, "version": version}
            return [row, row | {"event": event, "target_version": version,
                                "target_id": f"{request.pack_id}@{version}"}]

        result = self.read(known, command=request, observation=hidden_successor)
        self.assertEqual((result["status"], result["reasons"]), ("UNKNOWN", ("CATALOG_INTEGRITY",)))
        self.assertEqual((result["scope_revision"], result["pack_version"], result["pack_digest"]),
                         (None, None, None))
        self.assertEqual(result["applicable_rule_versions"], ())
        with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
            self.read(known, command=self.named_command(CompileCatalogPlan), observation=hidden_successor)

    def test_named_resolution_and_compilation_withhold_discordant_targets(self):
        def discordant_target(query, rows):
            if "<-[:TARGETS]-(e:ChangeEvent)" in query:
                [row] = rows
                return [row | {"target_id": "discordant-fixture@1"}]
            return rows

        resolution = self.read(self.at, command=self.named_command(), observation=discordant_target)
        self.assertEqual((resolution["status"], resolution["reasons"]), ("UNKNOWN", ("CATALOG_INTEGRITY",)))
        self.assertIsNone(resolution["scope_revision"])
        self.assertEqual(resolution["applicable_rule_versions"], ())
        with self.assertRaisesRegex(CommandRejected, "CATALOG_INTEGRITY"):
            self.read(self.at, command=self.named_command(CompileCatalogPlan), observation=discordant_target)
