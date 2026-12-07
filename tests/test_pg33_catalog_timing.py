"""Exercise catalogue timing against a disposable neutral Relate store."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
import unittest

from proofgate.catalog import SessionCatalog
from proofgate.commands import ResultStatus
from proofgate.coordinator import _SessionRuntime
from proofgate_graph.versioned import VersionedStore
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_packs.catalog_timing import _observe_catalog_timing
from proofgate_resolution.work_unit import WorkCut

import test_pg11_document_core as document
import test_pg33_catalog as fixture


class CatalogTimingTests(unittest.TestCase):
    def setUp(self):
        self.case = document.DocumentCoreTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.pack = document.document_pack()
        self.publisher_source = "fixture-finite-publication"
        grant = fixture.authority(
            self.publisher_source, self.publisher_source + "-v1", fixture.PUBLISHER, fixture.SCOPE,
            ["PUBLISH_PACK"],
        )
        valid_to = fixture.T1.isoformat().replace("+00:00", "Z")
        self.case._write_inputs(replace(grant, valid_to=valid_to), stamp=fixture.START)
        self.settings = replace(self.case.settings, authority_sources={
            (fixture.PUBLISHER, fixture.SCOPE): self.publisher_source,
        })

    def _publish(self, *, later=False):
        with self._coordinator() as owner:
            first = self.case.submit(
                owner, ActivatePack(self.pack, fixture.SCOPE, None, fixture.T0), "PUBLISH_PACK", fixture.PUBLISHER,
            )
            second = self.case.submit(
                owner, ActivatePack(fixture.pack_version(self.pack, 3), fixture.SCOPE, 1, fixture.T1),
                "PUBLISH_PACK", fixture.PUBLISHER,
            )
            self.assertEqual((first["status"], second["status"]), ("ACTIVE", "SCHEDULED"))
            events = [first, second]
            if later:
                third = self.case.submit(
                    owner,
                    ActivatePack(fixture.pack_version(self.pack, 4), fixture.SCOPE, 3,
                                 fixture.T1 + timedelta(minutes=10)),
                    "PUBLISH_PACK", fixture.PUBLISHER,
                )
                self.assertEqual(third["status"], "SCHEDULED")
                events.append(third)
        return tuple(events)

    @contextmanager
    def _coordinator(self):
        owner = CatalogCoordinator.start(self.settings)
        try:
            yield owner
        finally:
            owner.shutdown()

    @contextmanager
    def _native(self):
        with SessionCatalog(self.case.root) as lease:
            runtime = _SessionRuntime(lease, VersionedStore)
            info = runtime.open()
            try:
                yield runtime.store.versioned_catalog(info.workspace_id)
            finally:
                runtime.close()

    def _observe(self, catalog, at, sequence, *, scope=fixture.SCOPE):
        with catalog._store._read_transaction():
            return _observe_catalog_timing(
                catalog, self.pack.pack_id, scope, WorkCut(at, sequence), anchors=self.settings.anchors,
            )

    def test_known_schedule_and_historical_cut_at_boundary(self):
        first, second, third = self._publish(later=True)
        sequence = third["recorded_sequence"]
        before = fixture.observe_catalog(self.case.info.store_path)
        with self._native() as catalog:
            near = self._observe(catalog, fixture.T1 - timedelta(microseconds=1), sequence)
            old = self._observe(catalog, fixture.T1, first["recorded_sequence"])
            reached = self._observe(catalog, fixture.T1, sequence)
            tail = self._observe(catalog, fixture.T1 + timedelta(minutes=10), sequence)
            foreign = self._observe(catalog, fixture.T0, sequence, scope="SERVICIOS")
        self.assertEqual((near.status, near.reuse_evidence), ("BOUNDED_AT_CUT", "INCOMPLETE"))
        self.assertEqual(near.cut, WorkCut(fixture.T1 - timedelta(microseconds=1), sequence))
        self.assertEqual((near.workspace_id, near.session_id, near.scope_id),
                         (self.case.info.workspace_id, self.case.info.session_id, fixture.SCOPE))
        self.assertEqual((near.current.version, near.current.event_ref.id), (1, first["event_id"]))
        next_activation = near.next_activation
        self.assertEqual((next_activation.version, next_activation.digest, next_activation.event_ref.id,
                          next_activation.recorded_at, next_activation.effective_at, next_activation.recorded_sequence),
                         (3, second["digest"], second["event_id"], fixture.T0, fixture.T1,
                          second["recorded_sequence"]))
        self.assertEqual(next_activation.authority_version_ids, second["authority_version_ids"])
        self.assertIn(self.publisher_source + "-v1", next_activation.authority_version_ids)
        self.assertEqual((next_activation.actor_id, next_activation.authority_source_id),
                         (fixture.PUBLISHER, self.publisher_source))
        self.assertEqual((old.status, old.current.version, old.next_activation, old.reason),
                         ("INCOMPLETE", 1, None, "CATALOG_END_UNPROVEN"))
        self.assertEqual((reached.status, reached.current.version, reached.next_activation.version),
                         ("BOUNDED_AT_CUT", 3, 4))
        self.assertEqual((tail.status, tail.current.version, tail.next_activation), ("INCOMPLETE", 4, None))
        self.assertEqual((foreign.status, foreign.current, foreign.next_activation), ("INCOMPLETE", None, None))
        self.assertEqual(fixture.observe_catalog(self.case.info.store_path), before)

        # Historical publication authority remains distinct from a grant to publish now.
        self.case.instant = fixture.T1
        with self._coordinator() as owner:
            self.case.submit(owner, ActivatePack(fixture.pack_version(self.pack, 5), fixture.SCOPE, 4),
                             "PUBLISH_PACK", fixture.PUBLISHER, reject="UNAUTHORIZED")
        self.assertEqual(fixture.observe_catalog(self.case.info.store_path), before)

    def test_unproven_schedule_does_not_expose_a_boundary(self):
        first, second = self._publish()
        with self._native() as catalog:
            # Only the temporary fixture is changed. Keep the event in the graph
            # so the catalogue read has evidence of a malformed publication.
            with catalog._store._transaction():
                observed = catalog._execute(
                    "MATCH (e:ChangeEvent {event_id:$event,session_id:$session}) "
                    "SET e.authority_version_ids='[]' RETURN e.event_id AS id",
                    event=second["event_id"],
                )
                self.assertEqual(observed, [{"id": second["event_id"]}])
            current = self._observe(catalog, fixture.T0, second["recorded_sequence"])
            prior = self._observe(catalog, fixture.T0, first["recorded_sequence"])
        self.assertEqual((current.status, current.reason, current.next_activation),
                         ("INCOMPLETE", "CATALOG_AUTHORITY_UNVERIFIED", None))
        self.assertEqual((prior.current.version, prior.next_activation), (1, None))

    def test_wrong_scope_link_and_missing_rule_are_incomplete(self):
        _, second, third = self._publish(later=True)
        with self._native() as catalog:
            with catalog._store._transaction():
                touched = catalog._execute(
                    "MATCH (e:ChangeEvent {event_id:$event,session_id:$session}) "
                    "SET e.scope_id='SERVICIOS' RETURN e.event_id AS id", event=second["event_id"],
                )
                self.assertEqual(touched, [{"id": second["event_id"]}])
            corrupt_scope = self._observe(catalog, fixture.T0, second["recorded_sequence"])
            with catalog._store._transaction():
                catalog._execute("MATCH (e:ChangeEvent {event_id:$event}) SET e.scope_id=$scope",
                                 event=second["event_id"], scope=fixture.SCOPE)
                deleted = catalog._execute(
                    "MATCH (p:DomainPackVersion {workspace_id:$workspace,session_id:$session,version_id:$id})"
                    "-[r:USES_RULE]->(:RuleVersion) DELETE r RETURN p.version AS version",
                    id=f"{self.pack.pack_id}@3",
                )
                self.assertTrue(deleted)
            missing_rule = self._observe(catalog, fixture.T0, third["recorded_sequence"])
        self.assertEqual((corrupt_scope.status, corrupt_scope.reason, corrupt_scope.next_activation),
                         ("INCOMPLETE", "CATALOG_LINK_INVENTORY_UNPROVEN", None))
        self.assertEqual((missing_rule.status, missing_rule.reason, missing_rule.next_activation),
                         ("INCOMPLETE", "CATALOG_SUCCESSOR_UNPROVEN", None))
        self.assertEqual(missing_rule.current.version, 1)

    def test_requires_owner_transaction_and_existing_cut(self):
        _, second = self._publish()
        with self._native() as catalog:
            outside = _observe_catalog_timing(
                catalog, self.pack.pack_id, fixture.SCOPE, WorkCut(fixture.T0, second["recorded_sequence"]),
                anchors=self.settings.anchors,
            )
            future = self._observe(catalog, fixture.T0, second["recorded_sequence"] + 1)
        for result in (outside, future):
            self.assertEqual((result.status, result.reason, result.next_activation),
                             ("INCOMPLETE", "CATALOG_CUT_UNPROVEN", None))
