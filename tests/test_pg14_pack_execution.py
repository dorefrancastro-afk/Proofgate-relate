"""Verify PG-14 closure and partial-ledger handling in private Relate fixtures."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
import json
import re
from threading import Barrier
import unittest

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, CommandRejected, ResultStatus
from proofgate_execution.pack_commit_contract import _key_fields
from proofgate_execution.pack_inspection import (
    CurrentTargetObservation, InspectCurrentTarget, _catalog_context, _operator_authority,
)
from proofgate_execution.pack_ledger import pack_key_binding
from proofgate_execution.pack_recovery import recover_pack_execution
from proofgate_execution.pack_writer import ExecutePackAction, _APPEND_SIMULATION, _append_parameters, execute_action
from proofgate_packs.catalog import CatalogCoordinator
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

import test_pg11_pack_preparation as fixture
import test_pg35_devops_fixture as devops


_OPERATOR = "pg14-fixture-operator"
_NO_EXECUTION_RECORDS = (
    "MATCH (n:ExecutionKey) RETURN count(n) AS count",
    "MATCH (n:Decision) RETURN count(n) AS count",
    "MATCH (n:ExecutionReceipt) RETURN count(n) AS count",
    "MATCH (n:SimulatedExecution) RETURN count(n) AS count",
    "MATCH (n:ChangeEvent {event_type:'SIMULATED_EXECUTION'}) RETURN count(n) AS count",
)


class NativePackExecutionTests(unittest.TestCase):
    def setUp(self):
        self.flow = devops.DevOpsFixtureTests()
        self.addCleanup(self.flow.doCleanups)
        self.flow.setUp()
        self.case = self.flow.case

        grant = devops.authority(_OPERATOR, f"{_OPERATOR}-v1", _OPERATOR, fixture.SCOPE, ["EXECUTE"])
        raw = fixture.canonical({"actor_id": _OPERATOR, "operations": ["EXECUTE"],
                                 "principal_type": "human", "roles": ["operator"]})
        self.case.publish(replace(grant, raw_content=raw.decode(), content_hash=sha256(raw).hexdigest(),
                                  origin="fictional_fixture"))
        sources = dict(self.case.settings.authority_sources) | {(_OPERATOR, fixture.SCOPE): _OPERATOR}
        self.case.settings = replace(self.case.settings, authority_sources=sources)

    def assert_no_execution_records(self):
        with relate.connect(str(self.case.info.store_path), read_only=True) as native:
            for query in _NO_EXECUTION_RECORDS:
                self.assertEqual(native.execute(query).data(), [{"count": 0}], query)

    def test_unregistered_execute_is_unauthorized_without_ledger_writes(self):
        (action,) = self.flow.propose((devops.ROWS[0],))
        self.assertEqual(action.state, "PROPOSED")
        self.assert_no_execution_records()

        owner = CatalogCoordinator.start(self.case.settings)
        try:
            session = owner.session
            context = TrustedContext(session.workspace_id, session.session_id, _OPERATOR,
                                     frozenset({fixture.SCOPE}), "EXECUTE")
            work = ExecutePackAction(action.action_id, action.action_revision, action.payload_hash,
                                     fixture.SCOPE, "pg14-unregistered-key")
            envelope = CommandEnvelope("pg14-unregistered-execute", session.session_id, work)
            result = owner.submit(envelope, context).result(timeout=10)
            self.assertEqual((result.status, result.code), (ResultStatus.REJECTED, "UNAUTHORIZED"), result)
        finally:
            owner.shutdown()
        self.assert_no_execution_records()


    def test_lone_native_key_requires_reconciliation_for_either_request(self):
        (action,) = self.flow.propose((devops.ROWS[0],))
        coordinates = action.action_id, action.action_revision, action.payload_hash, action.scope_id
        context = TrustedContext(action.workspace_id, action.session_id, _OPERATOR,
                                 frozenset({action.scope_id}), "EXECUTE")
        adapter = self.flow.packs[2].manifest["action_types"][action.action_type]["adapter"]
        key = "pg14-original-key"
        binding = pack_key_binding(action, _OPERATOR, (adapter["id"], adapter["version"]), key)
        options = dict(operator_sources=self.case.settings.authority_sources, anchors=self.case.anchors,
                       clock=self.case.settings.clock)
        with self.case.native() as store:
            catalog = store.versioned_catalog(action.workspace_id)
            with store._transaction():
                store._execute("CREATE (k:ExecutionKey) SET k += $fields", {"fields": _key_fields(binding)})
            for request_key in (key, "pg14-different-key"):
                with self.subTest(request_key=request_key):
                    with store._transaction():
                        outcome = execute_action(catalog, ExecutePackAction(*coordinates, request_key), context,
                                                 request_id="fixture-isolated-attempt", **options)
                    self.assertEqual((outcome.effect_outcome, outcome.error),
                                     ("UNKNOWN", "EXECUTION_LEDGER_RECONCILIATION_REQUIRED"))
                    self.assertIsNone(outcome.decision_id)
                    with store._read_transaction():
                        recovered = recover_pack_execution(catalog, InspectCurrentTarget(*coordinates),
                                                           context, request_key, **options)
                    self.assertEqual((recovered.effect_outcome, recovered.error),
                                     ("UNKNOWN", "EXECUTION_LEDGER_INTEGRITY"))
        # Reopen the native store and show that neither attempt added a decision or any ledger row.
        with relate.connect(str(self.case.info.store_path), read_only=True) as native:
            self.assertEqual(native.execute(_NO_EXECUTION_RECORDS[0]).data(), [{"count": 1}])
            for query in _NO_EXECUTION_RECORDS[1:]:
                self.assertEqual(native.execute(query).data(), [{"count": 0}], query)


    def test_concurrent_unregistered_requests_leave_the_same_empty_ledger(self):
        (action,) = self.flow.propose((devops.ROWS[0],))
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            session = owner.session
            context = TrustedContext(session.workspace_id, session.session_id, _OPERATOR,
                                     frozenset({fixture.SCOPE}), "EXECUTE")
            work = ExecutePackAction(action.action_id, action.action_revision, action.payload_hash,
                                     fixture.SCOPE, "pg14-concurrent-key")
            barrier = Barrier(2)

            def submit(request_id):
                barrier.wait(timeout=10)
                envelope = CommandEnvelope(request_id, session.session_id, work)
                outcome = owner.submit(envelope, context).result(timeout=10)
                return outcome.status, outcome.code

            with ThreadPoolExecutor(max_workers=2) as pool:
                results = tuple(pool.map(submit, ("pg14-concurrent-a", "pg14-concurrent-b")))
            self.assertEqual(results, ((ResultStatus.REJECTED, "UNAUTHORIZED"),) * 2)
        finally:
            owner.shutdown()
        self.assert_no_execution_records()

    def test_append_without_a_validated_execution_decision_writes_no_key_or_effect(self):
        (action,) = self.flow.propose((devops.ROWS[0],))
        with self.case.native() as store:
            catalog = store.versioned_catalog(action.workspace_id)
            with store._transaction():
                reader = EvidenceReader(store)
                cut = owner_cut(reader, self.case.settings.clock)
                authority = _operator_authority(reader, action.scope_id, _OPERATOR, _OPERATOR, cut, self.case.anchors)
                plan, adapter = _catalog_context(catalog, reader, action, cut, self.case.anchors, require_operator=True)
                target = CurrentTargetObservation(action, cut, plan, authority, adapter)
                binding = pack_key_binding(action, _OPERATOR, adapter, "fixture-no-decision")
                pin = "d" * 64
                params = _append_parameters(target, binding, "a" * 64, pin)
                placeholders = set(re.findall(r"\$([a-z_][a-z_0-9]*)", _APPEND_SIMULATION))
                self.assertEqual(set(params) | {"workspace", "session"}, placeholders)
                self.assertEqual(params["pack_id"], action.pack_id)
                self.assertEqual(json.loads(params["operator_grants"]), [f"{_OPERATOR}-v1", "pg33-bootstrap-v1"])
                self.assertEqual(params["proof_sha256"], pin)
                # A nonexistent decision exercises Cypher binding without authorizing an effect.
                rows = catalog._execute(_APPEND_SIMULATION, **params)
                self.assertEqual(rows, [])
        self.assert_no_execution_records()

    def test_same_key_for_another_action_is_rejected_before_staging(self):
        original, other = self.flow.propose(devops.ROWS[:2])
        key = "pg14-fixture-collision"
        adapter = self.flow.packs[2].manifest["action_types"][original.action_type]["adapter"]
        binding = pack_key_binding(original, _OPERATOR, (adapter["id"], adapter["version"]), key)
        request = ExecutePackAction(other.action_id, other.action_revision, other.payload_hash, other.scope_id, key)
        context = TrustedContext(other.workspace_id, other.session_id, _OPERATOR, frozenset({other.scope_id}), "EXECUTE")
        with self.case.native() as store:
            catalog = store.versioned_catalog(other.workspace_id)
            with store._transaction():
                store._execute("CREATE (k:ExecutionKey) SET k += $fields", {"fields": _key_fields(binding)})
            with self.assertRaisesRegex(CommandRejected, "DUPLICATE_KEY_CONFLICT"), store._transaction():
                execute_action(catalog, request, context, operator_sources=self.case.settings.authority_sources,
                               anchors=self.case.anchors, clock=self.case.settings.clock,
                               request_id="fixture-key-collision")
        with relate.connect(str(self.case.info.store_path), read_only=True) as native:
            self.assertEqual(native.execute(_NO_EXECUTION_RECORDS[0]).data(), [{"count": 1}])
            for query in _NO_EXECUTION_RECORDS[1:]:
                self.assertEqual(native.execute(query).data(), [{"count": 0}], query)

    def test_unreviewed_private_attempt_cannot_stage_an_execution_decision(self):
        (action,) = self.flow.propose((devops.ROWS[0],))
        work = ExecutePackAction(action.action_id, action.action_revision, action.payload_hash,
                                 action.scope_id, "fixture-unreviewed-key")
        context = TrustedContext(action.workspace_id, action.session_id, _OPERATOR,
                                 frozenset({action.scope_id}), "EXECUTE")
        with self.case.native() as store:
            catalog = store.versioned_catalog(action.workspace_id)
            with store._transaction():
                outcome = execute_action(catalog, work, context, operator_sources=self.case.settings.authority_sources,
                                         anchors=self.case.anchors, clock=self.case.settings.clock,
                                         request_id="fixture-unreviewed-applicability")
                self.assertEqual((outcome.effect_outcome, outcome.status, outcome.error),
                                 ("UNKNOWN", "REVIEW_REQUIRED", "EXECUTION_APPLICABILITY_UNREVIEWED"))
                self.assertIsNone(outcome.decision_id)
        self.assert_no_execution_records()

    def test_orphaned_positive_decision_in_an_open_action_requires_reconciliation(self):
        (action,) = self.flow.propose((devops.ROWS[0],))
        work = ExecutePackAction(action.action_id, action.action_revision, action.payload_hash,
                                 action.scope_id, "fixture-orphan-decision-key")
        context = TrustedContext(action.workspace_id, action.session_id, _OPERATOR,
                                 frozenset({action.scope_id}), "EXECUTE")
        with self.case.native() as store:
            catalog = store.versioned_catalog(action.workspace_id)
            with store._transaction():
                # Deliberately incomplete inert fixture, missing the key, receipt and effect.
                store._execute(
                    "CREATE (:Decision {session_id:$session, workspace_id:$workspace, action_id:$action, "
                    "decision_id:'fixture-orphan', evaluation_operation:'EXECUTE', status:'VALIDATED'})",
                    {"session": action.session_id, "workspace": action.workspace_id, "action": action.action_id},
                )
            with store._transaction():
                outcome = execute_action(catalog, work, context, operator_sources=self.case.settings.authority_sources,
                                         anchors=self.case.anchors, clock=self.case.settings.clock,
                                         request_id="fixture-orphan-decision")
        self.assertEqual((outcome.effect_outcome, outcome.error, outcome.decision_id),
                         ("UNKNOWN", "EXECUTION_LEDGER_RECONCILIATION_REQUIRED", None))
        with relate.connect(str(self.case.info.store_path), read_only=True) as native:
            self.assertEqual(native.execute(_NO_EXECUTION_RECORDS[1]).data(), [{"count": 1}])
            for query in (_NO_EXECUTION_RECORDS[0], *_NO_EXECUTION_RECORDS[2:]):
                self.assertEqual(native.execute(query).data(), [{"count": 0}], query)
