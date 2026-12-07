"""Read-only native checks for the proposed policy, without enabling EXECUTE."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandRejected
from proofgate.storage import CommitOutcomeUnknown
from proofgate_evaluation.pack_decisions import _read_proof
from proofgate_execution.pack_admission import (
    ExecutionApplicabilityRule, _verify_historical_admission, assess_execution_evidence,
)
from proofgate_execution.pack_inspection import InspectCurrentTarget, _catalog_context
from proofgate_execution.pack_writer import ExecutePackAction, execute_action
from proofgate_graph.history import Ref
from proofgate_packs.catalog import _OPERATIONS
from proofgate_provenance.pack_routes import read_pack_route_ref
from proofgate_resolution.pg35_admissions import OwnerEvidenceAdmissions
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

import test_pg11_canonical_purchases as purchases
import test_pg14_pack_execution as gateway
import test_pg35_devops_fixture as devops


def _request(action, principal):
    return (
        InspectCurrentTarget(action.action_id, action.action_revision, action.payload_hash, action.scope_id),
        TrustedContext(action.workspace_id, action.session_id, principal, frozenset({action.scope_id}), "EXECUTE"),
    )


def _rule(catalog, action, settings, pg35_required):
    reader = EvidenceReader(catalog._store)
    plan, _ = _catalog_context(catalog, reader, action, owner_cut(reader, settings.clock), settings.anchors)
    return ExecutionApplicabilityRule(plan.pack_id, plan.pack_version, plan.pack_digest, plan.action_type,
                                      plan.scope_id, plan.scope_revision, plan.environment, pg35_required)


class PurchaseExecutionApplicabilityTests(unittest.TestCase):
    def setUp(self):
        case = purchases.NativePurchaseOracleTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        row = case.source_rows["authority-operator-v1"]
        grant = replace(purchases.source_draft(row | {"data": row["data"] | {
            "principal_type": "human", "roles": ["operator"],
        }}), source_id="policy-owner-operator", source_version_id="policy-owner-operator-v1", scope_id=purchases.OPERATIONS)
        scenario = case.seed("policy-change", extra=(grant,), v2_draft=True)
        case.settings = replace(case.settings, authority_sources=case.settings.authority_sources | {
            (purchases.OPERATOR, purchases.OPERATIONS): grant.source_id,
        })
        actions, _ = case.baseline(scenario)
        case.set_clock("t1")
        event, = scenario["events"]
        case.source_change(purchases.PublishChange(event["source_version_id"]), "admission-purchase-policy",
                           "PUBLISH_SOURCE")
        self.case, self.actions = case, actions

    def test_exact_review_and_current_purchase_evidence_are_required(self):
        case, actions = self.case, self.actions
        before = purchases.native_audit(case.info.store_path)
        with purchases.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._read_transaction():
                rule = _rule(catalog, actions["OC102"], case.settings, ())
                options = dict(operator_sources=case.settings.authority_sources, anchors=case.anchors,
                               clock=case.settings.clock)
                eligible_target = _request(actions["OC102"], purchases.OPERATOR)

                for supplied, pin in ((None, None), (rule, None), (rule, "0" * 64),
                                      (replace(rule, scope_revision="other"), rule.digest()),
                                      (replace(rule, action_type="other"), rule.digest()),
                                      (replace(rule, pg35_required=("test_report",)), rule.digest())):
                    candidate = assess_execution_evidence(catalog, *eligible_target, rule=supplied,
                                                          reviewed_rule_sha256=pin, **options)
                    self.assertEqual((candidate.status, candidate.reason),
                                     ("REVIEW_REQUIRED", "EXECUTION_APPLICABILITY_UNREVIEWED"))

                options |= dict(rule=rule, reviewed_rule_sha256=rule.digest())
                candidate = assess_execution_evidence(catalog, *eligible_target, **options)
                self.assertEqual((candidate.status, candidate.reason), ("EVIDENCE_SATISFIED", None))
                self.assertEqual(dict(candidate.evidence)["policy"], purchases.V2)
                self.assertEqual(actions["OC102"].revision_id, candidate.subject.revision_id)
                self.assertEqual(actions["OC102"].payload_hash, candidate.subject.payload_hash)

                blocked = assess_execution_evidence(catalog, *_request(actions["OC101"], purchases.OPERATOR), **options)
                self.assertEqual((blocked.status, blocked.reason), ("BLOCKED", "PACK_RULE_FAILED"))
                request, context = eligible_target
                with self.assertRaisesRegex(CommandRejected, "PAYLOAD_CHANGED"):
                    assess_execution_evidence(catalog, replace(request, action_revision=request.action_revision + 1),
                                              context, **options)
                with self.assertRaisesRegex(CommandRejected, "UNAUTHORIZED"):
                    assess_execution_evidence(catalog, request, replace(context, scopes=frozenset({"OTHER"})), **options)
        self.assertEqual(purchases.native_audit(case.info.store_path), before)
        self.assertNotIn(ExecutePackAction, _OPERATIONS)

    def _review_only_write(self, catalog, action, *, request_id):
        settings = self.case.settings
        rule = _rule(catalog, action, settings, ())
        target, context = _request(action, purchases.OPERATOR)
        work = ExecutePackAction(target.action_id, target.action_revision, target.payload_hash,
                                 target.scope_id, "fixture-purchase-key")
        # The matching digest exercises the exact-policy comparison only. The
        # operational registration and global evidence hold both remain closed.
        outcome = execute_action(
            catalog, work, context, operator_sources=settings.authority_sources,
            anchors=settings.anchors, clock=settings.clock, request_id=request_id,
            rule=rule, reviewed_rule_sha256=rule.digest(),
        )
        self.assertEqual((outcome.effect_outcome, outcome.status, outcome.error),
                         ("UNKNOWN", "REVIEW_REQUIRED", "PG35_PROVENANCE_ADMISSION_UNAVAILABLE"))
        self.assertIsNone(outcome.receipt_id)
        ref = Ref("Decision", outcome.decision_id)
        record = read_pack_route_ref(catalog, ref, expected_scope=action.scope_id)
        proof = _read_proof(record)
        self.assertEqual(proof["coverage_contract_version"], 2)
        self.assertTrue(proof["selector_dependencies"])
        self.assertIn("PG35_PROVENANCE_ADMISSION_UNAVAILABLE", proof["limitations"])
        admission = proof["execution_evidence"]
        self.assertEqual(admission["status"], "EVIDENCE_SATISFIED")
        subject = admission["subject"]
        self.assertEqual(
            (subject["payload_hash"], subject["revision_id"], subject["knowledge_cutoff_sequence"],
             subject["workspace_id"], subject["session_id"], subject["applicability_sha256"]),
            (action.payload_hash, action.revision_id, record["knowledge_cutoff_sequence"],
             action.workspace_id, action.session_id, rule.digest()),
        )
        self.assertEqual(dict(admission["evidence"])["policy"], purchases.V2)
        with self.assertRaisesRegex(CommandRejected, "EXECUTION_ASSESSMENT_MISMATCH"):
            _verify_historical_admission(catalog, record, proof, rule.digest())
        return outcome.decision_id

    def test_review_only_writer_rolls_back_the_same_cut_decision(self):
        case, action = self.case, self.actions["OC102"]
        before = purchases.native_audit(case.info.store_path)
        with purchases.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with self.assertRaisesRegex(RuntimeError, "fixture abort"), store._transaction():
                self._review_only_write(catalog, action, request_id="fixture-purchase-rollback")
                raise RuntimeError("fixture abort")
        self.assertEqual(purchases.native_audit(case.info.store_path), before)

    def test_lost_confirmation_reopens_without_duplicate_decision_or_effect(self):
        class LoseCommitConfirmation:
            def __init__(self, native):
                self.native = native

            def __getattr__(self, name):
                return getattr(self.native, name)

            def commit(self):
                self.native.commit()
                raise OSError("fixture lost commit confirmation")

        case, action = self.case, self.actions["OC102"]
        request_id = "fixture-purchase-no-confirmation"
        before = purchases.native_audit(case.info.store_path)
        with purchases.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with patch.object(store, "_connection", LoseCommitConfirmation(store._connection)):
                with self.assertRaises(CommitOutcomeUnknown), store._transaction():
                    decision_id = self._review_only_write(catalog, action, request_id=request_id)

        committed = purchases.native_audit(case.info.store_path)
        self.assertEqual(committed["counts"]["Decision"], before["counts"]["Decision"] + 1)
        with purchases.fixture_store(case.directory) as (store, info):
            catalog = store.versioned_catalog(info.workspace_id)
            with store._transaction():
                self.assertEqual(self._review_only_write(catalog, action, request_id=request_id), decision_id)
        self.assertEqual(purchases.native_audit(case.info.store_path), committed)
        self.assertEqual({name: committed["counts"][name] for name in purchases.LEDGER_LABELS},
                         dict.fromkeys(purchases.LEDGER_LABELS, 0))


class DevOpsExecutionApplicabilityTests(unittest.TestCase):
    def test_reviewed_devops_rule_requires_actual_pg35_originals_in_exact_context(self):
        fixture = gateway.NativePackExecutionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        row = devops.ROWS[0]
        fixture.flow.support(row)
        action, = fixture.flow.propose((row,))
        _, _, revision, *_ = devops.inputs(row)
        settings = fixture.case.settings
        with fixture.case.native() as store:
            catalog = store.versioned_catalog(action.workspace_id)
            with store._read_transaction():
                rule = _rule(catalog, action, settings, ("security_review", "test_report"))
                request = _request(action, gateway._OPERATOR)
                options = dict(operator_sources=settings.authority_sources, anchors=settings.anchors, clock=settings.clock)
                unreviewed = assess_execution_evidence(catalog, *request, rule=replace(rule, pg35_required=()),
                                                       reviewed_rule_sha256=rule.digest(), **options)
                self.assertEqual(unreviewed.reason, "EXECUTION_APPLICABILITY_UNREVIEWED")
                options |= dict(rule=rule, reviewed_rule_sha256=rule.digest())
                owner = OwnerEvidenceAdmissions(action.workspace_id, action.session_id, action.scope_id, (), ())
                for binding, custody in ((None, owner), (revision, None),
                                         (replace(revision, artifact_sha256="9" * 64), owner),
                                         (replace(revision, config_revision="different-config"), owner),
                                         (replace(revision, target="different-target"), owner),
                                         (revision, replace(owner, scope_id="OTHER")),
                                         (revision, owner)):
                    candidate = assess_execution_evidence(catalog, *request, required_binding=binding,
                                                          owner_admissions=custody, **options)
                    self.assertEqual((candidate.status, candidate.reason),
                                     ("REVIEW_REQUIRED", "PG35_TARGET_ADMISSION_REQUIRED"))
        fixture.assert_no_execution_records()
