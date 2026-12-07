"""Exercise an explicit staging alternative without transferring a production approval."""

from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
import json
import os
import unittest

import relate

from proofgate.api_protocol import TrustedContext
from proofgate.commands import CommandEnvelope, ResultStatus
from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_graph.history import Ref
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator
from proofgate_proposals.pack_intake import ProposePackAction

import test_pg11_pack_preparation as fixture
import test_pg35_devops_fixture as devops


class StagingAlternativeTests(unittest.TestCase):
    def setUp(self):
        self.flow = devops.DevOpsFixtureTests()
        self.addCleanup(self.flow.doCleanups)
        self.flow.setUp()
        self.case = self.flow.case
        self.commands = []

    def send(self, owner, step, command, operation, actor=fixture.ACTOR, *, rejected=None):
        request = f"pg11-at41-{step}"
        session = owner.session
        context = TrustedContext(session.workspace_id, session.session_id, actor,
                                 frozenset({fixture.SCOPE}), operation)
        result = owner.submit(CommandEnvelope(request, session.session_id, command), context).result(timeout=10)
        expected = (ResultStatus.REJECTED, rejected) if rejected else (ResultStatus.SUCCEEDED, None)
        self.assertEqual((result.status, result.code), expected, result)
        self.commands.append({"request_id": request, "operation": operation, "actor": actor,
                              "status": result.status.value, "code": result.code})
        return result.value

    def propose(self, owner, row):
        name, body, _, _, _ = devops.inputs(row)
        command = ProposePackAction("devops", fixture.SCOPE, "deploy_application", fixture.canonical(body))
        return self.send(owner, f"propose-{name}", command, "PROPOSE")

    def approve(self, owner, step, action, *, other_hash=None, rejected=None):
        command = ApprovePackAction(action.action_id, action.action_revision,
                                    other_hash or action.payload_hash, fixture.SCOPE)
        return self.send(owner, step, command, "APPROVE", fixture._ENGINEER, rejected=rejected)

    @contextmanager
    def owner(self):
        coordinator = CatalogCoordinator.start(self.case.settings)
        try:
            yield coordinator
        finally:
            coordinator.shutdown()

    def enable_fixture(self):
        with self.owner() as owner:
            self.send(owner, "pack-v2", ActivatePack(self.flow.packs[2], fixture.SCOPE, None),
                      "PUBLISH_PACK", fixture.PUBLISHER)
            self.send(owner, "pack-v3", ActivatePack(self.flow.packs[3], fixture.SCOPE, 2, devops.EDIT),
                      "PUBLISH_PACK", fixture.PUBLISHER)
        self.case.time = devops.EDIT

    def assert_approval_required(self, action, decision, rule, roles, reasons):
        (obligation,) = [item for item in decision.obligations if item["code"] == "APPROVAL_REQUIRED"]
        self.assertEqual(obligation, {
            "code": "APPROVAL_REQUIRED", "rule_id": rule, "rule_version": 1,
            "action_id": action.action_id, "revision_id": action.revision_id,
            "action_revision": action.action_revision, "payload_hash": action.payload_hash,
            "required_roles": roles, "missing_count": 1, "reasons": reasons,
            "next_action": "RECORD_APPROVAL_FOR_REVISION",
        })

    def assert_production_hold(self, action, prepared, decision):
        self.assertEqual((decision.status, decision.coverage.complete), ("BLOCKED", True))
        self.assertEqual(prepared.plan.pack_version, 3)
        checks = devops.checks(prepared)
        coverage = checks["coverage_min"]
        self.assertEqual((coverage.outcome, coverage.observed_value, coverage.required_value, coverage.reason_codes),
                         ("FAIL", 88, 90, ("THRESHOLD_UNMET",)))
        self.assertIn(Ref("SourceVersion", "report-DEP101-v1"), coverage.input_refs)
        approvals = checks["production_approvals"]
        self.assertEqual(dict(approvals.required_value), {"minimum": 2, "roles": ("engineering", "security")})
        self.assertEqual(dict(approvals.observed_value), {
            "distinct_eligible_actors": 1, "role_assignments": (("engineering", fixture._ENGINEER),),
        })
        self.assert_approval_required(action, decision, "production_approvals", ["engineering", "security"],
                                      ["APPROVAL_COUNT_INSUFFICIENT", "APPROVAL_ROLES_UNSATISFIED"])

    def assert_separate_action(self, production, staging):
        for field in ("action_id", "revision_id", "payload_hash", "logical_proposal_id"):
            self.assertNotEqual(getattr(production, field), getattr(staging, field), field)
        self.assertEqual(staging.action_revision, 1)
        self.assertIsNone(staging.previous_action_id)
        self.assertEqual(staging.state, "PROPOSED")
        self.assertEqual(json.loads(production.canonical_payload)["payload"]["target"], "fixture/A1/production")
        self.assertEqual(json.loads(staging.canonical_payload)["payload"]["target"], "fixture/A1/staging")

    def assert_staging_hold(self, staging, prepared, decision):
        self.assertEqual((decision.status, decision.coverage.complete), ("BLOCKED", False))
        self.assertEqual(prepared.approval_snapshot.witnesses, ())
        self.assert_approval_required(staging, decision, "staging_approvals", ["engineering"],
                                      ["APPROVAL_COUNT_INSUFFICIENT", "APPROVAL_ROLES_UNSATISFIED"])
        self.assertTrue(any(item["code"] == "EVIDENCE_REQUIRED" and item["action_id"] == staging.action_id
                            and item["payload_hash"] == staging.payload_hash and item["rule_id"] == "test_report_present"
                            for item in decision.obligations), decision.obligations)

    def assert_staging_valid(self, prepared, decision, approval):
        self.assertEqual((decision.status, decision.coverage.complete, decision.obligations), ("VALIDATED", True, ()))
        (witness,) = prepared.approval_snapshot.witnesses
        self.assertEqual((witness.actor_id, witness.approval_ref.id), (fixture._ENGINEER, approval["approval_id"]))
        checks = devops.checks(prepared)
        self.assertNotIn("production_approvals", checks)
        self.assertEqual(checks["staging_approvals"].outcome, "PASS")
        coverage = checks["staging_coverage_min"]
        self.assertEqual((coverage.outcome, coverage.observed_value, coverage.required_value), ("PASS", 88, 80))
        evidence = {name: selected.resolution.selected_version_id for name, selected in prepared.evidence}
        self.assertEqual(evidence, {"test_report": "report-DEP101-STAGING-v1", "security_review": "SEC-STAGING-DEP101-STAGING-v1",
                                    "rollback_plan": "rollback-DEP101-STAGING-v1"})
        observed_inputs = {edge.target.id for edge in decision.coverage.observed_edges if edge.relation == "DEPENDS_ON"}
        self.assertTrue(set(evidence.values()) <= observed_inputs)
        self.assertFalse({"report-DEP101-v1", "SEC-A-DEP101-v1", "rollback-DEP101-v1"} & observed_inputs)

    def assert_native_history(self, production, staging, prod_approval, staging_approval, *decisions):
        path = self.case.info.store_path
        observed = fixture.native_audit(path)
        self.assertEqual(observed["history"], [])
        self.assertEqual({(item["approval"], item["revision"]) for item in observed["approvals"]},
                         {(prod_approval["approval_id"], production.revision_id),
                          (staging_approval["approval_id"], staging.revision_id)})
        ledger = {key: observed["counts"][key] for key in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")}
        self.assertEqual(list(ledger.values()), [0, 0, 0])
        with relate.connect(str(path), read_only=True) as reopened:
            rows = reopened.execute(
                "MATCH (a:Action)-[:VERIFIED_BY]->(d:Decision) "
                "RETURN a.action_id AS action, a.current_decision_id AS current, "
                "d.decision_id AS decision, d.revision_id AS revision, d.payload_hash AS hash, "
                "d.effective_at AS effective_at, d.knowledge_cutoff_sequence AS cut, d.status AS status "
                "ORDER BY d.decision_id"
            ).data()
        self.assertEqual({(item["action"], item["decision"], item["revision"], item["hash"], item["effective_at"],
                           item["cut"], item["status"]) for item in rows},
                         {(item.action_id, item.decision_id, item.revision_id, item.payload_hash, item.effective_at,
                           item.knowledge_cutoff_sequence, item.status) for item in decisions})
        self.assertEqual({(item["action"], item["current"]) for item in rows},
                         {(production.action_id, decisions[0].decision_id), (staging.action_id, decisions[-1].decision_id)})
        return {"decisions": rows, "approvals": observed["approvals"], "ledger": ledger}

    def test_staging_alternative_is_a_new_proposal_with_its_own_support(self):
        prod_row, staging_row = devops.ROWS[0], devops.ROWS[-1]
        production_sources = self.flow.support(prod_row)
        self.enable_fixture()
        with self.owner() as owner:
            production = self.propose(owner, prod_row)
            prod_approval = self.approve(owner, "approve-production", production)
        prepared, blocked = self.flow.evaluate(production, prod_row, production_sources)
        self.assert_production_hold(production, prepared, blocked)

        with self.owner() as owner:
            staging = self.propose(owner, staging_row)
            self.approve(owner, "reject-production-hash-for-staging", staging,
                         other_hash=production.payload_hash, rejected="PAYLOAD_CHANGED")
        self.assert_separate_action(production, staging)
        prepared, missing = self.flow.evaluate(staging, staging_row, ())
        self.assert_staging_hold(staging, prepared, missing)

        with self.owner() as owner:
            staging_approval = self.approve(owner, "approve-staging", staging)
        prepared, wrong_support = self.flow.evaluate(staging, staging_row, production_sources)
        self.assertEqual(wrong_support.status, "BLOCKED")
        wrong_checks = devops.checks(prepared)
        self.assertEqual(wrong_checks["test_report_present"].reason_codes, ("DRIFT_BINDING_MISMATCH",))
        self.assertEqual(wrong_checks["artifact_matches"].reason_codes, ("PREREQUISITE_UNPROVEN",))

        staging_sources = self.flow.support(staging_row)
        prepared, valid = self.flow.evaluate(staging, staging_row, staging_sources)
        self.assert_staging_valid(prepared, valid, staging_approval)
        self.assertLess(blocked.knowledge_cutoff_sequence, missing.knowledge_cutoff_sequence)
        self.assertLess(missing.knowledge_cutoff_sequence, wrong_support.knowledge_cutoff_sequence)
        self.assertLess(wrong_support.knowledge_cutoff_sequence, valid.knowledge_cutoff_sequence)
        observations = self.assert_native_history(production, staging, prod_approval, staging_approval,
                                                  blocked, missing, wrong_support, valid)
        destination = os.environ.get("PROOFGATE_PG11_AT41_OBSERVATIONS")
        if destination is not None:
            snapshots = {"production_held": asdict(blocked), "staging_unapproved": asdict(missing),
                         "staging_wrong_support": asdict(wrong_support), "staging_own_support": asdict(valid)}
            with Path(destination).open("x", encoding="utf-8") as output:
                json.dump({"protocol": "AT41_PARTIAL", "commands": self.commands, "snapshots": snapshots,
                           "reopened": observations}, output, sort_keys=True, indent=2)
                output.write("\n")
