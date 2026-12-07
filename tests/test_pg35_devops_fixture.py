"""Exercise the DevOps fixture policy through the common native evaluator."""

from dataclasses import asdict, replace
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest
from uuid import uuid4

import relate

from proofgate_approvals.pack_ledger import ApprovePackAction
from proofgate_evaluation.coordinator import _grant
from proofgate_evaluation.pack_decisions import pack_check_ids, persist_pack_evaluation
from proofgate_evaluation.pack_preparation import BoundEvidenceSource, prepare_pack_evaluation
from proofgate_graph import EvidenceBinding, EvidenceOrigin, PublishBoundSourceVersion, RevisionBinding
from proofgate_graph.context import ChangeEvent, _record_event
from proofgate_graph.history import History, Ref
from proofgate_packs import load_pack
from proofgate_packs.catalog import ActivatePack, CatalogCoordinator, CompileCatalogPlan, _resolve_catalog
from proofgate_proposals.pack_actions import read_action
from proofgate_proposals.pack_intake import ProposePackAction
from proofgate_provenance.pack_contract import EvidenceCut, build_pack_coverage_plan
from proofgate_resolution.storage import EvidenceReader
from proofgate_resolution.work_unit import owner_cut

import test_pg11_pack_preparation as fixture
from test_pg33_catalog import authority


PACKS = Path(__file__).resolve().parents[1] / "app" / "fixtures" / "packs" / "devops"
VERIFY_SOURCE = "pg35-regression-verifier"
REVOKER = "pg35-regression-revoker"
EDIT = fixture.T1
REVOKE = fixture.T0 + timedelta(minutes=2)
END = "2026-11-23T12:00:00Z"
ROWS = (
    ("DEP101", "A1", 1, "SEC-A", 88),
    ("DEP102", "A2", 2, "SEC-A", 92),
    ("DEP103", "B1", 3, "SEC-B", 85),
    ("DEP101-STAGING", "A1", 4, "SEC-STAGING", 88),
)


def inputs(row):
    name, app, commit, review, percentage = row
    environment = "staging" if commit == 4 else "production"
    target = f"fixture/{app}/{environment}"
    digest = sha256(f"Fictional ProofGate fixture {name} in {environment}.".encode()).hexdigest()
    body = {"target": target, "commit": f"{commit:040d}", "artifact_digest": digest,
            "config_revision": f"fixture-config-{app.lower()}-{environment}-v1", "environment": environment}
    revision = RevisionBinding("fictional-repo", "fixture/ProofGate", target, body["commit"],
                               f"{commit:040d}", "b" * 64, digest, body["config_revision"], environment)
    return name, body, revision, review, percentage


class DevOpsFixtureTests(unittest.TestCase):
    action_inputs = staticmethod(inputs)

    def setUp(self):
        self.case = fixture.PreparePackEvaluationTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.case.publish(authority(VERIFY_SOURCE, VERIFY_SOURCE + "-v1", fixture.ACTOR, fixture.SCOPE, ["VERIFY"]))
        self.case.publish(authority(REVOKER, REVOKER + "-v1", REVOKER, None, ["REVOKE_SOURCE"]))
        self.packs = {number: load_pack(PACKS / str(number)) for number in (2, 3)}

    def _bound(self, source, version, kind, revision, payload, *, origin=None, supersedes=None):
        origin = origin or EvidenceOrigin("fictional_fixture", "fixture/pg35-policy", fixture.START, "6" * 64)
        encoded = fixture.canonical({"revision": asdict(revision), "origin": asdict(origin), "payload": payload})
        digest = sha256(encoded).hexdigest()
        binding = EvidenceBinding(self.case.info.workspace_id, self.case.info.session_id, fixture.SCOPE,
                                  revision, origin, digest)
        self.case.publish(PublishBoundSourceVersion(
            source, version, encoded.decode(), digest, kind, fixture.SCOPE, fixture.START, END,
            origin.method, supersedes=supersedes, evidence_binding=binding,
        ))

    def support(self, row, *, reviewed_target=None, rollback_target=None, expires=END, security=True,
                approved=True):
        name, body, revision, review, percentage = self.action_inputs(row)
        report_source, report_version = f"report-{name}", f"report-{name}-v1"
        rollback_source = f"rollback-{name}"
        self._bound(report_source, report_version, "TEST_REPORT", revision, body | {
            "report_id": f"test-{name}", "result": "PASS",
            "coverage_pct": percentage, "rollback_source_id": rollback_source,
        })
        self.case.publish(replace(fixture.source(rollback_source, rollback_source + "-v1", "ROLLBACK_PLAN", {
            "plan_id": rollback_source, "target": rollback_target or body["target"],
            "environment": body["environment"], "valid_from": fixture.START, "valid_to": expires,
        }), origin="fictional_fixture", valid_to=END))
        version = f"{review}-{name}-v1"
        if security:
            self._bound(review, version, "SECURITY_REVIEW", revision, body | {
                "review_id": review, "approved_target": reviewed_target or body["target"], "approved": approved,
                "valid_from": fixture.START, "valid_to": expires,
            })
        return (BoundEvidenceSource("test_report", report_source, report_version),
                BoundEvidenceSource("security_review", review, version))

    def propose(self, rows, *, approval_roles=None):
        owner = CatalogCoordinator.start(self.case.settings)
        proposals = []
        try:
            self.case.call(owner, ActivatePack(self.packs[2], fixture.SCOPE, None), "PUBLISH_PACK", fixture.PUBLISHER)
            for row in rows:
                _, body, _, _, _ = self.action_inputs(row)
                action = self.case.call(owner, ProposePackAction(
                    "devops", fixture.SCOPE, "deploy_application", fixture.canonical(body),
                ), "PROPOSE")
                request = ApprovePackAction(action.action_id, action.action_revision, action.payload_hash, fixture.SCOPE)
                roles = approval_roles if approval_roles is not None else (fixture._ENGINEER,)
                if approval_roles is None and body["environment"] == "production":
                    roles = (*roles, fixture._SECURITY)
                for actor in roles:
                    self.case.call(owner, request, "APPROVE", actor)
                proposals.append(action)
        finally:
            owner.shutdown()
        return proposals

    def evaluate(self, action, row, sources):
        _, body, revision, _, _ = self.action_inputs(row)
        with self.case.native() as store:
            catalog = store.versioned_catalog(action.workspace_id)
            with store._transaction():
                reader = EvidenceReader(store)
                cut = owner_cut(reader, lambda: self.case.time)
                current = read_action(catalog, action.action_id, fixture.SCOPE)
                command = CompileCatalogPlan("devops", fixture.SCOPE, action.action_type, body["environment"])
                plan = _resolve_catalog(catalog, command, cut, reader, self.case.anchors)
                prepared = prepare_pack_evaluation(
                    catalog, current, plan, cut, self.case.anchors, sources=sources, required_binding=revision,
                )
                decision_id = uuid4().hex
                evidence_cut = EvidenceCut(action.workspace_id, action.session_id, action.scope_id,
                                           plan.effective_at, cut.recorded_sequence)
                contract = build_pack_coverage_plan(
                    current, plan, decision_id, pack_check_ids(plan, decision_id),
                    evidence=dict(prepared.evidence), evidence_cut=evidence_cut, approvals=prepared.approval_snapshot,
                    approval_grants=dict(prepared.approval_grants), required_binding=revision,
                )
                authority_ids = _grant(reader, VERIFY_SOURCE, fixture.ACTOR, "VERIFY", action.scope_id,
                                       cut.effective_at, cut.recorded_sequence, self.case.anchors)
                decision = persist_pack_evaluation(catalog, prepared, contract, principal_id=fixture.ACTOR,
                                                   authority_ids=authority_ids)
                return prepared, decision

    def assert_zero_effects(self):
        counts = fixture.native_audit(self.case.info.store_path)["counts"]
        ledger = {key: counts[key] for key in ("ExecutionKey", "ExecutionReceipt", "SimulatedExecution")}
        self.assertEqual(list(ledger.values()), [0, 0, 0])
        return ledger

    def activate_upgrade(self):
        owner = CatalogCoordinator.start(self.case.settings)
        try:
            self.case.call(owner, ActivatePack(self.packs[3], fixture.SCOPE, 2, EDIT),
                           "PUBLISH_PACK", fixture.PUBLISHER)
        finally:
            owner.shutdown()

    def test_production_80_to_90_moves_only_expected_checks(self):
        rows = ROWS[:3]
        support = [self.support(row) for row in rows]
        actions = self.propose(rows)
        prior = [self.evaluate(action, row, sources) for action, row, sources in zip(actions, rows, support)]
        self.assertEqual([decision.status for _, decision in prior], ["VALIDATED"] * 3)
        self.assertTrue(all(decision.coverage.complete for _, decision in prior))
        for prepared, decision in prior:
            for name, selection in prepared.evidence:
                source = Ref("SourceVersion", selection.resolution.selected_version_id)
                self.assertTrue(any(edge.relation == "DEPENDS_ON" and edge.target == source
                                    for edge in decision.coverage.observed_edges), name)
        self.activate_upgrade()
        self.case.time = EDIT
        changed = [self.evaluate(action, row, sources) for action, row, sources in zip(actions, rows, support)]
        self.assertEqual([decision.status for _, decision in changed], ["BLOCKED", "VALIDATED", "BLOCKED"])
        for expected, (prepared, _) in zip((88, 92, 85), changed):
            check = checks(prepared)["coverage_min"]
            self.assertEqual((check.observed_value, check.required_value), (expected, 90))
            self.assertEqual(prepared.plan.pack_version, 3)
        self.assert_zero_effects()

    def test_revoking_shared_sec_a_blocks_both_explicit_app_versions(self):
        rows = ROWS[:3]
        support = [self.support(row) for row in rows]
        actions = self.propose(rows)
        prior = [self.evaluate(action, row, sources) for action, row, sources in zip(actions, rows, support)]
        self.assertEqual([decision.status for _, decision in prior], ["VALIDATED"] * 3)
        self.case.time = REVOKE
        stamp = REVOKE.isoformat().replace("+00:00", "Z")
        with self.case.native() as store:
            catalog = store.versioned_catalog(self.case.info.workspace_id)
            with store._read_transaction():
                versions = catalog._execute(
                    "MATCH (s:Source {session_id:$session,source_id:$source})-[:HAS_VERSION]->(v:SourceVersion) "
                    "RETURN v.source_version_id AS version ORDER BY v.source_version_id", source="SEC-A",
                )
            self.assertEqual(versions, [{"version": f"SEC-A-{name}-v1"} for name in ("DEP101", "DEP102")])
            _record_event(History(store), ChangeEvent(
                "pg35-fixture-sec-a-revoked", "REVOKE_SOURCE", Ref("Source", "SEC-A"), REVOKER, stamp, stamp,
                EvidenceReader(store).cutoff() + 1,
                fixture.canonical({"authority_version_id": REVOKER + "-v1"}).decode(),
            ))
            with store._read_transaction():
                paths = catalog._execute(
                    "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope}) "
                    "-[:VERIFIED_BY]->(d:Decision)-[:DEPENDS_ON]->"
                    "(c:CheckResult {rule_id:'security_approved'})-[:DEPENDS_ON]->"
                    "(v:SourceVersion)<-[:HAS_VERSION]-(s:Source) "
                    "WHERE a.current_decision_id = d.decision_id AND v.kind = 'SECURITY_REVIEW' "
                    "RETURN a.action_id AS action, d.decision_id AS decision, "
                    "s.source_id AS source, v.source_version_id AS version",
                    scope=fixture.SCOPE,
                )
        observed = sorted((path["action"], path["decision"], path["source"], path["version"]) for path in paths)
        expected = sorted(
            (action.action_id, decision.decision_id, row[3], f"{row[3]}-{row[0]}-v1")
            for action, row, (_, decision) in zip(actions, rows, prior, strict=True)
        )
        self.assertEqual(observed, expected)
        changed = [self.evaluate(action, row, sources) for action, row, sources in zip(actions, rows, support)]
        self.assertEqual([decision.status for _, decision in changed], ["BLOCKED", "BLOCKED", "VALIDATED"])
        for prepared, _ in changed[:2]:
            selected = dict(prepared.evidence)["security_review"]
            self.assertEqual((selected.resolution.source_id, selected.resolution.status), ("SEC-A", "REVOKED"))
            self.assertEqual(selected.revocation.event.event_id, "pg35-fixture-sec-a-revoked")
            self.assertIn("SECURITY_REVIEW_REVOKED", checks(prepared)["security_approved"].reason_codes)
        self.assertEqual(dict(changed[2][0].evidence)["security_review"].resolution.source_id, "SEC-B")
        ledger = self.assert_zero_effects()
        with relate.connect(str(self.case.info.store_path), read_only=True) as reopened:
            decisions = reopened.execute("MATCH (d:Decision) "
                                         "RETURN d.decision_id AS decision, d.status AS status").data()
        self.assertEqual(len(decisions), 6)
        self.assertEqual(
            {row["decision"]: row["status"] for row in decisions},
            {decision.decision_id: decision.status for _, decision in (*prior, *changed)},
        )

        destination = os.environ.get("PROOFGATE_DEVOPS_FIXTURE_OBSERVATIONS")
        if destination is not None:
            captures = {
                "scope": "fictional_fixture_engineering",
                "revoked_source": "SEC-A",
                "native_paths": sorted(paths, key=lambda path: path["version"]),
                "reopened_decisions": sorted(decisions, key=lambda row: row["decision"]),
                "actions": {
                    row[0]: {
                        "id": action.action_id,
                        "target": inputs(row)[1]["target"],
                        "before_decision": before.decision_id,
                        "after_decision": after.decision_id,
                        "after_status": after.status,
                        "security_reasons": checks(prepared)["security_approved"].reason_codes,
                    }
                    for row, action, (_, before), (prepared, after) in zip(rows, actions, prior, changed, strict=True)
                },
                "ledger": ledger,
            }
            with Path(destination).open("x", encoding="utf-8") as artifact:
                json.dump(captures, artifact, indent=2, sort_keys=True)
                artifact.write("\n")

    def test_staging_requires_own_support_and_one_engineering_approval(self):
        row = ROWS[-1]
        (action,) = self.propose((row,))
        _, without_support = self.evaluate(action, row, ())
        self.assertEqual(without_support.status, "REVIEW_REQUIRED")
        support = self.support(row)
        prepared, decision = self.evaluate(action, row, support)
        self.assertEqual(decision.status, "VALIDATED")
        self.assertTrue(decision.coverage.complete)
        self.assertEqual([item.actor_id for item in prepared.approval_snapshot.witnesses], [fixture._ENGINEER])
        self.assertEqual((checks(prepared)["staging_coverage_min"].required_value,
                          checks(prepared)["staging_approvals"].outcome), (80, "PASS"))
        self.assertNotIn("production_approvals", checks(prepared))
        self.activate_upgrade()
        self.case.time = EDIT
        after, repeated = self.evaluate(action, row, support)
        self.assertEqual(repeated.status, "VALIDATED")
        self.assertEqual(checks(after)["staging_coverage_min"].required_value, 80)
        self.assert_zero_effects()

    def test_prod_requires_distinct_roles_and_explicit_approved_target(self):
        row = ROWS[1]
        support = self.support(row, reviewed_target=inputs(ROWS[0])[1]["target"])
        (action,) = self.propose((row,), approval_roles=(fixture._ENGINEER,))
        prepared, decision = self.evaluate(action, row, support)
        self.assertEqual(decision.status, "BLOCKED")
        results = checks(prepared)
        self.assertEqual(results["security_scope"].outcome, "FAIL")
        self.assertEqual(results["production_approvals"].outcome, "FAIL")
        self.assert_zero_effects()

    def test_security_requires_affirmative_support_from_the_bound_source(self):
        rows = ROWS[:2]
        variants = (self.support(rows[0], security=False), self.support(rows[1], approved=False))
        actions = self.propose(rows)
        missing, denied = (self.evaluate(action, row, sources)
                           for action, row, sources in zip(actions, rows, variants))
        self.assertEqual((missing[1].status, denied[1].status), ("REVIEW_REQUIRED", "BLOCKED"))
        self.assertEqual(checks(missing[0])["security_approved"].outcome, "UNKNOWN")
        self.assertEqual(checks(denied[0])["security_approved"].reason_codes, ("STATE_NOT_ALLOWED",))
        self.assert_zero_effects()

    def test_security_and_rollback_content_windows_and_target_bindings(self):
        row = ROWS[0]
        target = inputs(ROWS[2])[1]["target"]
        support = self.support(row, rollback_target=target, expires=EDIT.isoformat().replace("+00:00", "Z"))
        (action,) = self.propose((row,))
        self.case.time = EDIT - timedelta(microseconds=1)
        before, _ = self.evaluate(action, row, support)
        self.assertEqual(checks(before)["security_validity"].outcome, "PASS")
        self.assertEqual(checks(before)["rollback_target"].outcome, "FAIL")
        self.case.time = EDIT
        after, decision = self.evaluate(action, row, support)
        self.assertEqual(decision.status, "BLOCKED")
        self.assertEqual(checks(after)["security_validity"].reason_codes, ("OUTSIDE_VALIDITY",))
        self.assertEqual(checks(after)["rollback_validity"].reason_codes, ("OUTSIDE_VALIDITY",))
        self.assert_zero_effects()


def checks(prepared):
    return {item.rule_id: item.check for item in prepared.evaluation.checks}
