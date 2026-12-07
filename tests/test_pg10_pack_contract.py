"""Independent expected authorization routes derived without a native graph."""

from dataclasses import asdict, replace
import unittest

from proofgate_evaluation.declarative import compile_plan
from proofgate_graph.history import Ref
from proofgate_packs import load_pack
from proofgate_proposals.pack_actions import PackAction, _action_identity
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_provenance.pack_contract import EvidenceCut, build_pack_coverage_plan
from proofgate_provenance.routes import RouteEdge

import test_pg34_approvals as approval_fixtures
import test_pg34_declarative as fixture


C = fixture
RULES = C.DEPLOY
CHECK_IDS = {identity: "check-" + identity[0] for identity in RULES}
CUT = EvidenceCut(C.WORKSPACE, C.SESSION, C.SCOPE, C.NOW, 7)
DECISION = Ref("Decision", "fixture-decision")


def action_for(pack, body):
    candidate = canonicalize_pack_payload(
        pack, action_type="deploy_application", scope_id=C.SCOPE, payload=C.raw(body),
    )
    revision, action = _action_identity(C.WORKSPACE, C.SESSION, "fixture-action", 1, candidate)
    return PackAction(**asdict(candidate), workspace_id=C.WORKSPACE, session_id=C.SESSION,
                      action_id=action, logical_proposal_id="fixture-action", revision_id=revision,
                      action_revision=1, state="PROPOSED", previous_action_id=None)


def published_report(**fields):
    report = C.report(88, C.FIRST_REV, payload=fields)
    resolution = replace(report.resolution, event_ids=("published",), authority_version_ids=("source-issuer",))
    return replace(report, resolution=resolution)


class PackCoveragePlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack = load_pack(C.PACKS / "devops" / "1")
        cls.action = action_for(cls.pack, C.deployment(C.FIRST_REV))

    def plan(self, pack=None, rules=RULES):
        pack = pack or self.pack
        return compile_plan(pack, C.selection(pack, rules), action_type="deploy_application", environment="production")

    def build(self, *, action=None, plan=None, checks=CHECK_IDS, evidence=None, cut=CUT, approvals=None, grants=None):
        evidence = {"test_report": published_report()} if evidence is None else evidence
        return build_pack_coverage_plan(action or self.action, plan or self.plan(), DECISION.id, checks,
                                        evidence=evidence, evidence_cut=cut, approvals=approvals,
                                        approval_grants=grants, required_binding=C.FIRST_REV)

    def test_exact_expected_edges_use_native_rule_ids_and_dependencies(self):
        coverage = self.build()
        root = Ref("Action", self.action.action_id)
        revision = Ref("ActionRevision", self.action.revision_id)
        source = Ref("SourceVersion", "fixture-report-v1")
        present, artifact, threshold = [Ref("CheckResult", CHECK_IDS[rule]) for rule in RULES]
        rules = [Ref("RuleVersion", f"devops:{name}@1") for name, _ in RULES]
        expected = {
            RouteEdge(root, "EXECUTES", revision), RouteEdge(root, "VERIFIED_BY", DECISION),
            RouteEdge(DECISION, "DEPENDS_ON", present), RouteEdge(DECISION, "DEPENDS_ON", artifact),
            RouteEdge(DECISION, "DEPENDS_ON", threshold), RouteEdge(artifact, "DEPENDS_ON", present),
            RouteEdge(threshold, "DEPENDS_ON", artifact),
            RouteEdge(rules[1], "REQUIRES_RULE", rules[0]), RouteEdge(rules[2], "REQUIRES_RULE", rules[1]),
        }
        for check, rule in zip((present, artifact, threshold), rules):
            expected.update(RouteEdge(check, "DEPENDS_ON", node) for node in (revision, rule, source))
        self.assertTrue(coverage.complete)
        self.assertEqual((coverage.root, coverage.decision, coverage.depth_bound), (root, DECISION, 5))
        self.assertEqual(set(coverage.expected_edges), expected)
        self.assertEqual(coverage.cut, CUT)
        self.assertEqual(coverage.payload_hash, self.action.payload_hash)
        self.assertEqual(coverage.checks[2].rule_sha256, self.pack.manifest["files"]["rules/coverage-min.json"])
        self.assertEqual(coverage.checks[2].event_refs, (Ref("ChangeEvent", "published"),))

    def test_missing_cross_cut_or_invalid_evidence_cannot_be_complete(self):
        selected = published_report()
        cases = (
            ({}, CUT, "EVIDENCE_MISSING"),
            ({"test_report": selected}, None, "EVIDENCE_CUT_MISMATCH"),
            ({"test_report": selected}, replace(CUT, knowledge_cutoff_sequence=6), "EVIDENCE_CUT_MISMATCH"),
            ({"test_report": replace(selected, version=replace(selected.version, session_id="other"))},
             CUT, "EVIDENCE_UNPROVEN"),
            ({"test_report": replace(selected, version=replace(selected.version, raw_content="{}"))},
             CUT, "EVIDENCE_UNPROVEN"),
            ({"test_report": published_report(target="different")}, CUT, "EVIDENCE_UNPROVEN"),
        )
        for evidence, cut, code in cases:
            with self.subTest(cut=cut, code=code):
                coverage = self.build(evidence=evidence, cut=cut)
                self.assertFalse(coverage.complete)
                self.assertEqual({item.code for item in coverage.limitations}, {code})
                self.assertTrue(all(edge.target.label != "SourceVersion" for edge in coverage.expected_edges))

    def test_owner_and_check_identity_mismatches_abstain_before_emitting_edges(self):
        merged = CHECK_IDS | {RULES[-1]: CHECK_IDS[RULES[0]]}
        for action, checks, code in (
            (replace(self.action, workspace_id="0" * 32), CHECK_IDS, "ACTION_PLAN_MISMATCH"),
            (replace(self.action, payload_hash="0" * 64), CHECK_IDS, "ACTION_PLAN_MISMATCH"),
            (self.action, merged, "CHECK_IDENTITIES_INVALID"),
            (self.action, {RULES[0]: CHECK_IDS[RULES[0]]}, "CHECK_IDENTITIES_INVALID"),
            (self.action, {(name, True): identity for (name, _), identity in CHECK_IDS.items()},
             "CHECK_IDENTITIES_INVALID"),
        ):
            with self.subTest(code=code):
                result = self.build(action=action, checks=checks)
                self.assertFalse(result.complete)
                self.assertEqual(tuple(item.code for item in result.limitations), (code,))
                self.assertEqual(result.expected_edges, ())

    def test_new_rule_version_uses_same_bound_action_and_new_check_identity(self):
        update = C.changed_pack(self.pack, "rules/coverage-min.json", version=2,
                                params={"minimum": 90, "unit": "percent"})
        planned = (*RULES[:2], ("coverage_min", 2))
        ids = {key: f"policy-v2-check-{key[0]}" for key in planned}
        result = self.build(plan=self.plan(update, planned), checks=ids)
        self.assertTrue(result.complete)
        self.assertEqual(result.pack_version, 2)
        self.assertEqual(result.revision, Ref("ActionRevision", self.action.revision_id))
        self.assertIn(RouteEdge(Ref("CheckResult", ids[planned[-1]]), "DEPENDS_ON",
                                Ref("RuleVersion", "devops:coverage_min@2")), result.expected_edges)

    def test_approval_edge_uses_exact_primary_authority_and_preserves_audit_events(self):
        pack = C.changed_pack(self.pack, "rules/coverage-min.json", version=2,
                              operator={"id": "distinct_approvals", "version": 1},
                              inputs={"approvals": {"source": "native_approvals"}},
                              params={"minimum": 2, "roles": ["engineering", "security"]})
        planned = (*RULES[:2], ("coverage_min", 2))
        ids = {key: "approval-" + key[0] for key in planned}
        authority = Ref("SourceVersion", "issuer")
        base = approval_fixtures.witness("human-fixture", ("engineering",), "native-intent")
        witness = replace(base, authority_refs=(*base.authority_refs, authority))
        snapshot = replace(approval_fixtures.snapshot(witness),
                           action_id=self.action.action_id, revision_id=self.action.revision_id,
                           action_revision=self.action.action_revision, payload_hash=self.action.payload_hash)
        plan = self.plan(pack, planned)
        ambiguous = self.build(plan=plan, checks=ids, approvals=snapshot)
        self.assertFalse(ambiguous.complete)
        self.assertIn("APPROVAL_GRANT_UNPROVEN", {item.code for item in ambiguous.limitations})
        result = self.build(plan=plan, checks=ids, approvals=snapshot,
                            grants={witness.approval_ref: base.authority_refs[0]})
        self.assertTrue(result.complete)
        check = Ref("CheckResult", ids[planned[-1]])
        self.assertIn(RouteEdge(check, "DEPENDS_ON", witness.approval_ref), result.expected_edges)
        self.assertIn(RouteEdge(witness.approval_ref, "APPROVES", result.revision), result.expected_edges)
        self.assertIn(RouteEdge(witness.approval_ref, "AUTHORIZED_BY", base.authority_refs[0]), result.expected_edges)
        self.assertEqual(set(result.checks[-1].authority_refs), set(witness.authority_refs))
        self.assertEqual(result.checks[-1].event_refs, witness.event_refs)
        stale = self.build(plan=plan, checks=ids, approvals=replace(snapshot, knowledge_cutoff_sequence=6))
        self.assertFalse(stale.complete)
        self.assertIn("APPROVAL_SNAPSHOT_MISMATCH", {item.code for item in stale.limitations})


if __name__ == "__main__":
    unittest.main()
