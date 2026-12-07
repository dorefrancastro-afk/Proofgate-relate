"""Deferred tests of the isolated PG-13 rule plan."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import unittest

from proofgate_evaluation.declarative import ApprovalTarget, compile_plan
from proofgate_graph.history import Ref
from proofgate_packs.catalog import ResolveCatalog, _selection
from proofgate_packs.manifest import _encode, load_pack, validate_pack
from proofgate_provenance.pack_contract import EvidenceCut
from proofgate_revalidation.pack_planning import RulePlanningEvidence, prepare_rule_revalidation
from proofgate_revalidation.pack_semantics import (
    EvidenceWitness, PrerequisiteWitness, ReuseProof, VersionWitness, fingerprint_rule,
)


START = "2026-11-22T12:00:00Z"
LATER = "2026-11-22T12:15:00Z"
PACKS = Path(__file__).resolve().parents[1] / "app/fixtures/packs"
SCOPE = "DOCUMENTS"
ACTION = "verify_publication"
EVALUATOR = "proofgate.declarative.v2"
ROOT = ("exact_document_review", 1)
CHILD = ("document_check_child", 1)
GRANDCHILD = ("document_check_grandchild", 1)
SIBLING = ("document_check_sibling", 1)
APPROVAL = ("reviewer_intent", 1)


def digest(value):
    return sha256(value).hexdigest()


def documentary_pack():
    base = load_pack(PACKS / "fixture_document/1")
    manifest, files = base.manifest, dict(base.files)
    rule = base.documents["rules/exact.json"]
    for (name, _), parents in ((CHILD, (ROOT,)), (GRANDCHILD, (CHILD,)), (SIBLING, ())):
        path = f"rules/{name}.json"
        files[path] = _encode(rule | {"rule_id": name, "requires": [
            {"id": parent, "version": version} for parent, version in parents
        ]})
        manifest["rules"].append(path)
        manifest["files"][path] = digest(files[path])
    del manifest["manifest_sha256"]
    manifest["manifest_sha256"] = digest(_encode(manifest))
    return validate_pack(_encode(manifest), files)


def compiled(pack):
    active, rejected, reasons = _selection(pack, ResolveCatalog(pack.pack_id, SCOPE, ACTION))
    return compile_plan(pack, {
        "status": "RESOLVED", "workspace_id": "1" * 32, "session_id": "fixture-session",
        "scope_id": SCOPE, "scope_revision": "fixture-scope-revision",
        "effective_at": START, "knowledge_cutoff_sequence": 1, "pack_id": pack.pack_id,
        "pack_version": pack.version, "pack_digest": pack.digest, "reasons": reasons,
        "applicable_rule_versions": active, "rejected_selectors": rejected,
    }, action_type=ACTION)


def proof(fingerprint):
    return ReuseProof(fingerprint.cut, fingerprint.sha256, "COMPLETE", "VERIFIED", "RESOLVED", "CURRENT", "OK")


class PackPlanningTests(unittest.TestCase):
    def setUp(self):
        self.pack = documentary_pack()
        before = compiled(self.pack)
        self.plan = replace(before, effective_at=LATER, knowledge_cutoff_sequence=2)
        self.cut = EvidenceCut(self.plan.workspace_id, self.plan.session_id, SCOPE, LATER, 2)
        self.target = ApprovalTarget("document", "revision", 1, digest(b"fictional document"))
        source = VersionWitness(Ref("SourceVersion", "document-review-v1"), digest(b"review"))
        issuer = VersionWitness(Ref("SourceVersion", "review-authority-v1"), digest(b"issuer"))
        inputs = (EvidenceWitness("observed", source, digest(b"bound review"), (issuer,), START),)
        self.evidence = {}
        for rule in before.rules:
            identity = (rule.rule_id, rule.version)
            if identity == APPROVAL:
                continue
            parents = tuple(PrerequisiteWitness(*key, self.evidence[key].previous.sha256, "PASS")
                            for key in rule.requires)
            coverage = digest(rule.rule_id.encode())
            older, newer = (fingerprint_rule(
                plan, self.target, rule.rule_id, inputs=inputs, prerequisites=parents,
                valid_from=START, valid_to=None, coverage_contract_sha256=coverage, evaluator_version=EVALUATOR,
            ) for plan in (before, self.plan))
            self.evidence[identity] = RulePlanningEvidence(
                "PASS", older, proof(older), proof(newer), inputs, coverage, START, None,
            )

    def prepare(self, **changes):
        options = {"cut": self.cut, "evaluator_version": EVALUATOR, "evidence": self.evidence}
        plan = changes.pop("plan", self.plan)
        return prepare_rule_revalidation(self.pack, plan, self.target, **(options | changes))

    def test_valid_proofs_leave_independent_candidates_but_never_approval_reuse(self):
        report = self.prepare()
        self.assertEqual(report.status, "PREPARED")
        self.assertEqual((report.cut, report.target, report.pack_digest, report.scope_revision),
                         (self.cut, self.target, self.plan.pack_digest, self.plan.scope_revision))
        self.assertEqual([step.rule for step in report.steps], [(r.rule_id, r.version) for r in self.plan.rules])
        self.assertEqual({step.rule for step in report.steps if step.status == "REUSE_CANDIDATE"},
                         {ROOT, CHILD, GRANDCHILD, SIBLING})
        self.assertEqual({step.rule: step.reason for step in report.steps}[APPROVAL],
                         "APPROVAL_LEDGER_REQUIRES_FRESH_EVALUATION")

    def test_missing_or_changed_root_propagates_even_with_matching_child_fingerprints(self):
        root = self.evidence[ROOT]
        updated = replace(root.inputs[0], binding_sha256=digest(b"updated evidence"))
        for evidence, reason in ((self.evidence | {ROOT: replace(root, inputs=(updated,))}, "INPUTS_CHANGED"),
                                 ({key: row for key, row in self.evidence.items() if key != ROOT}, "PROOF_MISSING")):
            with self.subTest(reason=reason):
                report = self.prepare(evidence=evidence)
                rows = {step.rule: step for step in report.steps}
                self.assertEqual(rows[ROOT].reason, reason)
                self.assertEqual(rows[CHILD].blocking_prerequisites, (ROOT,))
                self.assertEqual(rows[GRANDCHILD].blocking_prerequisites, (CHILD,))
                self.assertEqual(rows[SIBLING].status, "REUSE_CANDIDATE")

    def test_no_rule_proofs_schedule_every_rule_in_the_exact_plan(self):
        report = self.prepare(evidence={})
        self.assertEqual(report.status, "PREPARED")
        self.assertEqual(tuple(step.status for step in report.steps), ("RECOMPUTE",) * len(self.plan.rules))

    def test_wrong_scope_invalid_dag_and_storage_error_abstain_globally(self):
        root = self.evidence[ROOT]
        unavailable = replace(root, current_proof=replace(root.current_proof, storage="UNKNOWN"))
        modified = tuple(replace(rule, requires=(ROOT,)) if (rule.rule_id, rule.version) == ROOT else rule
                         for rule in self.plan.rules)
        boolean_parent = tuple(
            replace(rule, requires=((ROOT[0], True),)) if (rule.rule_id, rule.version) == CHILD else rule
            for rule in self.plan.rules
        )
        missing_rule = tuple(rule for rule in self.plan.rules if (rule.rule_id, rule.version) != SIBLING)
        for report, reason in (
            (self.prepare(cut=replace(self.cut, scope_id="OTHER")), "PLAN_CUT_MISMATCH"),
            (self.prepare(plan=replace(self.plan, rules=modified)), "COMPILED_PLAN_MISMATCH"),
            (self.prepare(plan=replace(self.plan, rules=boolean_parent)), "RULE_PREREQUISITE_INVALID"),
            (self.prepare(plan=replace(self.plan, rules=missing_rule)), "RULE_SELECTION_INVALID"),
            (self.prepare(evidence=self.evidence | {ROOT: unavailable}), "STORAGE_UNVERIFIED"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual((report.status, report.steps, report.reason), ("ABSTAIN", (), reason))

    def test_foreign_historical_cut_disqualifies_rule_and_descendants(self):
        root = self.evidence[ROOT]
        other = replace(root.previous, cut=replace(root.previous.cut, session_id="foreign"))
        report = self.prepare(evidence=self.evidence | {ROOT: replace(root, previous=other, prior_proof=proof(other))})
        rows = {step.rule: step for step in report.steps}
        self.assertEqual(rows[ROOT].reason, "HISTORICAL_CONTEXT_MISMATCH")
        self.assertEqual(rows[CHILD].blocking_prerequisites, (ROOT,))
        self.assertEqual(rows[GRANDCHILD].blocking_prerequisites, (CHILD,))
