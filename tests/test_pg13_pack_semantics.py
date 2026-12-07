"""Check pure PG‑13 evidence handling without dispatching revalidation."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import unittest

from proofgate_evaluation.declarative import ApprovalTarget, CompiledPlan, CompiledRule, InputField
from proofgate_evaluation.pack_decisions import CheckReplyBinding, PackDecision, _digest, _json
from proofgate_graph.history import Ref
from proofgate_provenance.pack_contract import EvidenceCut, PackCoveragePlan, PlannedCheck, SelectorDependency
from proofgate_provenance.pack_coverage import PackRouteComparison
from proofgate_provenance.routes import RouteEdge
from proofgate_revalidation.pack_comparison import (
    PackComparisonTarget, PackObservationReference, compare_pack_decisions,
)
from proofgate_revalidation.pack_semantics import (
    EvidenceWitness, PrerequisiteWitness, ReuseProof, VersionWitness, fingerprint_rule, inspect_rule_reuse,
)


START = "2026-11-22T12:00:00Z"
LATER = "2026-11-22T12:15:00Z"
EXPIRY = "2026-11-22T12:30:00Z"


def digest(value):
    return sha256(value.encode()).hexdigest()


OWNER = "1" * 32, "session", "DOCUMENTS"
TARGET = ApprovalTarget("document", "document-revision-1", 1, digest("payload"))
REVIEW_RULE = CompiledRule("review", 1, digest("review rule"), ("exists", 1),
                          (InputField("value", "review", "id", b'{"type":"string"}'),), b'{}', b'{}', ())
DEPENDENT = replace(REVIEW_RULE, rule_id="document_identity", requires=(("review", 1),))
PLAN = CompiledPlan("fixture_document", 1, digest("pack"), "verify_publication", None, *OWNER,
                    "scope-policy-v1", START, 1, (("review", ("fictional_fixture",)),), (REVIEW_RULE, DEPENDENT), ())
REVIEW = EvidenceWitness("value", VersionWitness(Ref("SourceVersion", "review-v1"), digest("review bytes")),
                        digest("document_identity review binding"),
                        (VersionWitness(Ref("SourceVersion", "publisher-v1"), digest("grant bytes")),), START, EXPIRY)


def fp(plan=PLAN, target=TARGET, rule="review", inputs=(REVIEW,), prerequisites=()):
    return fingerprint_rule(plan, target, rule, inputs=inputs, prerequisites=prerequisites,
                            valid_from=START, valid_to=EXPIRY, coverage_contract_sha256=digest("coverage contract"),
                            evaluator_version="proofgate.declarative.v2")


def proof(value):
    return ReuseProof(value.cut, value.sha256, "COMPLETE", "VERIFIED", "RESOLVED", "CURRENT", "OK")


def evaluate(previous, current, outcome="PASS", **changes):
    proofs = {"prior_proof": proof(previous), "current_proof": proof(current)} | changes
    return inspect_rule_reuse(outcome, previous, current, **proofs)


class PackFingerprintTests(unittest.TestCase):
    def test_cut_and_unrelated_catalog_revision_do_not_replace_rule_identity(self):
        before = fp()
        after = fp(replace(PLAN, effective_at=LATER, knowledge_cutoff_sequence=2, scope_revision="scope-policy-v2"))
        self.assertEqual(before.sha256, after.sha256)
        self.assertEqual(evaluate(before, after).status, "COMPATIBLE")
        changed_rule = replace(REVIEW_RULE, parameters=b'{"min":500}')
        self.assertEqual(evaluate(before, fp(replace(PLAN, rules=(changed_rule, DEPENDENT)))).reason, "RULE_CHANGED")

    def test_material_versions_authority_and_prerequisites_force_recompute(self):
        before = fp()
        for changed in (replace(REVIEW, binding_sha256=digest("different artifact")),
                        replace(REVIEW, source=replace(REVIEW.source, sha256=digest("altered bytes"))),
                        replace(REVIEW, authority=(replace(REVIEW.authority[0], sha256=digest("different grant")),))):
            with self.subTest(changed=changed):
                self.assertEqual(evaluate(before, fp(inputs=(changed,))).reason, "INPUTS_CHANGED")
        for plan, target in ((replace(PLAN, workspace_id="2" * 32), TARGET),
                             (replace(PLAN, pack_version=2), TARGET),
                             (PLAN, replace(TARGET, action_revision=2)),
                             (PLAN, replace(TARGET, payload_hash=digest("another payload")))):
            with self.subTest(plan=plan, target=target):
                self.assertEqual(evaluate(before, fp(plan, target)).reason, "BINDING_CHANGED")
        prerequisite = PrerequisiteWitness("review", 1, before.sha256, "PASS")
        child = fp(rule="document_identity", prerequisites=(prerequisite,))
        stale = fp(rule="document_identity", prerequisites=(replace(prerequisite, sha256=digest("new review proof")),))
        self.assertEqual(evaluate(child, stale).reason, "PREREQUISITES_CHANGED")
        unknown = fp(rule="document_identity", prerequisites=(replace(prerequisite, outcome="UNKNOWN"),))
        self.assertEqual(evaluate(unknown, unknown).reason, "PREREQUISITE_UNPROVEN")

    def test_required_input_slots_and_prerequisite_manifest_are_closed(self):
        for values in ((), (REVIEW, REVIEW), (replace(REVIEW, authority=()),)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                fp(inputs=values)
        with self.assertRaises(ValueError):
            fp(rule="document_identity")
        with self.assertRaises(ValueError):
            fp(replace(PLAN, knowledge_cutoff_sequence=True))

    def test_witness_must_still_hold_at_both_exact_cuts(self):
        before = fp()
        after = fp(replace(PLAN, effective_at=LATER, knowledge_cutoff_sequence=2))
        for field, token, reason in (("authority", "UNKNOWN", "AUTHORITY_UNPROVEN"),
                                     ("coverage", "INCOMPLETE", "COVERAGE_UNPROVEN"),
                                     ("catalog", "UNKNOWN", "CATALOG_UNPROVEN"),
                                     ("index", "STALE", "INDEX_UNPROVEN")):
            with self.subTest(field=field):
                self.assertEqual(evaluate(before, after, current_proof=replace(proof(after), **{field: token})).reason,
                                 reason)
        proof_hash = replace(proof(after), fingerprint_sha256=digest("other"))
        self.assertEqual(evaluate(before, after, current_proof=proof_hash).reason, "PROOF_BINDING_CHANGED")
        proof_cut = replace(proof(before), cut=replace(before.cut, knowledge_cutoff_sequence=True))
        self.assertEqual(evaluate(before, after, prior_proof=proof_cut).reason, "PROOF_BINDING_CHANGED")
        self.assertEqual(evaluate(before, after, outcome="UNKNOWN").reason, "PREVIOUS_NOT_PASS")
        self.assertEqual(evaluate(before, after, current_proof=replace(proof(after), storage="ERROR")).status,
                         "ABSTAIN")
        expired = fp(replace(PLAN, effective_at=EXPIRY, knowledge_cutoff_sequence=2))
        self.assertEqual(evaluate(before, expired).reason, "OUTSIDE_VALIDITY")
        self.assertEqual(evaluate(after, before).reason, "CUT_REGRESSION")


def stored(decision_id, check_id):
    decision = Ref("Decision", decision_id)
    check = Ref("CheckResult", digest(check_id))
    rule = Ref("RuleVersion", "fixture_document:review@1")
    action = Ref("Action", TARGET.action_id)
    revision = Ref("ActionRevision", TARGET.revision_id)
    source = REVIEW.source.reference
    routes = (RouteEdge(action, "VERIFIED_BY", decision), RouteEdge(decision, "DEPENDS_ON", check),
              RouteEdge(check, "DEPENDS_ON", rule), RouteEdge(check, "DEPENDS_ON", source),
              RouteEdge(action, "EXECUTES", revision))
    cut = EvidenceCut(*OWNER, START, 1)
    routes += (RouteEdge(check, "DEPENDS_ON", revision),)
    contract = PackCoveragePlan(action, revision, decision, cut, 1, TARGET.payload_hash, "fixture_document", 1,
                                PLAN.pack_digest, PLAN.scope_revision, routes,
                                (PlannedCheck("review", 1, REVIEW_RULE.rule_sha256, check, rule),))
    authority = Ref("SourceVersion", "fixture-verify-grant")
    authority_edge = RouteEdge(decision, "DEPENDS_ON", authority)
    expected = (*routes, authority_edge)
    paths = tuple((*routes[:2], edge) for edge in (routes[2], routes[3], routes[5]))
    coverage = PackRouteComparison(expected_edges=expected, observed_edges=expected,
                                   validated_paths=(*paths, (routes[4],), (routes[0], authority_edge)))
    body = {"outcome": "PASS", "reason_codes": ["REVIEW_VALID"], "input_refs": [{"label": source.label, "id": source.id}],
            "observed_value": digest("reviewed document"), "required_value": digest("reviewed document")}
    result = PackDecision(decision_id, TARGET.action_id, TARGET.revision_id, 1, TARGET.payload_hash, START,
                          1, "VALIDATED", coverage, (body,), (),
                          check_bindings=(CheckReplyBinding(check.id, decision_id, _digest(_json(body))),))
    return result, contract


def with_observed_check(decision, body):
    binding = replace(decision.check_bindings[0], body_sha256=_digest(_json(body)))
    return replace(decision, checks=(body,), check_bindings=(binding,))


def with_selector(decision, contract):
    check = contract.checks[0].check
    parent = Ref("SourceVersion", "fixture-selector-parent")
    edge = RouteEdge(check, "DEPENDS_ON", parent)
    dependency = SelectorDependency(
        check, "review", 0, "review", "manifest", "review_source_id",
        REVIEW.source.reference, parent, digest("review"), digest("manifest"),
    )
    coverage = decision.coverage
    successor = replace(
        coverage, expected_edges=(*coverage.expected_edges, edge),
        observed_edges=(*coverage.observed_edges, edge),
        validated_paths=(*coverage.validated_paths, (*coverage.validated_paths[0][:2], edge)),
    )
    return replace(decision, coverage=successor), replace(
        contract, expected_edges=(*contract.expected_edges, edge), coverage_version=2,
        selector_dependencies=(dependency,),
    )


class PackComparisonTests(unittest.TestCase):
    def setUp(self):
        self.left, self.left_contract = stored("left", "check-left")
        self.right, self.right_contract = stored("right", "check-right")
        self.oracle = digest("oracle")
        self.target = PackComparisonTarget(
            "a" * 40, "b" * 40, self.oracle, self.left_contract.cut,
            self.left_contract.root, self.left_contract.revision, 1, TARGET.payload_hash,
            ("fixture_document", 1, PLAN.pack_digest, PLAN.scope_revision),
            (("review", 1, REVIEW_RULE.rule_sha256),),
        )
        self.references = tuple(
            PackObservationReference(self.target.candidate_sha, self.target.candidate_tree, self.oracle,
                                     contract.decision, digest(side), (Ref("SourceVersion", "fixture-verify-grant"),))
            for side, contract in (("selective", self.left_contract), ("full", self.right_contract))
        )

    def compare(self, right=None, contract=None, **changes):
        options = {"target": self.target, "selective_ref": self.references[0], "full_ref": self.references[1]}
        return compare_pack_decisions(self.left, self.left_contract, right or self.right,
                                      contract or self.right_contract, oracle_sha256=self.oracle,
                                      **(options | changes))

    def test_only_known_generated_decision_and_check_identities_are_normalized(self):
        report = self.compare()
        self.assertTrue(report.equivalent)
        self.assertEqual(report.status, "DOCUMENTARY_MATCH")
        self.assertEqual(report.oracle_sha256, self.oracle)
        self.assertEqual(report.selective_cut, self.target.cut)
        self.assertEqual(report.full_ref, self.references[1])
        edge = self.right.coverage.observed_edges[4]
        modified = replace(edge, target=Ref("ActionRevision", "other-revision"))
        edges = self.right.coverage.observed_edges
        coverage = replace(self.right.coverage, observed_edges=(*edges[:4], modified, *edges[5:]))
        self.assertFalse(self.compare(replace(self.right, coverage=coverage)).equivalent)

    def test_check_binding_compares_canonical_body_without_mutating_observations(self):
        reversed_body = dict(reversed(tuple(self.right.checks[0].items())))
        right = replace(self.right, checks=(reversed_body,))
        inputs = (self.left.checks, self.left.check_bindings, right.checks, right.check_bindings)
        before = deepcopy(inputs)
        report = self.compare(right)
        self.assertEqual(report.status, "DOCUMENTARY_MATCH")
        self.assertEqual(inputs, before)
        self.assertNotIn("check_bindings", right.as_report())

    def test_documentary_match_requires_the_exact_native_check_binding(self):
        binding, = self.right.check_bindings
        cases = {
            "other_check": (replace(binding, check_id=self.left.check_bindings[0].check_id),),
            "other_decision": (replace(binding, decision_id=self.left.decision_id),),
            "other_body_hash": (replace(binding, body_sha256=digest("unrelated body")),),
            "missing": (),
            "duplicate": (binding, binding),
        }
        for reason, bindings in cases.items():
            with self.subTest(reason=reason):
                report = self.compare(replace(self.right, check_bindings=bindings))
                self.assertTrue(report.observations_match)
                self.assertEqual(report.status, "INDETERMINATE")
                self.assertEqual(report.limitations, ("FULL_CHECK_BINDING_UNPROVEN",))
                self.assertFalse(report.equivalent)

    def test_matching_tampered_checks_do_not_override_evidence_precedence(self):
        left = replace(self.left, checks=(self.left.checks[0] | {"outcome": "FAIL"},))
        right = replace(self.right, checks=(self.right.checks[0] | {"outcome": "FAIL"},))
        report = compare_pack_decisions(
            left, self.left_contract, right, self.right_contract,
            oracle_sha256=self.oracle, target=self.target,
            selective_ref=self.references[0], full_ref=self.references[1],
        )
        self.assertTrue(report.observations_match)
        self.assertEqual(report.status, "INDETERMINATE")
        self.assertEqual(report.limitations, ("SELECTIVE_CHECK_BINDING_UNPROVEN", "FULL_CHECK_BINDING_UNPROVEN"))

        cut = replace(self.right_contract.cut, knowledge_cutoff_sequence=2)
        report = self.compare(replace(right, knowledge_cutoff_sequence=2), replace(self.right_contract, cut=cut))
        self.assertEqual(report.limitations, ("FULL_TARGET_MISMATCH",))
        incomplete = replace(right, coverage=replace(right.coverage, limitations=("MISSING_DEPENDENCY",)))
        report = self.compare(incomplete)
        self.assertEqual(report.limitations, ("FULL_COVERAGE_UNPROVEN",))

    def compare_obligations(self, obligations):
        return compare_pack_decisions(
            replace(self.left, obligations=obligations), self.left_contract,
            replace(self.right, obligations=obligations), self.right_contract,
            oracle_sha256=self.oracle, target=self.target,
            selective_ref=self.references[0], full_ref=self.references[1],
        )

    def obligation(self):
        return {
            "code": "EVIDENCE_REQUIRED", "rule_id": "review", "rule_version": 1,
            "action_id": self.left.action_id, "revision_id": self.left.revision_id,
            "action_revision": self.left.action_revision, "payload_hash": self.left.payload_hash,
            "input_slots": ["review"], "reasons": ["EVIDENCE_MISSING"],
            "next_action": "PROVIDE_EXACT_BOUND_EVIDENCE",
        }

    def test_common_foreign_obligations_do_not_support_a_documentary_match(self):
        row = self.obligation()
        cases = (
            (row | {"action_id": "unrelated"}, "OBLIGATION_SUBJECT_MISMATCH"),
            (row | {"revision_id": "other-revision"}, "OBLIGATION_SUBJECT_MISMATCH"),
            (row | {"action_revision": row["action_revision"] + 1}, "OBLIGATION_SUBJECT_MISMATCH"),
            (row | {"payload_hash": digest("another payload")}, "OBLIGATION_SUBJECT_MISMATCH"),
            (row | {"rule_id": "foreign"}, "OBLIGATION_RULE_MISMATCH"),
            (row | {"rule_version": 2}, "OBLIGATION_RULE_MISMATCH"),
            (row | {"rule_version": True}, "OBLIGATION_BINDING_UNPROVEN"),
            ({key: value for key, value in row.items() if key != "payload_hash"}, "OBLIGATION_BINDING_UNPROVEN"),
        )
        for changed, reason in cases:
            with self.subTest(changed=changed):
                report = self.compare_obligations((changed,))
                self.assertTrue(report.observations_match)
                self.assertEqual(report.differences, ())
                self.assertEqual(report.status, "INDETERMINATE")
                self.assertEqual(report.limitations, (f"SELECTIVE_{reason}", f"FULL_{reason}"))

    def test_obligations_preserve_evidence_and_diagnose_missing_or_repeated_rows(self):
        row = self.obligation()
        approval = {key: value for key, value in row.items() if key != "input_slots"} | {
            "code": "APPROVAL_REQUIRED", "required_roles": ["approver"], "missing_count": 1,
            "reasons": ["APPROVAL_COUNT_INSUFFICIENT"], "next_action": "RECORD_APPROVAL_FOR_REVISION",
        }
        obligations = (approval,)
        before = deepcopy(obligations)
        blocked = []
        for result in (self.left, self.right):
            body = result.checks[0] | {"outcome": "FAIL", "reason_codes": approval["reasons"]}
            blocked.append(replace(with_observed_check(result, body), status="BLOCKED", obligations=obligations))
        report = compare_pack_decisions(
            blocked[0], self.left_contract, blocked[1], self.right_contract,
            oracle_sha256=self.oracle, target=self.target,
            selective_ref=self.references[0], full_ref=self.references[1],
        )
        self.assertEqual(report.status, "DOCUMENTARY_MATCH")
        self.assertEqual(obligations, before)
        for malformed, reason in (
            (None, "OBLIGATION_BINDING_UNPROVEN"),
            ((row, row.copy()), "OBLIGATION_DUPLICATE"),
        ):
            with self.subTest(reason=reason):
                report = self.compare_obligations(malformed)
                self.assertEqual(report.status, "INDETERMINATE")
                self.assertEqual(report.limitations, (f"SELECTIVE_{reason}", f"FULL_{reason}"))

    def test_selector_dependencies_compare_exact_fields_and_source_digests(self):
        left, left_contract = with_selector(self.left, self.left_contract)
        right, right_contract = with_selector(self.right, self.right_contract)
        row, = right_contract.selector_dependencies
        for fields in ({}, {"input_slot": "other_slot"}, {"selector_field": "other_field"},
                       {"child_sha256": digest("foreign review")}, {"parent_sha256": digest("foreign manifest")}):
            with self.subTest(fields=fields):
                changed = replace(right_contract, selector_dependencies=(replace(row, **fields),))
                report = compare_pack_decisions(
                    left, left_contract, right, changed, oracle_sha256=self.oracle, target=self.target,
                    selective_ref=self.references[0], full_ref=self.references[1],
                )
                self.assertEqual(report.status, "DIFFERENT" if fields else "DOCUMENTARY_MATCH")
                self.assertEqual(tuple(item.field for item in report.differences),
                                 ("contract.selectors",) if fields else ())

    def test_unbound_or_ambiguous_selector_witnesses_cannot_support_a_match(self):
        right, contract = with_selector(self.right, self.right_contract)
        row, = contract.selector_dependencies
        for bad in (
            replace(contract, coverage_version=1),
            replace(contract, coverage_version=True),
            replace(contract, selector_dependencies=(row, row)),
            replace(contract, selector_dependencies=(replace(row, check=Ref("CheckResult", "foreign")),)),
            replace(contract, selector_dependencies=(replace(row, parent=Ref("SourceVersion", "foreign")),)),
            replace(contract, selector_dependencies=(replace(row, depth=1),)),
            replace(contract, selector_dependencies=(replace(row, child_sha256="missing"),)),
        ):
            with self.subTest(bad=bad):
                report = self.compare(right, bad)
                self.assertEqual(report.status, "INDETERMINATE")
                self.assertEqual(report.limitations, ("FULL_SELECTOR_BINDING_UNPROVEN",))

    def test_coverage_contract_version_is_reported_even_without_a_chain(self):
        report = self.compare(contract=replace(self.right_contract, coverage_version=2))
        self.assertEqual(report.status, "DIFFERENT")
        self.assertEqual(tuple(item.field for item in report.differences), ("contract.selectors",))

    def test_foreign_decision_cannot_alias_a_normalized_decision(self):
        edge, *remaining = self.right.coverage.observed_edges
        foreign = replace(edge, target=Ref("Decision", "comparison-decision"))
        coverage = replace(self.right.coverage, observed_edges=(foreign, *remaining))
        difference = self.compare(replace(self.right, coverage=coverage))
        self.assertFalse(difference.equivalent)
        self.assertEqual(tuple(item.field for item in difference.differences), ("coverage.observed_edges",))

    def test_check_values_reasons_status_obligation_and_direction_are_significant(self):
        for key, value in (("outcome", "FAIL"), ("observed_value", digest("other document")), ("reason_codes", ["DRIFT"]),
                           ("input_refs", [{"label": "SourceVersion", "id": "review-v2"}])):
            with self.subTest(key=key):
                altered = self.right.checks[0] | {key: value}
                self.assertFalse(self.compare(replace(self.right, checks=(altered,))).equivalent)
        for fields in ({"status": "BLOCKED"}, {"obligations": ({"code": "APPROVAL_REQUIRED"},)},
                       {"coverage": replace(self.right.coverage, limitations=("MISSING_DEPENDENCY",))}):
            self.assertFalse(self.compare(replace(self.right, **fields)).equivalent)
        edge = self.right.coverage.observed_edges[0]
        wrong = replace(edge, source=edge.target, target=edge.source)
        changed = replace(self.right.coverage, observed_edges=(wrong, *self.right.coverage.observed_edges[1:]))
        self.assertFalse(self.compare(replace(self.right, coverage=changed)).equivalent)

    def test_context_scope_and_new_rule_contract_cannot_silently_alias(self):
        cut = replace(self.right_contract.cut, knowledge_cutoff_sequence=2)
        report = self.compare(replace(self.right, knowledge_cutoff_sequence=2), replace(self.right_contract, cut=cut))
        self.assertIn("cut", {item.field for item in report.differences})
        self.assertEqual(report.status, "INDETERMINATE")
        self.assertEqual(report.limitations, ("FULL_TARGET_MISMATCH",))
        self.assertFalse(self.compare(contract=replace(self.right_contract, scope_revision="new-scope")).equivalent)
        with self.assertRaises(ValueError):
            self.compare(contract=replace(self.right_contract, cut=cut))
        with self.assertRaises(ValueError):
            self.compare(replace(self.right, checks=()))

    def test_empty_or_unobserved_routes_cannot_support_a_match(self):
        report = compare_pack_decisions(
            replace(self.left, coverage=PackRouteComparison()), self.left_contract,
            replace(self.right, coverage=PackRouteComparison()), self.right_contract,
            oracle_sha256=self.oracle, target=self.target, selective_ref=self.references[0], full_ref=self.references[1],
        )
        self.assertTrue(report.observations_match)
        self.assertFalse(report.equivalent)
        self.assertEqual(report.status, "INDETERMINATE")
        self.assertIn("SELECTIVE_COVERAGE_UNPROVEN", report.limitations)
        missing = compare_pack_decisions(self.left, self.left_contract, None, None, oracle_sha256=self.oracle)
        self.assertIsNone(missing.observations_match)
        self.assertIn("FULL_OBSERVATION_MISSING", missing.limitations)

    def test_both_documents_omitting_a_cited_source_route_are_incomplete(self):
        def remove_route(decision, contract):
            missing = RouteEdge(contract.checks[0].check, "DEPENDS_ON", REVIEW.source.reference)

            def without(edges):
                return tuple(edge for edge in edges if edge != missing)

            coverage = decision.coverage
            observations = replace(
                coverage, expected_edges=without(coverage.expected_edges),
                observed_edges=without(coverage.observed_edges),
                validated_paths=tuple(path for path in coverage.validated_paths if missing not in path),
            )
            return (
                replace(decision, coverage=observations),
                replace(contract, expected_edges=without(contract.expected_edges)),
            )

        report = compare_pack_decisions(
            *remove_route(self.left, self.left_contract), *remove_route(self.right, self.right_contract),
            oracle_sha256=self.oracle, target=self.target, selective_ref=self.references[0], full_ref=self.references[1],
        )
        self.assertTrue(report.observations_match)
        self.assertEqual(report.status, "INDETERMINATE")
        self.assertIn("FULL_COVERAGE_UNPROVEN", report.limitations)

    def test_matching_observations_need_exact_verify_root_and_unique_paths(self):
        def additional_root(decision, contract, relation, target):
            edge = RouteEdge(contract.root, relation, target)
            coverage = decision.coverage
            return replace(decision, coverage=replace(
                coverage, expected_edges=(*coverage.expected_edges, edge),
                observed_edges=(*coverage.observed_edges, edge),
                validated_paths=(*coverage.validated_paths, (edge,)),
            )), replace(contract, expected_edges=(*contract.expected_edges, edge))

        def repeat_path(decision, contract):
            coverage = decision.coverage
            return replace(decision, coverage=replace(
                coverage, validated_paths=(*coverage.validated_paths, coverage.validated_paths[0]),
            )), contract

        for problem, corrupt in (
            ("second_revision", lambda decision, contract: additional_root(
                decision, contract, "EXECUTES", Ref("ActionRevision", "another-revision"),
            )),
            ("second_decision", lambda decision, contract: additional_root(
                decision, contract, "VERIFIED_BY", Ref("Decision", "another-decision"),
            )),
            ("repeated_path", repeat_path),
        ):
            with self.subTest(problem=problem):
                report = compare_pack_decisions(
                    *corrupt(self.left, self.left_contract), *corrupt(self.right, self.right_contract),
                    oracle_sha256=self.oracle, target=self.target,
                    selective_ref=self.references[0], full_ref=self.references[1],
                )
                self.assertTrue(report.observations_match)
                self.assertEqual(report.status, "INDETERMINATE")
                self.assertFalse(report.equivalent)
                self.assertEqual(report.limitations, ("SELECTIVE_COVERAGE_UNPROVEN", "FULL_COVERAGE_UNPROVEN"))
                self.assertEqual((report.selective_cut, report.full_cut), (self.target.cut, self.target.cut))
                self.assertEqual((report.selective_ref, report.full_ref), self.references)

    def test_equal_documents_require_the_candidate_cut_rules_and_evidence_refs(self):
        other_rule = ("other-review", 1, REVIEW_RULE.rule_sha256)
        for options, reason in (
            ({"target": None}, "TARGET_MISSING"),
            ({"target": replace(self.target, oracle_sha256=digest("other oracle"))}, "ORACLE_REFERENCE_MISMATCH"),
            ({"target": replace(self.target, expected_rules=(other_rule,))}, "FULL_RULE_SET_MISMATCH"),
            ({"target": replace(self.target, cut=replace(self.target.cut, scope_id="OTHER"))}, "FULL_TARGET_MISMATCH"),
            ({"full_ref": replace(self.references[1], candidate_tree="c" * 40)}, "FULL_REFERENCE_MISMATCH"),
            ({"full_ref": replace(self.references[1], decision=self.left_contract.decision)}, "FULL_REFERENCE_MISMATCH"),
        ):
            with self.subTest(reason=reason):
                report = self.compare(**options)
                self.assertTrue(report.observations_match)
                self.assertEqual(report.status, "INDETERMINATE")
                self.assertIn(reason, report.limitations)

    def test_failed_checks_require_a_blocked_observation(self):
        failure = {
            "outcome": "FAIL", "observed_value": digest("stale review"),
            "reason_codes": ["DRIFT_BINDING_MISMATCH"],
        }
        left_check = self.left.checks[0] | failure
        right_check = self.right.checks[0] | failure
        for left_status, right_status, conflicting_sides in (
            ("VALIDATED", "VALIDATED", ("SELECTIVE", "FULL")),
            ("VALIDATED", "BLOCKED", ("SELECTIVE",)),
            ("BLOCKED", "VALIDATED", ("FULL",)),
            ("REVIEW_REQUIRED", "REVIEW_REQUIRED", ("SELECTIVE", "FULL")),
            ("BLOCKED", "BLOCKED", ()),
        ):
            with self.subTest(left=left_status, right=right_status):
                report = compare_pack_decisions(
                    replace(with_observed_check(self.left, left_check), status=left_status), self.left_contract,
                    replace(with_observed_check(self.right, right_check), status=right_status), self.right_contract,
                    oracle_sha256=self.oracle, target=self.target,
                    selective_ref=self.references[0], full_ref=self.references[1],
                )
                self.assertEqual(report.observations_match, left_status == right_status)
                fields = () if left_status == right_status else ("status",)
                self.assertEqual(tuple(item.field for item in report.differences), fields)
                self.assertEqual(report.status, "INDETERMINATE" if conflicting_sides else "DOCUMENTARY_MATCH")
                self.assertEqual(report.equivalent, not conflicting_sides)
                self.assertEqual(report.limitations, tuple(
                    f"{side}_STATUS_CHECK_CONFLICT" for side in conflicting_sides
                ))

    def test_unknown_checks_cannot_support_a_validated_observation(self):
        unknown = {"outcome": "UNKNOWN", "observed_value": None, "reason_codes": ["EVIDENCE_MISSING"]}
        for status, expected, limitations in (
            ("VALIDATED", "INDETERMINATE", ("SELECTIVE_STATUS_CHECK_CONFLICT", "FULL_STATUS_CHECK_CONFLICT")),
            ("BLOCKED", "INDETERMINATE", ("SELECTIVE_STATUS_CHECK_CONFLICT", "FULL_STATUS_CHECK_CONFLICT")),
            ("REVIEW_REQUIRED", "DOCUMENTARY_MATCH", ()),
        ):
            with self.subTest(status=status):
                report = compare_pack_decisions(
                    replace(with_observed_check(self.left, self.left.checks[0] | unknown), status=status), self.left_contract,
                    replace(with_observed_check(self.right, self.right.checks[0] | unknown), status=status), self.right_contract,
                    oracle_sha256=self.oracle, target=self.target,
                    selective_ref=self.references[0], full_ref=self.references[1],
                )
                self.assertTrue(report.observations_match)
                self.assertEqual(report.status, expected)
                self.assertEqual(report.equivalent, not limitations)
                self.assertEqual(report.limitations, limitations)

    def test_all_passing_checks_need_complete_evidence_to_contradict_the_status(self):
        for status in ("REVIEW_REQUIRED", "BLOCKED"):
            for coverage_complete in (True, False):
                with self.subTest(status=status, coverage_complete=coverage_complete):
                    left = replace(self.left, status=status)
                    right = replace(self.right, status=status)
                    if not coverage_complete:
                        left = replace(left, coverage=replace(left.coverage, limitations=("MISSING_DEPENDENCY",)))
                        right = replace(right, coverage=replace(right.coverage, limitations=("MISSING_DEPENDENCY",)))
                    report = compare_pack_decisions(
                        left, self.left_contract, right, self.right_contract,
                        oracle_sha256=self.oracle, target=self.target,
                        selective_ref=self.references[0], full_ref=self.references[1],
                    )
                    reason = "STATUS_CHECK_CONFLICT" if coverage_complete else "COVERAGE_UNPROVEN"
                    self.assertEqual(report.limitations, (f"SELECTIVE_{reason}", f"FULL_{reason}"))
                    self.assertEqual(report.status, "INDETERMINATE")
                    self.assertTrue(report.observations_match)
                    self.assertFalse(report.equivalent)
                    self.assertEqual(report.differences, ())

    def test_complete_observations_can_differ_in_an_actual_check(self):
        altered = self.right.checks[0] | {"outcome": "FAIL"}
        report = self.compare(replace(with_observed_check(self.right, altered), status="BLOCKED"))
        self.assertEqual(report.status, "DIFFERENT")
        self.assertFalse(report.observations_match)
        self.assertEqual({item.field for item in report.differences}, {"status", "checks"})
