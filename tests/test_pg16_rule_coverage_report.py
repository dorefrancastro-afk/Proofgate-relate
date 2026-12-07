"""Exercise the private PG-16 projector with documentary DTOs in memory."""

from dataclasses import asdict, replace
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgate.api_protocol import TrustedContext
from proofgate.api_v2_revalidation_reference import project_v2_revalidation_reference
from proofgate.commands import CommandRejected
from proofgate.demo_v2 import prepare_document_scenario
from proofgate.demo_v2_publication import _reference_action, _report_document_publication
from proofgate_evaluation.declarative import ApprovalTarget, DeclarativeCheck, PlanEvaluation
from proofgate_evaluation.pack_decisions import pack_check_ids
from proofgate_evaluation.pack_preparation import PreparedPackEvaluation
from proofgate_evaluation.pack_rule_coverage import RuleCoverageDigest, VerifyRuleCoverage
from proofgate_evaluation.pack_witness import OriginalCheckAnchor
from proofgate_evaluation.rules import RuleCheck
from proofgate_graph.history import Ref
from proofgate_graph.validation import utc_time
from proofgate_impact.pack_impact import PackImpactReport, PackImpactRequest
from proofgate_impact.publication_record import (
    PublicationCensusRow, prepare_publication_record, publication_universe_digest,
)
from proofgate_proposals.operations import _identity
from proofgate_proposals.pack_actions import PackAction, _action_identity
from proofgate_proposals.pack_payload import canonicalize_pack_payload
from proofgate_provenance.pack_contract import CoverageLimitation, EvidenceCut, PackCoveragePlan, PlannedCheck
from proofgate_provenance.routes import RouteEdge
from proofgate_revalidation.pack_coverage_comparison import _compare_rule_coverage
from proofgate_revalidation.pack_original_verify import (
    PriorSelectorChainReview, PriorSelectorRuleBinding, PriorVerifyObservation,
)
from proofgate_revalidation.pack_planning import RulePlanStep, RuleRevalidationPlan
from proofgate_revalidation.pack_semantics import VersionWitness
from proofgate_revalidation.pack_shadow import (
    PackRevalidationShadow, ReferenceEvaluation, prepare_pack_revalidation_shadow,
)
from proofgate_resolution.work_unit import WorkCut

from test_pg13_pack_planning import LATER, compiled


def digest(text):
    return sha256(text.encode()).hexdigest()


class DocumentaryRuleCoverageTests(unittest.TestCase):
    def setUp(self):
        self.scenario = scenario = prepare_document_scenario()
        self.pack = scenario.pack
        plan = compiled(self.pack)
        self.original_cut = EvidenceCut(plan.workspace_id, plan.session_id, plan.scope_id, plan.effective_at, 1)
        self.cut = replace(self.original_cut, effective_at=LATER, knowledge_cutoff_sequence=2)
        plan = replace(plan, effective_at=LATER, knowledge_cutoff_sequence=2)
        draft = scenario.proposal()
        payload = canonicalize_pack_payload(self.pack, action_type=draft.action_type,
                                            scope_id=draft.scope_id, payload=draft.payload)
        workspace, session = plan.workspace_id, plan.session_id
        revision, action_id = _action_identity(workspace, session, "fixture-report", 1, payload)
        action = PackAction(**asdict(payload), workspace_id=workspace, session_id=session, action_id=action_id,
                            logical_proposal_id="fixture-report", revision_id=revision, action_revision=1,
                            state="PROPOSED", previous_action_id=None)
        target = ApprovalTarget(action_id, revision, 1, action.payload_hash)
        root, selected = Ref("Action", action_id), Ref("ActionRevision", revision)
        change = "fixture-document-publication"
        self.request = PackImpactRequest(change, plan.scope_id, action.pack_id, WorkCut(utc_time(LATER), 2),
                                         change_kind="SOURCE_PUBLICATION")
        self.context = TrustedContext(workspace, session, "fixture-projection",
                                      frozenset({plan.scope_id}), "ASSESS_IMPACT")
        decision_id = _identity("pack-revalidation-shadow", workspace, session, change, action_id,
                                revision, plan.effective_at, 2)
        self.check_ids = pack_check_ids(plan, decision_id)
        rules = tuple(PlannedCheck(rule.rule_id, rule.version, rule.rule_sha256,
                                  Ref("CheckResult", self.check_ids[rule.rule_id, rule.version]),
                                  Ref("RuleVersion", f"{plan.pack_id}:{rule.rule_id}@{rule.version}"))
                      for rule in plan.rules)
        decision = Ref("Decision", decision_id)
        routes = [RouteEdge(root, "EXECUTES", selected), RouteEdge(root, "VERIFIED_BY", decision)]
        for row in rules:
            routes.extend((RouteEdge(decision, "DEPENDS_ON", row.check),
                           RouteEdge(row.check, "DEPENDS_ON", row.rule),
                           RouteEdge(row.check, "DEPENDS_ON", selected)))
        expected = PackCoveragePlan(
            root, selected, decision, self.cut, 1, action.payload_hash,
            plan.pack_id, plan.pack_version, plan.pack_digest, plan.scope_revision,
            tuple(sorted(routes)), rules,
        )
        history = VerifyRuleCoverage(self.original_cut, tuple(
            RuleCoverageDigest(rule.rule_id, rule.rule_version, digest("original-" + rule.rule_id), digest(rule.rule_id))
            for rule in rules
        ))
        current = VerifyRuleCoverage(self.cut, tuple(
            RuleCoverageDigest(rule.rule_id, rule.rule_version, rule.check.id, digest(rule.rule_id)) for rule in rules
        ))
        prior = PriorVerifyObservation(
            "MATCHED_INCOMPLETE", digest("original verify")[:32],
            WorkCut(utc_time(self.original_cut.effective_at), 1), tuple(row.check_id for row in history.rules),
            history, target=target,
        )
        schedule = RuleRevalidationPlan(
            "PREPARED", tuple(RulePlanStep((row.rule_id, row.rule_version), "RECOMPUTE") for row in rules),
            cut=self.cut, target=target, pack_digest=plan.pack_digest, scope_revision=plan.scope_revision,
        )
        checked = tuple(DeclarativeCheck(rule.rule_id, rule.version, rule.rule_sha256,
                                        RuleCheck("FAIL", reason_codes=("FIXTURE_DIAGNOSTIC",)))
                        for rule in plan.rules)
        prepared = PreparedPackEvaluation(action, plan, WorkCut(utc_time(LATER), 2), None, (), (),
                                          PlanEvaluation("FAIL", checked))
        self.item = ReferenceEvaluation(
            prepared, expected, prior, schedule, _compare_rule_coverage(expected, history, current),
            current_rule_coverage=current,
        )

    def project(self, item=None):
        return _reference_action(item or self.item, self.pack, self.cut)["checks"][0]

    def test_keeps_separate_observation_and_expectation_at_their_exact_cuts(self):
        check = self.project()
        coverage = check["rule_coverage"]
        self.assertEqual((check["outcome"], check["schedule"], coverage["status"]), ("FAIL", "RECOMPUTE", "STABLE"))
        historical, current = coverage["historical"], coverage["expected_current"]
        self.assertEqual(historical["decision_id"], self.item.prior_verify.decision_id)
        self.assertEqual(historical["check_id"], self.item.prior_verify.check_ids[0])
        self.assertEqual((historical["rule_version"], current["rule_version"]), (check["rule_version"],) * 2)
        self.assertEqual(historical["coverage_sha256"], current["coverage_sha256"])
        self.assertEqual(historical["cut"], {"effective_at": self.original_cut.effective_at,
                                             "knowledge_cutoff_sequence": "1"})
        self.assertEqual(current["cut"], {"effective_at": self.cut.effective_at, "knowledge_cutoff_sequence": "2"})
        self.assertEqual(coverage["reasons"], [])

    def test_withholds_incoherent_sides_and_explains_absence(self):
        item = self.item
        expected = item.current_rule_coverage
        prior = item.prior_verify
        historical = prior.rule_coverage
        for wrong in (None, replace(expected, cut=self.original_cut),
                      replace(expected, rules=(replace(expected.rules[0], check_id=digest("another check")),
                                               *expected.rules[1:])),
                      replace(expected, rules=(*expected.rules, expected.rules[0]))):
            with self.subTest(expected=wrong):
                coverage = self.project(replace(item, current_rule_coverage=wrong))["rule_coverage"]
                self.assertEqual(coverage["status"], "INCOMPLETE")
                self.assertEqual(coverage["reasons"], ["CURRENT_PLAN_COVERAGE_UNPROVEN"])
                self.assertIsNone(coverage["expected_current"])
                self.assertIsNotNone(coverage["historical"])
        for wrong in (None, replace(historical, cut=self.cut),
                      replace(historical, cut=replace(self.original_cut, scope_id="OTHER"))):
            with self.subTest(historical=wrong):
                coverage = self.project(replace(item, prior_verify=replace(prior, rule_coverage=wrong)))["rule_coverage"]
                self.assertEqual(coverage["status"], "INCOMPLETE")
                self.assertEqual(coverage["reasons"], ["HISTORICAL_COVERAGE_UNPROVEN"])
                self.assertIsNone(coverage["historical"])
                self.assertIsNotNone(coverage["expected_current"])

    def test_check_for_other_rule_bytes_is_not_projectable(self):
        item = self.item
        fresh = item.prepared.evaluation
        first, *remaining = fresh.checks
        changed = replace(fresh, checks=(replace(first, rule_sha256=digest("unrelated bytes")), *remaining))
        with self.assertRaisesRegex(ValueError, "Unexpected rule disposition"):
            self.project(replace(item, prepared=replace(item.prepared, evaluation=changed)))

    def test_summary_cannot_override_coverage_witnesses(self):
        item = self.item
        claimed = replace(item.coverage_comparison[0], status="CHANGED")
        coverage = self.project(replace(item, coverage_comparison=(claimed, *item.coverage_comparison[1:])))["rule_coverage"]
        self.assertEqual(coverage["status"], "INCOMPLETE")
        self.assertEqual(coverage["reasons"], ["RULE_COVERAGE_COMPARISON_UNBOUND"])

        expected = item.current_rule_coverage
        changed = replace(expected, rules=(replace(expected.rules[0], coverage_sha256=digest("new")),
                                           *expected.rules[1:]))
        matching = _compare_rule_coverage(item.expected_coverage, item.prior_verify.rule_coverage, changed)
        coverage = self.project(replace(item, coverage_comparison=matching, current_rule_coverage=changed))["rule_coverage"]
        self.assertEqual(coverage["status"], "CHANGED")
        self.assertNotEqual(coverage["historical"]["coverage_sha256"], coverage["expected_current"]["coverage_sha256"])

    def test_private_wire_does_not_serialize_unexpected_or_contradictory_coverage(self):
        key = self.item.rule_schedule.steps[0].rule
        valid = self.project()["rule_coverage"]
        changed = valid["expected_current"] | {"coverage_sha256": digest("different")}
        for invalid in (
            valid | {"expected_current": changed},
            valid | {"historical": None},
            valid | {"historical": valid["historical"] | {"unrecognized": "fixture"}},
            valid | {"expected_current": valid["expected_current"] | {"cut": {
                **valid["expected_current"]["cut"], "knowledge_cutoff_sequence": str(2**63),
            }}},
        ):
            with self.subTest(invalid=invalid), patch(
                "proofgate.demo_v2_publication._project_rule_coverages", return_value={key: invalid},
            ), self.assertRaises(ValueError):
                self.project()

    def reference_report_input(self):
        action = self.item.prepared.action
        review = self.scenario.review(2)
        change = self.request.change_id
        census = (PublicationCensusRow(action.action_id, action.revision_id, action.action_revision,
                                       action.payload_hash, action.state, None),)
        impact = PackImpactReport(
            change, action.workspace_id, action.session_id, (action.scope_id,),
            effective_at=self.cut.effective_at, cutoff=self.cut.knowledge_cutoff_sequence,
            action_count=1, uncertain_ids=(action.action_id,), publication_census=census,
            publication_provenance_sha256=digest("inert publication header"),
            limitations=("SOURCE_PUBLICATION_INVERSE_UNPROVEN", "SOURCE_PUBLICATION_INDEPENDENCE_UNPROVEN"),
            pack_id=action.pack_id, source_version_id=review.source_version_id,
            publication_digest=review.content_hash, authority_ids=("fixture-publication-authority",),
            publication_target_path=(
                RouteEdge(Ref("ChangeEvent", change), "TARGETS", Ref("SourceVersion", review.source_version_id)),
            ),
        )
        impact = replace(impact, universe_digest=publication_universe_digest(impact, census))
        shadow = PackRevalidationShadow(
            impact, "FULL_FALLBACK_REFERENCE_PREPARED", reference=(self.item,),
            publication_record_sha256=prepare_publication_record(impact).sha256,
            fallback_review_ids=(action.action_id,), recomputed_check_ids=tuple(self.check_ids.values()),
        )
        receipt = {
            "observed": {"event_id": change, "event_type": "PUBLISH_SOURCE", "effective_at": impact.effective_at,
                         "recorded_sequence": impact.cutoff},
            "requested": {"source_id": review.source_id, "source_version_id": review.source_version_id,
                          "source_sha256": review.content_hash, "origin": review.origin},
        }
        return shadow, receipt

    def test_unhandled_selector_allows_only_a_full_same_cut_reference(self):
        shadow, receipt = self.reference_report_input()
        unsupported = "PUBLICATION_DOCUMENTARY_SELECTOR_UNSUPPORTED"
        impact = replace(shadow.impact, limitations=(*shadow.impact.limitations, unsupported))
        for observed, grant, expected in (
            (impact, True, "FULL_FALLBACK_REFERENCE_PREPARED"),
            (replace(impact, limitations=(*shadow.impact.limitations, "PUBLICATION_PRIOR_VERIFY_INCOMPLETE")),
             True, "FULL_FALLBACK_REFERENCE_PREPARED"),
            (replace(impact, limitations=(*impact.limitations, "V2_HISTORICAL_COVERAGE_INCOMPLETE")),
             True, "REVIEW_REQUIRED"),
            (impact, False, "REVIEW_REQUIRED"),
            (replace(impact, publication_census=None), True, "REVIEW_REQUIRED"),
            (replace(impact, limitations=(*impact.limitations, "ACTION_SCAN_TRUNCATED")), True, "REVIEW_REQUIRED"),
            (replace(impact, limitations=(*impact.limitations, "STALE_UNIVERSE_WATERMARK")), True, "REVIEW_REQUIRED"),
            (replace(impact, limitations=(*impact.limitations, "PUBLICATION_SELECTOR_CUT_MISMATCH")),
             True, "REVIEW_REQUIRED"),
            (replace(impact, limitations=(*impact.limitations, unsupported)), True, "REVIEW_REQUIRED"),
            (replace(impact, limitations=(unsupported,)), True, "REVIEW_REQUIRED"),
        ):
            with (
                self.subTest(limits=observed.limitations, census=observed.publication_census is not None,
                             grant=grant),
                patch("proofgate_revalidation.pack_shadow.assess_pack_impact", return_value=observed),
                patch("proofgate_revalidation.pack_shadow.VersionedCatalog"),
                patch("proofgate_revalidation.pack_shadow._SnapshotEvidenceReader") as reader,
                patch("proofgate_revalidation.pack_shadow._grant") as require_verify,
                patch("proofgate_revalidation.pack_shadow._native_grant_digests", return_value=()),
                patch("proofgate_revalidation.pack_shadow._reference",
                      return_value=(self.item, shadow.recomputed_check_ids)) as evaluate,
            ):
                context, request = self.context, self.request
                cut = request.expected_cut
                reader.return_value.cutoff.return_value = cut.recorded_sequence
                if not grant:
                    require_verify.side_effect = CommandRejected("VERIFY_AUTHORITY_MISSING")
                else:
                    require_verify.return_value = ("fixture-grant",)
                store = SimpleNamespace(_session_id=context.session_id)
                catalog = SimpleNamespace(_store=store)
                result = prepare_pack_revalidation_shadow(
                    catalog, request, context, anchors=(), clock=lambda: cut.effective_at,
                    verify_sources={(context.principal_id, request.scope_id): "fixture-issuer"},
                )
                self.assertEqual(result.mode, expected)
                self.assertEqual((result.impact.coverage_status, result.impact.independent_ids,
                                  result.reused_check_ids), ("INCOMPLETE", (), ()))
                if expected == "REVIEW_REQUIRED":
                    evaluate.assert_not_called()
                    self.assertEqual(result.reference, ())
                    if not grant:
                        require_verify.assert_called_once()
                        self.assertEqual(result.limitations, ("VERIFY_AUTHORITY_MISSING",))
                    else:
                        require_verify.assert_not_called()
                    continue
                require_verify.assert_called_once()
                self.assertEqual(require_verify.call_args.args[3:7],
                                 ("VERIFY", request.scope_id, cut.effective_at, cut.recorded_sequence))
                evaluate.assert_called_once()
                self.assertEqual(result.fallback_review_ids, observed.uncertain_ids)
                self.assertLessEqual(set(observed.limitations), set(result.limitations))
                self.assertEqual(result.publication_record_sha256, prepare_publication_record(observed).sha256)
                summary = project_v2_revalidation_reference(result, request, context)
                self.assertEqual(summary.reference_action_count, 1)
                self.assertEqual(summary.impact_coverage, "INCOMPLETE")
                report = _report_document_publication(self.scenario, receipt, result, request, context)
                self.assertEqual(report["status"], "REFERENCE_OBSERVED")
                self.assertEqual(report["reference"]["impact_coverage"], "INCOMPLETE")

    def test_private_summary_correlates_the_exact_reference_check_ids(self):
        shadow, _ = self.reference_report_input()
        prepared, checks = self.item.prepared, shadow.recomputed_check_ids
        plan = prepared.plan
        request, context = self.request, self.context
        summary = project_v2_revalidation_reference(shadow, request, context)
        self.assertEqual(summary.reference_check_count, len(checks))
        self.assertEqual(summary.impact_coverage, "INCOMPLETE")
        for invalid in ((digest("different check"), *checks[1:]), checks[::-1],
                        (checks[0], *checks[:-1])):
            with self.subTest(recomputed=invalid):
                self.assertIsNone(project_v2_revalidation_reference(
                    replace(shadow, recomputed_check_ids=invalid), request, context,
                ))
        incompatible = replace(prepared, plan=replace(plan, knowledge_cutoff_sequence=1))
        mismatched = replace(shadow, reference=(replace(self.item, prepared=incompatible),))
        self.assertIsNone(project_v2_revalidation_reference(mismatched, request, context))

        non_integer_cut = replace(prepared.cut, recorded_sequence=2.0)
        mistyped = replace(shadow, reference=(replace(self.item, prepared=replace(prepared, cut=non_integer_cut)),))
        self.assertIsNone(project_v2_revalidation_reference(mistyped, request, context))
        self.assertIsNone(project_v2_revalidation_reference(
            shadow, replace(request, expected_cut=non_integer_cut), context,
        ))

    def test_private_reference_separates_observed_predicates_from_check_rows(self):
        shadow, receipt = self.reference_report_input()
        item, = shadow.reference
        for calls, expected in ((None, None), (0, 0), (1, 1), (True, None),
                                (-1, None), (len(item.prepared.evaluation.checks) + 1, None)):
            with self.subTest(calls=calls):
                measured = replace(item, prepared=replace(item.prepared, predicate_calls=calls))
                observation = replace(shadow, reference=(measured,))
                self.assertEqual(observation.predicate_calls, expected)
                summary = project_v2_revalidation_reference(observation, self.request, self.context)
                self.assertEqual(summary.reference_predicate_calls, expected)
                self.assertEqual(summary.reference_check_count, len(shadow.recomputed_check_ids))
                report = _report_document_publication(self.scenario, receipt, observation, self.request, self.context)
                self.assertEqual(report["reference"], summary.model_dump())

    def test_private_reference_excludes_abstention_stale_cut_and_reuse_from_measurement(self):
        shadow, _ = self.reference_report_input()
        item, = shadow.reference
        measured = replace(item, prepared=replace(item.prepared, predicate_calls=1))
        shadow = replace(shadow, reference=(measured,))
        review = replace(shadow, mode="REVIEW_REQUIRED", reference=(), fallback_review_ids=(),
                         recomputed_check_ids=())
        summary = project_v2_revalidation_reference(review, self.request, self.context)
        self.assertIsNone(review.predicate_calls)
        self.assertIsNone(summary.reference_predicate_calls)
        reused = replace(shadow, reused_check_ids=shadow.recomputed_check_ids[:1])
        self.assertIsNone(reused.predicate_calls)
        self.assertIsNone(project_v2_revalidation_reference(reused, self.request, self.context))
        old_cut = replace(self.request.expected_cut, recorded_sequence=1)
        self.assertIsNone(project_v2_revalidation_reference(
            shadow, replace(self.request, expected_cut=old_cut), self.context,
        ))
        incomplete = replace(measured, expected_coverage=replace(
            measured.expected_coverage, limitations=(CoverageLimitation("FIXTURE_EVIDENCE_MISSING"),),
        ))
        observed = replace(shadow, reference=(incomplete,), mode="FULL_FALLBACK_REFERENCE_INCOMPLETE")
        summary = project_v2_revalidation_reference(observed, self.request, self.context)
        self.assertEqual(summary.reference_predicate_calls, 1)
        self.assertEqual(summary.impact_coverage, "INCOMPLETE")

    def test_publication_report_withholds_unbound_expected_coverage(self):
        shadow, receipt = self.reference_report_input()
        item = self.item
        contract = item.expected_coverage
        planned = contract.checks
        foreign_check = Ref("CheckResult", digest("different reference check"))
        for name, invalid in (
            ("missing", None),
            ("decision", replace(contract, decision=Ref("Decision", digest("other reference")[:32]))),
            ("check", replace(contract, checks=(replace(planned[0], check=foreign_check), *planned[1:]))),
            ("missing_check", replace(contract, checks=planned[1:])),
            ("duplicate_check", replace(contract, checks=(planned[0], *planned))),
            ("duplicate_ref", replace(contract, checks=(
                planned[0], replace(planned[1], check=planned[0].check), *planned[2:],
            ))),
            ("sequence_type", replace(contract, cut=replace(self.cut, knowledge_cutoff_sequence=2.0))),
            ("cut", replace(contract, cut=self.original_cut)),
        ):
            with self.subTest(binding=name):
                current = item.current_rule_coverage
                if name == "check":
                    # Make the other projections agree with the foreign plan.
                    # The recomputed IDs from the same call are still untouched.
                    current = replace(current, rules=(replace(current.rules[0], check_id=foreign_check.id),
                                                      *current.rules[1:]))
                observations = replace(item, expected_coverage=invalid, current_rule_coverage=current)
                if name == "check":
                    observations = replace(observations, coverage_comparison=_compare_rule_coverage(
                        invalid, item.prior_verify.rule_coverage, current,
                    ))
                report = _report_document_publication(
                    self.scenario, receipt, replace(shadow, reference=(observations,)), self.request, self.context,
                )
                self.assertEqual(report["status"], "REVIEW_REQUIRED")
                self.assertIsNone(report["reference"])
                self.assertEqual(report["actions"], [])
                self.assertEqual(report["abstentions"], ["PG16_PUBLICATION_REFERENCE_UNBOUND"])

    def test_publication_report_keeps_bound_complete_and_incomplete_plans_distinct(self):
        shadow, receipt = self.reference_report_input()
        item = self.item
        incomplete = replace(item, expected_coverage=replace(
            item.expected_coverage, limitations=(CoverageLimitation("EVIDENCE_MISSING"),),
        ))
        for mode, candidate, expected in (
            ("FULL_FALLBACK_REFERENCE_PREPARED", item, "COMPLETE"),
            ("FULL_FALLBACK_REFERENCE_INCOMPLETE", incomplete, "INCOMPLETE"),
        ):
            with self.subTest(mode=mode):
                report = _report_document_publication(
                    self.scenario, receipt, replace(shadow, mode=mode, reference=(candidate,)),
                    self.request, self.context,
                )
                self.assertEqual(report["status"], "REFERENCE_OBSERVED")
                self.assertEqual(report["reference"]["status"], mode)
                self.assertEqual(report["reference"]["impact_coverage"], "INCOMPLETE")
                (action,) = report["actions"]
                self.assertEqual(action["expected_coverage"], expected)
                coverage = action["checks"][0]["rule_coverage"]
                if expected == "COMPLETE":
                    self.assertEqual(coverage["status"], "STABLE")
                    self.assertEqual(coverage["expected_current"]["cut"]["knowledge_cutoff_sequence"], "2")
                else:
                    self.assertEqual(coverage["status"], "INCOMPLETE")
                    self.assertIsNone(coverage["expected_current"])
                    self.assertIn("CURRENT_PLAN_COVERAGE_UNPROVEN", coverage["reasons"])

    def test_missing_selector_diagnostic_is_not_presented_as_observed(self):
        check = self.project()
        self.assertEqual(check["historical_selector_chains"],
                         {"status": "INCOMPLETE", "original_verify": None, "chains": []})
        self.assertEqual((check["outcome"], check["schedule"]), ("FAIL", "RECOMPUTE"))

    def selector_chain_prior(self):
        prior = self.item.prior_verify
        rule = self.item.prepared.plan.rules[0]
        historical = prior.rule_coverage.rules[0]
        anchor = OriginalCheckAnchor(
            self.original_cut, Ref("Decision", prior.decision_id),
            Ref("CheckResult", historical.check_id), digest("original check row"),
        )
        binding = PriorSelectorRuleBinding(
            anchor, rule.rule_id, rule.version, rule.rule_sha256,
            historical.coverage_sha256, self.item.prepared.plan.pack_digest,
        )
        chain = PriorSelectorChainReview(
            "document_review", "RECHECK_DUE", self.cut.effective_at, tuple(
                VersionWitness(Ref("SourceVersion", name), digest(name))
                for name in ("fixture-child-private", "fixture-parent-private")
            ), None, (binding,),
        )
        return replace(prior, temporal_status="MATCHED", selector_chain_status="MATCHED", selector_chains=(chain,))

    def test_selector_chain_is_attached_to_the_original_rule_and_cut_only(self):
        prior = self.selector_chain_prior()
        report = _reference_action(replace(self.item, prior_verify=prior), self.pack, self.cut)
        check, other_rule = report["checks"]
        observed = check["historical_selector_chains"]
        self.assertEqual((check["outcome"], check["schedule"]), ("FAIL", "RECOMPUTE"))
        self.assertEqual(observed, {
            "status": "OBSERVED",
            "original_verify": {
                "decision_id": prior.decision_id, "check_id": prior.check_ids[0],
                "rule_sha256": self.item.prepared.plan.rules[0].rule_sha256,
                "cut": {"effective_at": self.original_cut.effective_at, "knowledge_cutoff_sequence": "1"},
            },
            "chains": [{"evidence_type": "document_review", "status": "RECHECK_DUE",
                        "recheck_at_exclusive": self.cut.effective_at, "source_count": 2}],
        })
        self.assertEqual(other_rule["historical_selector_chains"]["status"], "INCOMPLETE")
        for source in prior.selector_chains[0].sources:
            self.assertNotIn(source.reference.id, repr(observed))
            self.assertNotIn(source.sha256, repr(observed))

    def test_indeterminate_or_discordant_selector_chain_discloses_no_anchor(self):
        prior = self.selector_chain_prior()
        (chain,) = prior.selector_chains
        (binding,) = chain.rule_bindings
        anchor = binding.anchor
        wrong_bindings = (
            replace(binding, anchor=replace(anchor, cut=replace(anchor.cut, scope_id="OTHER"))),
            replace(binding, anchor=replace(anchor, decision=Ref("Decision", digest("other")[:32]))),
            replace(binding, anchor=replace(anchor, check=Ref("CheckResult", prior.check_ids[1]))),
            replace(binding, pack_digest=digest("other pack")),
            replace(binding, coverage_sha256=digest("other coverage")),
            replace(binding, rule_sha256=digest("other rule")),
        )
        candidates = [
            replace(prior, selector_chains=(replace(chain, rule_bindings=(wrong,)),))
            for wrong in wrong_bindings
        ]
        candidates.extend(replace(prior, selector_chains=(wrong,)) for wrong in (
            replace(chain, status="INCOMPLETE", recheck_at=None, reason="SELECTOR_CHAIN_UNPROVEN", sources=()),
            replace(chain, status="BEFORE_OBSERVED_BOUND"),
            replace(chain, recheck_at=self.original_cut.effective_at),
            replace(chain, sources=(chain.sources[0], chain.sources[0])),
            replace(chain, rule_bindings=(binding, binding)),
        ))
        candidates.extend((replace(prior, selector_chains=(chain, chain)),
                           replace(prior, selector_chain_status="UNPROVEN"),
                           replace(prior, target=replace(prior.target, revision_id="other-revision"))))
        for candidate in candidates:
            with self.subTest(candidate=candidate.selector_chains):
                row = self.project(replace(self.item, prior_verify=candidate))
                self.assertEqual(row["historical_selector_chains"],
                                 {"status": "INCOMPLETE", "original_verify": None, "chains": []})
                self.assertEqual((row["outcome"], row["schedule"]), ("FAIL", "RECOMPUTE"))
