"""Fictional document cases exercising the private PG-23 aggregation contract."""

from dataclasses import asdict, replace
import unittest

from proofgate_benchmark import v2_study_plan as study
from proofgate_benchmark.v2_study import StudyTrial


CANDIDATE = "a" * 40
TREE = "b" * 40
ORACLE = "c" * 64
TARGETS = frozenset({"affected", "missing-evidence"})
VARIANTS = {
    "document-a": ("1" * 64, "a-affected", "a-evidence", "a-other"),
    "document-b": ("2" * 64, "b-affected", "b-evidence", "b-other"),
}


class StudyCohortSummaryTests(unittest.TestCase):
    def setUp(self):
        self.slots = (
            study.StudyRoleSlot("integrator", "manual", "document-a"),
            study.StudyRoleSlot("devops-security", "proofgate", "document-a"),
            study.StudyRoleSlot("process-owner", "manual", "document-b"),
        )
        self.plan = study.StudyCohortPlan(
            CANDIDATE, TREE, "d" * 64, "e" * 64, ORACLE,
            study.StudyPlanCut("2026-11-22T12:00:01Z", 14), 1000,
            tuple(study.StudyCasePlan(case, values[0], TARGETS) for case, values in VARIANTS.items()), self.slots,
        )
        self.projections = tuple(
            study.StudyOracleProjection(ORACLE, case, fixture,
                                        ((affected, "affected"), (evidence, "missing-evidence")),
                                        frozenset({affected, evidence, other}))
            for case, (fixture, affected, evidence, other) in VARIANTS.items()
        )

    def trial(self, slot, arm, position, case):
        fixture, affected, evidence, _ = VARIANTS[case]
        references = frozenset({affected, evidence})
        return StudyTrial(
            f"participant-{slot:012x}", self.slots[slot].role, "f" * 64, arm, position, ORACLE,
            references, references, 400 if arm == "manual" else 250, 4, 1, 2, False, False, case, fixture,
        )

    def pair(self, slot):
        item = self.slots[slot]
        (other_arm,) = {"manual", "proofgate"} - {item.first_arm}
        (other_case,) = VARIANTS.keys() - {item.first_case_id}
        return study.StudyPairTrials(slot, self.trial(slot, item.first_arm, 1, item.first_case_id),
                                      self.trial(slot, other_arm, 2, other_case),
                                      capture_sha256=f"{slot + 1:064x}")

    def summarize(self, *pairs, plan=None, projections=None, candidate=CANDIDATE, observations=()):
        return study.summarize_paired_cohort(
            plan or self.plan, pairs, expected_candidate_sha=candidate, expected_candidate_tree=TREE,
            expected_oracle_sha256=ORACLE, projections=self.projections if projections is None else projections,
            qualitative_observations=observations,
        )

    def note_reference(self, slot, arm, case, notes):
        return study.StudyQualitativeObservation(
            slot, arm, case, CANDIDATE, TREE, self.plan.lock_sha256, self.plan.protocol_sha256,
            ORACLE, VARIANTS[case][0], self.plan.cut, f"{slot + 1:064x}", notes,
        )

    def test_missing_qualitative_notes_are_not_recorded(self):
        result = self.summarize(self.pair(0))
        self.assertEqual([(item.arm, item.status, item.notes) for item in result.qualitative.trials],
                         [("manual", "NOT_RECORDED", None), ("proofgate", "NOT_RECORDED", None)])
        self.assertEqual(result.qualitative.limitations, ())

    def test_note_references_follow_case_and_arm_in_counterbalanced_pairs(self):
        # These digests are inert contract fixtures, with no underlying notes.
        manual = study.StudyQualitativeNotes(comprehension_sha256="3" * 64,
                                            comparator_current_process_sha256="4" * 64)
        proofgate = study.StudyQualitativeNotes(feedback_sha256="5" * 64, limitations_sha256="6" * 64)
        observations = (self.note_reference(1, "proofgate", "document-a", proofgate),
                        self.note_reference(1, "manual", "document-b", manual))
        baseline = self.summarize(self.pair(1))
        result = self.summarize(self.pair(1), observations=observations)
        self.assertEqual(result.qualitative.trials, (
            study.StudyQualitativeTrial(1, "manual", "document-b", "REFERENCED", manual),
            study.StudyQualitativeTrial(1, "proofgate", "document-a", "REFERENCED", proofgate),
        ))
        self.assertEqual(replace(result, qualitative=baseline.qualitative), baseline)
        self.assertNotIn("participant-", repr(asdict(result.qualitative)))
        self.assertNotIn("consent", repr(asdict(result.qualitative)))

    def test_note_refs_require_the_same_pair_capture_without_exposing_its_digest(self):
        pair = self.pair(0)
        note = self.note_reference(0, "manual", "document-a",
                                   study.StudyQualitativeNotes(feedback_sha256="8" * 64))
        for capture in ("6" * 64, None, "inert-label-not-a-capture"):
            with self.subTest(capture=capture):
                changed = replace(pair, capture_sha256=capture)
                result = self.summarize(changed, observations=(note,))
                row = result.qualitative.trials[0]
                self.assertEqual((row.status, row.reason, row.notes),
                                 ("UNPROVEN", "NOTE_CAPTURE_UNPROVEN", None))
                self.assertEqual(result.manual.precision.value, 1)
        matched = self.summarize(pair, observations=(note,))
        self.assertEqual(matched.qualitative.trials[0].status, "REFERENCED")
        self.assertNotIn(pair.capture_sha256, repr(asdict(matched)))

    def test_missing_note_refs_stay_missing_even_with_matching_binding(self):
        empty = self.note_reference(0, "manual", "document-a", study.StudyQualitativeNotes())
        result = self.summarize(self.pair(0), observations=(empty,))
        self.assertEqual(result.qualitative.trials[0],
                         study.StudyQualitativeTrial(0, "manual", "document-a", "NOT_RECORDED"))

    def test_discordant_or_missing_pins_withhold_all_refs(self):
        note = self.note_reference(0, "manual", "document-a",
                                   study.StudyQualitativeNotes(feedback_sha256="8" * 64))
        for overrides in (
            {"case_id": "document-b"}, {"arm": "proofgate"}, {"candidate_sha": "0" * 40},
            {"candidate_tree": "0" * 40}, {"lock_sha256": "0" * 64}, {"protocol_sha256": None},
            {"oracle_sha256": "0" * 64}, {"fixture_sha256": "0" * 64},
            {"cut": replace(self.plan.cut, knowledge_cutoff_sequence=14.0)},
            {"cut": replace(self.plan.cut, effective_at="2026-11-22T12:00:02Z")}, {"cut": None},
        ):
            with self.subTest(overrides=overrides):
                result = self.summarize(self.pair(0), observations=(replace(note, **overrides),))
                rejected = next(item for item in result.qualitative.trials if item.arm == overrides.get("arm", "manual"))
                self.assertEqual((rejected.status, rejected.reason, rejected.notes),
                                 ("UNPROVEN", "NOTE_BINDING_MISMATCH", None))
                self.assertEqual(result.manual.precision.value, 1)

    def test_duplicate_or_malformed_notes_never_disclose_refs_or_input_text(self):
        notes = study.StudyQualitativeNotes(feedback_sha256="9" * 64)
        row = self.note_reference(0, "manual", "document-a", notes)
        duplicate = (row, replace(row, notes=replace(notes, feedback_sha256="a" * 64)))
        malformed = (replace(row, notes=replace(notes, comprehension_sha256="inert-label-not-a-digest")),)
        for items, reason in [(duplicate, "DUPLICATE_NOTES"), (malformed, "INVALID_NOTE_REFERENCES")]:
            with self.subTest(reason=reason):
                result = self.summarize(self.pair(0), observations=items)
                self.assertEqual((result.qualitative.trials[0].status, result.qualitative.trials[0].reason),
                                 ("UNPROVEN", reason))
                rendered = repr(asdict(result.qualitative))
                self.assertNotIn("inert-label-not-a-digest", rendered)
                self.assertNotIn(notes.feedback_sha256, rendered)

    def test_unreviewable_pairs_cannot_contribute_qualitative_refs(self):
        row = self.note_reference(0, "manual", "document-a",
                                  study.StudyQualitativeNotes(comprehension_sha256="3" * 64))
        missing = self.summarize(observations=(row,))
        self.assertEqual(missing.status, "NOT_MEASURED")
        self.assertEqual(missing.qualitative, study.StudyQualitativeSummary((), ("NOTE_TRIAL_UNPROVEN",)))
        contested = self.summarize(self.pair(0), projections=(None, self.projections[1]), observations=(row,))
        self.assertEqual(contested.qualitative, missing.qualitative)
        self.assertEqual(contested.status, "INCOMPLETE")

    def test_malformed_collection_and_coordinates_stay_outside_metrics(self):
        pair = self.pair(0)
        baseline = self.summarize(pair)
        oversized = self.summarize(pair, observations=(None,) * 121)
        self.assertEqual(oversized.qualitative.limitations, ("INVALID_NOTE_COLLECTION",))
        self.assertTrue(all(item.status == "UNPROVEN" for item in oversized.qualitative.trials))
        invalid = self.summarize(pair, observations=(self.note_reference(
            False, "manual", "document-a", study.StudyQualitativeNotes(feedback_sha256="7" * 64)
        ),))
        self.assertEqual(invalid.qualitative.limitations, ("INVALID_NOTE_COORDINATES",))
        self.assertEqual(invalid.qualitative.trials, baseline.qualitative.trials)
        self.assertEqual(replace(oversized, qualitative=baseline.qualitative), baseline)
        self.assertEqual(replace(invalid, qualitative=baseline.qualitative), baseline)

    def test_empty_cohort_is_not_measured(self):
        result = self.summarize()
        self.assertEqual((result.status, result.planned_pairs, result.submitted_pairs, result.missing_slots),
                         ("NOT_MEASURED", 3, 0, (0, 1, 2)))
        self.assertEqual((result.manual.precision.status, result.manual.precision.denominator), ("NOT_MEASURED", None))
        self.assertEqual(result.median_paired_time_delta_ms.status, "NOT_MEASURED")

    def test_successful_pairs_use_arm_names_after_counterbalancing(self):
        first, second, third = (self.pair(i) for i in range(3))
        first = replace(first, second=replace(first.second, duration_ms=800))
        second = replace(second, second=replace(second.second, duration_ms=700))
        third = replace(third, first=replace(third.first, duration_ms=900),
                        second=replace(third.second, duration_ms=500))
        result = self.summarize(third, second, first)
        self.assertEqual((result.status, result.scored_pairs, result.successful_pairs), ("OBSERVED", 3, 3))
        self.assertEqual([item.slot_index for item in result.pairs], [0, 1, 2])
        self.assertEqual((result.manual.recall.correct, result.manual.recall.denominator), (6, 6))
        self.assertEqual((result.proofgate.total_steps, result.proofgate.total_help, result.proofgate.total_errors),
                         (12, 3, 6))
        self.assertEqual(result.manual.median_time_to_correct_ms.value, 700)
        self.assertEqual(result.proofgate.median_time_to_correct_ms.value, 500)
        self.assertEqual(result.median_paired_time_delta_ms.value, -400)
        self.assertEqual(result.median_paired_time_delta_ms.samples, 3)
        self.assertNotIn("participant-", repr(asdict(result)))
        self.assertNotIn("consent", repr(asdict(result)))

    def test_timeout_partial_and_false_positives_keep_their_denominators(self):
        pair = self.pair(0)
        timed = replace(pair.first, duration_ms=1000, timed_out=True,
                        reported_ids=frozenset({"a-affected", "a-other"}))
        result = self.summarize(replace(pair, first=timed), self.pair(1))
        self.assertEqual(result.status, "INCOMPLETE")
        self.assertEqual((result.scored_pairs, result.successful_pairs), (2, 1))
        self.assertEqual((result.manual.timeouts, result.manual.partial_answers), (1, 1))
        self.assertEqual((result.manual.precision.correct, result.manual.precision.denominator), (3, 4))
        self.assertEqual((result.manual.recall.correct, result.manual.recall.denominator), (3, 4))
        self.assertEqual(result.pairs[0].manual.elapsed_ms, 1000)
        self.assertEqual(result.median_paired_time_delta_ms.samples, 1)

    def test_explicit_empty_answer_is_not_missing_measurement(self):
        pair = self.pair(0)
        empty = self.summarize(replace(pair, first=replace(pair.first, reported_ids=frozenset())))
        self.assertEqual((empty.manual.precision.status, empty.manual.precision.denominator), ("N/A", 0))
        self.assertEqual((empty.manual.recall.value, empty.manual.recall.denominator), (0, 2))
        self.assertEqual((empty.median_paired_time_delta_ms.status, empty.median_paired_time_delta_ms.samples), ("N/A", 0))
        missing = self.summarize(replace(pair, first=replace(pair.first, reported_ids=None)))
        self.assertEqual((missing.pairs[0].manual.answer_status, missing.pairs[0].manual.answer_reason),
                         ("UNVERIFIED", "IDS_MISSING"))
        self.assertEqual(missing.pairs[0].proofgate.reported, 2)
        self.assertEqual(missing.manual.precision.status, "NOT_MEASURED")
        self.assertEqual(missing.proofgate.recall.status, "NOT_MEASURED")
        self.assertEqual(missing.scored_pairs, 0)

    def test_foreign_ids_are_withheld_and_never_scored(self):
        pair = self.pair(0)
        result = self.summarize(replace(pair, first=replace(pair.first, reported_ids=frozenset({"foreign-id"}))))
        manual = result.pairs[0].manual
        self.assertEqual((manual.answer_status, manual.answer_reason, manual.reported),
                         ("UNVERIFIED", "IDS_OUTSIDE_FIXTURE", None))
        self.assertEqual(result.scored_pairs, 0)
        self.assertNotIn("foreign-id", repr(asdict(result)))

    def test_core_edits_and_inconsistent_timeout_keep_observations_only(self):
        pair = self.pair(0)
        result = self.summarize(replace(pair, first=replace(pair.first, edited_core=True),
                                       second=replace(pair.second, timed_out=True)))
        self.assertEqual(set(result.pairs[0].metric_exclusions), {"CORE_EDITED", "TIME_LIMIT_MISMATCH"})
        self.assertEqual((result.manual.core_edits, result.proofgate.timeouts, result.scored_pairs), (1, 1, 0))
        self.assertEqual(result.manual.observed_trials, 1)
        self.assertEqual(result.median_paired_time_delta_ms.status, "NOT_MEASURED")

    def test_consistent_intervals_and_legacy_durations_are_distinguishable(self):
        pair = self.pair(0)
        boundary = "2000-01-02T00:00:00.300Z"
        pair = replace(pair,
                       first=replace(pair.first, started_at="2000-01-01T23:59:59.900Z", finished_at=boundary),
                       second=replace(pair.second, started_at=boundary, finished_at="2000-01-02T00:00:00.550Z"))
        checked, legacy = self.summarize(pair, self.pair(1)).pairs
        self.assertEqual((checked.manual.timing_status, checked.manual.elapsed_ms), ("INTERVAL_CONSISTENT", 400))
        self.assertEqual((checked.proofgate.timing_status, checked.proofgate.elapsed_ms), ("INTERVAL_CONSISTENT", 250))
        self.assertEqual((legacy.manual.timing_status, legacy.manual.elapsed_ms), ("DURATION_ONLY", 400))
        self.assertNotIn(boundary, repr(asdict(checked)))

    def test_zero_duration_and_exact_timeout_keep_existing_metric_rules(self):
        pair = self.pair(0)
        start, timeout = "2000-01-01T00:00:00Z", "2000-01-01T00:00:01Z"
        first = replace(pair.first, started_at=start, finished_at=start, duration_ms=0)
        second = replace(pair.second, started_at=start, finished_at=timeout, duration_ms=1000, timed_out=True)
        result = self.summarize(replace(pair, first=first, second=second))
        self.assertEqual((result.scored_pairs, result.successful_pairs), (1, 0))
        self.assertEqual(result.pairs[0].manual.elapsed_ms, 0)
        self.assertEqual(result.pairs[0].proofgate.timing_status, "INTERVAL_CONSISTENT")
        self.assertEqual((result.proofgate.timeouts, result.proofgate.recall.denominator), (1, 2))
        self.assertEqual(result.median_paired_time_delta_ms.status, "N/A")

    def test_incoherent_interval_excludes_both_arms_and_their_notes(self):
        pair = self.pair(0)
        start = "2000-01-01T00:00:00Z"
        finish = "2000-01-01T00:00:00.400Z"
        note = self.note_reference(0, "manual", "document-a", study.StudyQualitativeNotes(feedback_sha256="3" * 64))
        for change, reason in (
            ({"finished_at": None}, "STUDY_INTERVAL_INCOMPLETE"),
            ({"started_at": None}, "STUDY_INTERVAL_INCOMPLETE"),
            ({"started_at": "2000-01-01T00:00:00"}, "INVALID_STUDY_INTERVAL"),
            ({"started_at": 0}, "INVALID_STUDY_INTERVAL"),
            ({"started_at": finish, "finished_at": start}, "INVALID_STUDY_INTERVAL"),
            ({"finished_at": "2000-01-01T00:00:00.4000001Z"}, "INVALID_STUDY_INTERVAL"),
            ({"finished_at": "2000-01-01T00:00:00.400001Z"}, "STUDY_DURATION_MISMATCH"),
            ({"duration_ms": 399}, "STUDY_DURATION_MISMATCH"),
            ({"duration_ms": 2**63 - 1}, "STUDY_DURATION_MISMATCH"),
        ):
            with self.subTest(change=change):
                invalid = replace(pair.first, **({"started_at": start, "finished_at": finish} | change))
                result = self.summarize(replace(pair, first=invalid), self.pair(1), observations=(note,))
                self.assertEqual(result.status, "INCOMPLETE")
                self.assertEqual(result.unreviewable, (study.StudyUnreviewablePair(0, reason),))
                self.assertEqual([bound.slot_index for bound in result.pairs], [1])
                self.assertEqual(result.scored_pairs, 1)
                self.assertEqual((result.manual.recall.denominator, result.proofgate.recall.denominator), (2, 2))
                self.assertEqual(result.median_paired_time_delta_ms.samples, 1)
                self.assertEqual(result.qualitative.limitations, ("NOTE_TRIAL_UNPROVEN",))
                self.assertNotIn(start, repr(asdict(result)))

    def test_pair_intervals_must_follow_the_declared_trial_order(self):
        pair = self.pair(0)
        first = replace(pair.first, started_at="2000-01-01T00:00:00Z",
                        finished_at="2000-01-01T00:00:00.400Z")
        second = replace(pair.second, started_at="2000-01-01T00:00:00.300Z",
                         finished_at="2000-01-01T00:00:00.550Z")
        result = self.summarize(replace(pair, first=first, second=second))
        self.assertEqual(result.unreviewable, (study.StudyUnreviewablePair(0, "STUDY_PAIR_TIME_ORDER_MISMATCH"),))
        self.assertEqual(result.pairs, ())
        self.assertEqual(result.scored_pairs, 0)
        self.assertEqual(result.median_paired_time_delta_ms.status, "NOT_MEASURED")

    def test_duplicate_slot_excludes_conflicting_rows_without_first_wins(self):
        slot = self.pair(0)
        conflicting = replace(slot, second=replace(slot.second, duration_ms=876))
        result = self.summarize(conflicting, slot, self.pair(1))
        self.assertEqual(result.submitted_pairs, 3)
        self.assertEqual([(x.slot_index, x.reason) for x in result.unreviewable],
                         [(0, "DUPLICATE_STUDY_SLOT"), (0, "DUPLICATE_STUDY_SLOT")])
        self.assertEqual([x.slot_index for x in result.pairs], [1])
        self.assertEqual(result.missing_slots, (2,))
        self.assertEqual(result.scored_pairs, 1)

    def test_duplicate_participant_excludes_both_slots(self):
        first, second = self.pair(0), self.pair(1)
        repeat = replace(second, first=replace(second.first, participant=first.first.participant),
                         second=replace(second.second, participant=first.first.participant))
        result = self.summarize(first, repeat, self.pair(2))
        self.assertEqual([(x.slot_index, x.reason) for x in result.unreviewable],
                         [(0, "DUPLICATE_STUDY_PARTICIPANT"), (1, "DUPLICATE_STUDY_PARTICIPANT")])
        self.assertEqual([x.slot_index for x in result.pairs], [2])

    def test_identity_on_either_arm_of_malformed_pair_creates_conflict(self):
        first, second = self.pair(0), self.pair(1)
        corrupted = replace(second, second=replace(second.second, participant=first.first.participant))
        result = self.summarize(first, corrupted, self.pair(2))
        self.assertEqual([(x.slot_index, x.reason) for x in result.unreviewable],
                         [(0, "DUPLICATE_STUDY_PARTICIPANT"), (1, "DUPLICATE_STUDY_PARTICIPANT")])
        self.assertEqual([x.slot_index for x in result.pairs], [2])

    def test_exact_answer_marked_as_timeout_does_not_measure_time_to_correct(self):
        pair = self.pair(0)
        result = self.summarize(replace(pair, first=replace(pair.first, timed_out=True, duration_ms=1000)))
        self.assertEqual((result.scored_pairs, result.successful_pairs, result.manual.timeouts), (1, 0, 1))
        self.assertEqual(result.manual.recall.value, 1)
        self.assertEqual(result.median_paired_time_delta_ms.status, "N/A")

    def test_reuses_pinned_oracle_instead_of_trial_expectations(self):
        pair = self.pair(0)
        inconsistent = replace(pair.first, expected_ids=frozenset({"a-affected", "a-other"}))
        result = self.summarize(replace(pair, first=inconsistent))
        self.assertEqual(result.unreviewable[0].reason, "STUDY_EXPECTATION_MISMATCH")
        unresolved = self.summarize(pair, projections=(None, self.projections[1]))
        self.assertEqual(unresolved.unreviewable[0].reason, "ORACLE_PROJECTION_MISSING")
        self.assertEqual(unresolved.manual.recall.status, "NOT_MEASURED")

    def test_candidate_and_cut_pins_hold_report_closed(self):
        with self.assertRaisesRegex(ValueError, "STUDY_PLAN_CANDIDATE_MISMATCH"):
            self.summarize(self.pair(0), candidate="0" * 40)
        result = self.summarize(self.pair(0), plan=replace(self.plan, cut=None))
        self.assertEqual((result.status, result.plan_missing, result.scored_pairs), ("INCOMPLETE", ("cut",), 0))
        self.assertEqual(result.unreviewable[0].reason, "STUDY_PLAN_INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
