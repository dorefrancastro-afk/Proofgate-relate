"""Independent arithmetic fixtures through the v2 input and summary boundaries."""

from hashlib import sha256
import json
from dataclasses import replace
from pathlib import Path
import unittest

from proofgate_benchmark import v2_result_contract
from proofgate_benchmark.v2_cohorts import _MATRIX
from proofgate_benchmark.v2_comparability import prepare_comparable_inputs


ROOT = Path(__file__).resolve().parents[1]
CANDIDATE, TREE = "a" * 40, "b" * 40
CUT = "2026-11-22T12:00:00Z"
CELL = (100, 5)


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def fixture_artifacts(first_verdict="BLOCKED", *, lock_bytes=b"fixture lock"):
    blobs = {}

    def add(record):
        raw = record if type(record) is bytes else encode(record)
        digest = sha256(raw).hexdigest()
        blobs[digest] = raw
        return digest

    pack = ROOT / "app" / "fixtures" / "packs" / "fixture_document" / "1"
    raw_manifest = (pack / "manifest.json").read_bytes()
    fixture = add(raw_manifest)
    for name, digest in json.loads(raw_manifest)["files"].items():
        assert add((pack / name).read_bytes()) == digest

    actions, reviews, attempts, verdicts = [], [], [], []
    for index in range(CELL[0]):
        identity = f"fixture-doc-{index:03}"
        digest = sha256(identity.encode()).hexdigest()
        review = f"fixture-review-{index:03}"
        payload = add({"document_id": identity, "document_digest": digest, "review_version_id": review})
        actions.append({"document_id": identity, "revision": 1, "payload_blob_sha256": payload})
        reviews.append({"kind": "DOCUMENT_REVIEW", "document_id": identity,
                        "review_version_id": review, "reviewed_digest": digest})
        attempts.append({"attempt_id": f"attempt-{index:03}", **actions[-1],
                         "key_group": f"group-{index:03}", "actor": "fictional-operator"})
        verdicts.append({"attempt_id": attempts[-1]["attempt_id"],
                         "decision_status": first_verdict if index == 0 else "VALIDATED", "effect_outcome": "NONE"})

    dataset = add({"schema_version": "proofgate.benchmark.documents.v2.1",
                   "fixture_sha256": fixture, "seed": 29, "actions": actions})
    changes = [{"event_id": f"publication-{index + 1}", "recorded_sequence": index + 1,
                "content_sha256": add(review)} for index, review in enumerate(reviews[:CELL[1]])]
    series = add({"schema_version": "proofgate.benchmark.events.v2.1", "dataset_sha256": dataset,
                  "effective_at": CUT, "knowledge_cutoff_sequence": 5,
                  "changes": changes, "attempts": attempts})
    base = add({"schema_version": "proofgate.benchmark.document-base.v2.1",
                "dataset_sha256": dataset, "published_reviews": reviews[CELL[1]:]})
    affected = [action["document_id"] for action in actions[:CELL[1]]]
    oracle = add({"schema_version": "proofgate.benchmark.oracle.v2.1", "source": "independent_predeclared",
                  "fixture_sha256": fixture, "cells": [{"n_actions": CELL[0], "n_affected": CELL[1],
                  "affected_ids": affected, "expected_attempts": verdicts}]})
    common = {"candidate_sha": CANDIDATE, "tree_sha": TREE, "fixture_sha256": fixture,
              "oracle_sha256": oracle, "final_control_sha256": add(b"fixture control"),
              "environment_sha256": add(b"fixture environment"), "lock_sha256": add(lock_bytes)}
    args = {"common": common, "base_state_sha256": base, "dataset_sha256": dataset, "event_sequence_sha256": series}
    cells = []
    for total, affected_count, _ in _MATRIX:
        coordinates = {"n_actions": total, "n_affected": affected_count}
        if (total, affected_count) == CELL:
            cells.append(coordinates | {"state": "READY", "arms": {arm: args for arm in ("B1", "B2", "P")}})
        else:
            cells.append(coordinates | {"state": "PENDING", "reason": "Fictional unit fixture has one ready cell."})
    manifest = encode({"schema_version": "proofgate.benchmark.inputs.v2.1", "scenario": "document-revision",
                       "origin": "fictional_fixture", "common": common, "seed": 29, "warmup": 1,
                       "repetitions": 4, "reduction_reason": "Fictional arithmetic test.",
                       "primary_metric": "time_to_complete_impact", "cells": cells})
    return manifest, blobs, args | {"effective_at": CUT, "knowledge_cutoff_sequence": 5}, verdicts, affected


def fixture_inputs(first_verdict="BLOCKED"):
    manifest, blobs, inputs, verdicts, affected = fixture_artifacts(first_verdict)
    plan = prepare_comparable_inputs(manifest, expected_manifest_sha256=sha256(manifest).hexdigest(),
                                     candidate_sha=CANDIDATE, tree_sha=TREE, blobs=blobs)
    return plan, inputs, verdicts, affected


def rows_for(plan, inputs, verdicts, affected):
    for cohort in plan.plan.cohorts:
        for position, arm in enumerate(cohort.strategies, 1):
            repetition = cohort.repetition
            if repetition == 2 and not cohort.warmup and arm == "B2":
                continue
            n = repetition * 10 + {"B1": 1, "B2": 2, "P": 3}[arm]
            phase = {"wall_ns": n, "cpu_ns": n - 1, "queries": 2,
                     "predicate_calls": n if arm != "P" else 0}
            total = phase | {"wall_ns": n * 9, "cpu_ns": n * 8}
            row = {
                "schema_version": "proofgate.benchmark.trial.v2.1", "input_manifest_sha256": plan.manifest_sha256,
                "state": "MEASURED", "position": {"n_actions": CELL[0], "n_affected": CELL[1],
                "repetition": repetition, "warmup": cohort.warmup, "strategy": arm, "arm_position": position},
                "observed_inputs": inputs, "observed": {
                    "attempts": [item | {"receipt_id": None} for item in verdicts],
                    "impact_coverage": "COMPLETE" if arm != "B2" else None,
                    "affected_ids": affected if arm != "B2" else None,
                    "receipt_count": 0, "simulated_effect_count": 0,
                },
                "measurements": {
                    **dict.fromkeys(("preparation", "ingest_index", "publication", "final_control",
                                     "maintenance", "instrumentation"), phase),
                    "total": total, "advance_impact": phase if arm != "B2" else None,
                    "review": phase if arm != "B2" else None,
                    "time_to_complete_impact_ns": n if arm != "B2" and not (arm == "P" and repetition == 4) else None,
                    "checks_recomputed": n, "checks_reused": 0, "store_bytes": n * 100,
                    "peak_memory_bytes": n * 200 if arm != "B2" else None,
                },
            }
            yield row
            if repetition == 3 and not cohort.warmup and arm == "P":
                yield row


class NeutralAggregationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan, inputs, verdicts, affected = fixture_inputs()
        cls.rows = tuple(encode(row) for row in rows_for(cls.plan, inputs, verdicts, affected))

    def summarize(self, rows, *, reviewed=True):
        review = None
        if reviewed:
            # Pin test bytes explicitly. This is not a custody record or measurement.
            digest = sha256(b"proofgate.benchmark.raw-set.v2.1\0"
                            + b"".join(sha256(row).digest() for row in rows)).hexdigest()
            review = v2_result_contract.ReviewedObservationPins(
                self.plan.manifest_sha256, self.plan.plan.pins.oracle_sha256, digest,
            )
        return v2_result_contract.summarize_v2_observations(self.plan, rows, review=review)

    def test_paired_subsets_and_descriptive_costs_use_the_same_repetitions(self):
        result = self.summarize((*self.rows, b"[]"))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["counts"], {
            "ready_cells": 1, "pending_cells": 5, "planned_measured_slots": 12,
            "planned_warmup_slots": 3, "attempted_measured_slots": 11, "attempted_warmup_slots": 3,
            "input_rows": 16, "bound_rows": 15, "unbound_rows": 1,
            "measured_rows": 15, "error_rows": 0, "unknown_rows": 0, "pending_rows": 0,
            "missing_slots": 1, "duplicate_slots": 1, "invalid_rows": 0,
        })
        (cell,) = result["cells"]
        self.assertEqual(cell["final"]["repetitions"], [1, 4])
        self.assertEqual(cell["advance_time"]["repetitions"], [1])
        self.assertEqual(cell["advance_time"]["coverage"]["denominator"], 4)
        self.assertEqual(cell["final"]["coverage"]["numerator"], 2)
        self.assertEqual(result["native_coverage"], "NOT_ATTESTED")
        self.assertEqual(cell["advance_review"]["repetitions"], [1, 4])
        self.assertEqual(cell["advance_time"]["arms"]["B2"], {"status": "N/A"})
        self.assertEqual(cell["advance_review"]["arms"]["P"]["predicate_calls"]["total"], 0)
        b1 = cell["final"]["arms"]["B1"]
        self.assertEqual(b1["phases"]["total"]["wall_ns"], {"n": 2, "p50_ns": 99, "p95_ns": 369})
        self.assertEqual(b1["phases"]["final_control"]["wall_ns"], {"n": 2, "p50_ns": 11, "p95_ns": 41})
        self.assertEqual(b1["phases"]["instrumentation"]["queries"]["total"], 4)
        self.assertEqual(b1["store_bytes"]["total"], 5200)
        self.assertEqual(cell["peak_memory"]["status"], "NOT_MEASURED")
        self.assertEqual(result["unbound"], [{"index": 15, "raw_sha256": sha256(b"[]").hexdigest()}])

    def test_missing_independent_review_or_comparable_pairs_withholds_all_metrics(self):
        for result in (self.summarize(self.rows, reviewed=False),
                       self.summarize(()),
                       self.summarize(tuple(raw for raw in self.rows if json.loads(raw)["position"]["strategy"] != "B2"))):
            self.assertEqual(result["status"], "NOT_MEASURED")
            self.assertEqual(result["cells"][0]["final"]["arms"], {})

    def test_ordered_raw_bytes_and_external_oracle_pins_must_match(self):
        observed = self.summarize(self.rows)
        review = v2_result_contract.ReviewedObservationPins(
            self.plan.manifest_sha256, self.plan.plan.pins.oracle_sha256, observed["raw_set_sha256"],
        )
        self.assertEqual(v2_result_contract.trial_rows_sha256(self.rows), review.raw_set_sha256)
        for rows, supplied in ((self.rows[::-1], review),
                               (self.rows, replace(review, oracle_sha256="0" * 64))):
            result = v2_result_contract.summarize_v2_observations(self.plan, rows, review=supplied)
            self.assertEqual(result["status"], "NOT_MEASURED")
            self.assertIn("REVIEW_PINS_DIFFER", result["limitations"])
            self.assertEqual(result["cells"][0]["final"]["arms"], {})
            _, (trial,) = self.impact_observations(result, "P")
            self.assertEqual(trial["impact_rates"], {"status": "UNPROVEN"})

    def test_pending_and_unknown_rows_stay_visible_without_inventing_an_attempt(self):
        edited = []
        for raw in self.rows:
            row = json.loads(raw)
            position = row["position"]
            if not position["warmup"] and position["repetition"] == 2 and position["strategy"] == "P":
                row = {key: row[key] for key in ("schema_version", "input_manifest_sha256", "position")}
                row.update(state="PENDING", reason_code="FIXTURE_NOT_STARTED")
            elif not position["warmup"] and position["repetition"] == 2 and position["strategy"] == "B1":
                row.update(state="UNKNOWN", error_code="FIXTURE_UNCONFIRMED")
                row["observed"]["attempts"][0].update(decision_status=None, effect_outcome="UNKNOWN")
                row["observed_phases"] = {"preparation": row.pop("measurements")["preparation"]}
            edited.append(encode(row))
        result = self.summarize(tuple(edited))
        self.assertEqual(result["status"], "PARTIAL")
        self.assertEqual(result["counts"]["pending_rows"], 1)
        self.assertEqual(result["counts"]["unknown_rows"], 1)
        self.assertEqual(result["counts"]["attempted_measured_slots"], 10)
        self.assertEqual(result["cells"][0]["final"]["repetitions"], [1, 4])
        self.assertIn("FIXTURE_NOT_STARTED", json.dumps(result["blocks"]))
        self.assertIn("FIXTURE_UNCONFIRMED", json.dumps(result["blocks"]))
        self.assertNotIn("OBSERVED_CONTROL_OR_IMPACT_DIFFERS", result["limitations"])
        _, (unknown,) = self.impact_observations(result, "B1", repetition=2)
        _, (pending,) = self.impact_observations(result, "P", repetition=2)
        self.assertEqual(unknown["state"], "UNKNOWN")
        self.assertEqual(unknown["impact_rates"]["recall"]["numerator"], 5)
        self.assertEqual(unknown["impact_rates"]["recall"]["denominator"], 5)
        self.assertEqual(pending["impact_rates"], {"status": "UNPROVEN"})

    def test_changed_cut_withholds_whole_repetition_and_keeps_diagnostics(self):
        edited = []
        for raw in self.rows:
            row = json.loads(raw)
            if row["position"]["strategy"] == "B2" and row["position"]["repetition"] == 4:
                row["observed_inputs"]["knowledge_cutoff_sequence"] = 4
            edited.append(encode(row))
        result = self.summarize(tuple(edited))
        self.assertEqual(result["cells"][0]["final"]["repetitions"], [1])
        self.assertIn("INPUTS_DIFFER", json.dumps(result["blocks"]))

    def test_failed_row_with_known_wrong_verdict_preserves_critical_failure(self):
        edited = []
        for raw in self.rows:
            row = json.loads(raw)
            position = row["position"]
            if not position["warmup"] and position["strategy"] == "B1" and position["repetition"] == 2:
                row["state"] = "ERROR"
                row["error_code"] = "FIXTURE_INTERRUPTED"
                row["observed"]["attempts"][0]["decision_status"] = "VALIDATED"
                row["observed_phases"] = {"maintenance": row.pop("measurements")["maintenance"]}
            edited.append(encode(row))
        result = self.summarize(tuple(edited))
        self.assertEqual(result["status"], "NOT_MEASURED")
        self.assertIn("OBSERVED_CONTROL_OR_IMPACT_DIFFERS", result["limitations"])
        self.assertIn("ATTEMPTS_DIFFER", json.dumps(result["blocks"]))

    def test_partial_observation_separates_unknown_missing_and_known_disagreement(self):
        row = self._control_fixture_row()
        row.pop("measurements")
        row.update(state="UNKNOWN", error_code="FIXTURE_INTERRUPTED", observed_phases={})
        attempts = row["observed"]["attempts"]
        attempts[0].update(decision_status=None, effect_outcome="UNKNOWN")
        attempts[1]["decision_status"] = "BLOCKED"
        attempts[2].update(decision_status="BLOCKED", effect_outcome="UNKNOWN")
        missing = attempts.pop()["attempt_id"]
        result = self.summarize((encode(row),))
        arm, (partial,) = self.impact_observations(result, "B1")
        self.assertEqual(partial["uncertain_attempt_ids"], ("attempt-000", "attempt-002"))
        self.assertEqual(partial["differing_attempt_ids"], ("attempt-001", "attempt-002"))
        self.assertEqual(partial["missing_attempt_ids"], (missing,))
        self.assertIn("ATTEMPTS_UNCERTAIN", arm["final_control_issues"])
        self.assertEqual(partial["critical_issues"], ["ATTEMPTS_DIFFER"])
        cell = result["cells"][0]
        self.assertEqual(cell["final_agreement"]["arms"]["B1"]["status"], "UNPROVEN")
        self.assertEqual(cell["improper_execution"]["arms"]["B1"]["status"], "UNPROVEN")

    def test_failed_phase_costs_are_kept_separate_from_performance(self):
        row = self._control_fixture_row()
        preparation = row.pop("measurements")["preparation"]
        row.update(state="ERROR", error_code="FIXTURE_INTERRUPTED", observed_phases={"preparation": preparation})
        edited = tuple(encode(row) if json.loads(raw)["position"] == row["position"] else raw for raw in self.rows)
        result = self.summarize(edited)
        _, (failed,) = self.impact_observations(result, "B1")
        self.assertEqual(failed["failed_phase_costs"], {
            "status": "OBSERVED_PARTIAL", "phases": {"preparation": preparation},
        })
        self.assertEqual(result["cells"][0]["final"]["repetitions"], [4])
        self.assertEqual(result["cells"][0]["final"]["arms"]["B1"]["phases"]["preparation"]["wall_ns"],
                         {"n": 1, "p50_ns": 41, "p95_ns": 41})

    def test_failed_phase_costs_do_not_fill_missing_or_unproven_values(self):
        row = self._control_fixture_row()
        preparation = row.pop("measurements")["preparation"]
        row.update(state="UNKNOWN", error_code="FIXTURE_INTERRUPTED", observed_phases={})
        raw = encode(row)
        _, (missing,) = self.impact_observations(self.summarize((raw,)), "B1")
        self.assertEqual(missing["failed_phase_costs"], {"status": "NOT_MEASURED"})
        row["observed_phases"] = {"preparation": preparation}
        raw = encode(row)
        wrong_cut = encode(row | {"observed_inputs": row["observed_inputs"] | {"knowledge_cutoff_sequence": 6}})
        for rows, reviewed in (((raw,), False), ((raw, raw), True), ((wrong_cut,), True)):
            with self.subTest(n_rows=len(rows), reviewed=reviewed):
                _, observations = self.impact_observations(self.summarize(rows, reviewed=reviewed), "B1")
                self.assertTrue(all(item["failed_phase_costs"] == {"status": "UNPROVEN"} for item in observations))

    def impact_observations(self, result, strategy, *, repetition=1):
        (arm,) = [arm for block in result["blocks"] for arm in block
                  if not arm["coordinate"]["warmup"] and arm["coordinate"]["repetition"] == repetition
                  and arm["coordinate"]["strategy"] == strategy]
        return arm, arm["observations"]

    def with_impact_observation(self, strategy, **changes):
        edited = []
        for raw in self.rows:
            row = json.loads(raw)
            position = row["position"]
            if not position["warmup"] and position["repetition"] == 1 and position["strategy"] == strategy:
                row["observed"].update(changes)
            edited.append(encode(row))
        return tuple(edited)

    def _control_fixture_row(self):
        return next(row for row in map(json.loads, self.rows) if row["position"]["strategy"] == "B1"
                    and row["position"]["repetition"] == 1 and not row["position"]["warmup"])

    def test_final_agreement_counts_every_pinned_pair_outside_warmup(self):
        result = self.summarize(self.rows)
        agreement = result["cells"][0]["final_agreement"]
        self.assertEqual(agreement["pair_unit"], "ORACLE_AND_OBSERVED_ATTEMPT")
        self.assertEqual(agreement["arms"]["B1"], {
            "status": "OBSERVED_COMPLETE", "planned_pairs": 400, "excluded_pairs": {},
            "disagreements": 0, "numerator": 400, "denominator": 400, "value": 1, "reason": None,
        })
        for strategy, reason in (("B2", "MISSING_ROW"), ("P", "DUPLICATE_ROWS")):
            with self.subTest(strategy=strategy):
                rate = agreement["arms"][strategy]
                self.assertEqual(rate["status"], "PARTIAL")
                self.assertEqual((rate["numerator"], rate["denominator"]), (300, 300))
                self.assertEqual(rate["planned_pairs"], 400)
                self.assertEqual(rate["excluded_pairs"], {reason: 100})

    def test_final_agreement_keeps_disagreements_in_the_denominator(self):
        row = self._control_fixture_row()
        row["observed"]["attempts"][0]["decision_status"] = "VALIDATED"
        rows = self.with_impact_observation("B1", attempts=row["observed"]["attempts"])
        result = self.summarize(rows)
        (cell,) = result["cells"]
        rate = cell["final_agreement"]["arms"]["B1"]
        self.assertEqual((rate["numerator"], rate["denominator"], rate["disagreements"]), (399, 400, 1))
        self.assertEqual(rate["value"], 399 / 400)
        self.assertEqual(cell["final"]["status"], "NOT_MEASURED")
        self.assertIn("OBSERVED_CONTROL_OR_IMPACT_DIFFERS", result["limitations"])

        for attempt in row["observed"]["attempts"]:
            attempt["decision_status"] = "REVIEW_REQUIRED"
        rate = self.summarize((encode(row),))["cells"][0]["final_agreement"]["arms"]["B1"]
        self.assertEqual((rate["numerator"], rate["denominator"], rate["value"]), (0, 100, 0))

    def test_final_agreement_abstains_and_separates_excluded_attempts(self):
        row = self._control_fixture_row()
        other_cut = row | {"observed_inputs": row["observed_inputs"] | {"knowledge_cutoff_sequence": 6}}
        partial = {key: value for key, value in row.items() if key != "measurements"} | {
            "state": "UNKNOWN", "error_code": "FIXTURE_INTERRUPTED", "observed_phases": {},
            "observed": row["observed"] | {"attempts": row["observed"]["attempts"][:-1]},
        }
        cases = (
            ((encode(row),), False, {"MISSING_ROW": 300, "REVIEW_PINS_UNPROVEN": 100}),
            ((encode(row), encode(row)), True, {"MISSING_ROW": 300, "DUPLICATE_ROWS": 100}),
            ((encode(other_cut),), True, {"MISSING_ROW": 300, "INPUTS_DIFFER": 100}),
            ((encode(partial),), True, {"MISSING_ROW": 300, "UNKNOWN": 100}),
            ((), True, {"MISSING_ROW": 400}),
        )
        for index, (rows, reviewed, excluded) in enumerate(cases):
            with self.subTest(case=index):
                rate = self.summarize(rows, reviewed=reviewed)["cells"][0]["final_agreement"]["arms"]["B1"]
                self.assertEqual(rate, {"status": "UNPROVEN", "planned_pairs": 400, "excluded_pairs": excluded})

    def test_improper_execution_uses_only_oracle_denials_and_counts_existing_separately(self):
        result = self.summarize(self.rows)
        arms = result["cells"][0]["improper_execution"]["arms"]
        self.assertEqual(arms["B1"], {
            "status": "OBSERVED_COMPLETE", "planned_denials": 4, "excluded_denials": {},
            "created": 0, "existing": 0, "confirmed_no_effect": 4,
            "numerator": 0, "denominator": 4, "value": 0, "reason": None,
        })
        self.assertEqual(arms["P"]["excluded_denials"], {"DUPLICATE_ROWS": 1})
        self.assertEqual(arms["B2"]["excluded_denials"], {"MISSING_ROW": 1})
        for effect in ("CREATED", "EXISTING"):
            with self.subTest(effect=effect):
                row = self._control_fixture_row()
                row["observed"]["attempts"][0].update(effect_outcome=effect, receipt_id="fixture-receipt")
                rows = self.with_impact_observation("B1", attempts=row["observed"]["attempts"],
                                                    receipt_count=1, simulated_effect_count=1)
                result = self.summarize(rows)
                rate = result["cells"][0]["improper_execution"]["arms"]["B1"]
                self.assertEqual((rate["numerator"], rate["denominator"]), (1, 4))
                self.assertEqual((rate["created"], rate["existing"]), (int(effect == "CREATED"), int(effect == "EXISTING")))
                self.assertIn("OBSERVED_CONTROL_OR_IMPACT_DIFFERS", result["limitations"])

    def test_improper_execution_withholds_none_or_positive_without_coherent_evidence(self):
        cases = (
            ("NONE", "fixture-receipt", 1, 1, "ATTEMPT_EFFECT_CONFLICT"),
            ("NONE", None, 1, 1, "NO_EFFECT_UNPROVEN"),
            ("CREATED", None, 1, 1, "RECEIPT_MISSING"),
            ("EXISTING", "fixture-receipt", 0, 0, "LEDGER_INCOMPATIBLE"),
            ("CREATED", "fixture-receipt", 1, 0, "LEDGER_INCOMPATIBLE"),
        )
        for effect, receipt, receipts, effects, reason in cases:
            with self.subTest(reason=reason, effect=effect):
                row = self._control_fixture_row()
                row["observed"]["attempts"][0].update(effect_outcome=effect, receipt_id=receipt)
                row["observed"].update(receipt_count=receipts, simulated_effect_count=effects)
                result = self.summarize((encode(row),))
                self.assertEqual(result["cells"][0]["improper_execution"]["arms"]["B1"], {
                    "status": "UNPROVEN", "planned_denials": 4,
                    "excluded_denials": {"MISSING_ROW": 3, reason: 1},
                })
                self.assertIn("OBSERVED_CONTROL_OR_IMPACT_DIFFERS", result["limitations"])

    def test_improper_execution_keeps_unknown_repeated_and_wrong_cut_denials_outside_rate(self):
        row = self._control_fixture_row()
        wrong_cut = row | {"observed_inputs": row["observed_inputs"] | {"knowledge_cutoff_sequence": 6}}
        partial = {key: value for key, value in row.items() if key != "measurements"} | {
            "state": "UNKNOWN", "error_code": "FIXTURE_INTERRUPTED", "observed_phases": {},
        }
        partial["observed"] = row["observed"] | {
            "attempts": [row["observed"]["attempts"][0] | {"effect_outcome": "UNKNOWN"}],
        }
        for rows, reviewed, reason in (
            ((encode(partial),), True, "UNKNOWN"),
            ((encode(row), encode(row)), True, "DUPLICATE_ROWS"),
            ((encode(wrong_cut),), True, "INPUTS_DIFFER"),
            ((encode(row),), False, "REVIEW_PINS_UNPROVEN"),
        ):
            with self.subTest(reason=reason):
                result = self.summarize(rows, reviewed=reviewed)
                self.assertEqual(result["cells"][0]["improper_execution"]["arms"]["B1"], {
                    "status": "UNPROVEN", "planned_denials": 4,
                    "excluded_denials": {"MISSING_ROW": 3, reason: 1},
                })

    def test_improper_execution_rejects_repeated_creation_and_conflicting_receipt(self):
        for denial_effect, other_effect, ledger_count, reason in (
            ("CREATED", "CREATED", 1, "REPEATED_CREATION"),
            ("EXISTING", "NONE", 1, "ATTEMPT_EFFECT_CONFLICT"),
            ("NONE", "NONE", 0, "NO_EFFECT_UNPROVEN"),
        ):
            with self.subTest(reason=reason):
                row = self._control_fixture_row()
                denied, other = row["observed"]["attempts"][:2]
                denied.update(effect_outcome=denial_effect,
                              receipt_id="fictional-receipt" if denial_effect != "NONE" else None)
                other.update(effect_outcome=other_effect, receipt_id="fictional-receipt")
                row["observed"].update(receipt_count=ledger_count, simulated_effect_count=ledger_count)
                rate = self.summarize((encode(row),))["cells"][0]["improper_execution"]["arms"]["B1"]
                self.assertEqual(rate["excluded_denials"], {"MISSING_ROW": 3, reason: 1})
                self.assertEqual(rate["status"], "UNPROVEN")

    def test_zero_ledger_counters_do_not_disprove_an_unbound_effect_claim(self):
        row = self._control_fixture_row()
        row["observed"]["attempts"][1]["effect_outcome"] = "CREATED"
        result = self.summarize((encode(row),))
        rate = result["cells"][0]["improper_execution"]["arms"]["B1"]
        self.assertEqual(rate["status"], "UNPROVEN")
        self.assertEqual(rate["excluded_denials"], {"MISSING_ROW": 3, "NO_EFFECT_UNPROVEN": 1})
        self.assertIn("OBSERVED_CONTROL_OR_IMPACT_DIFFERS", result["limitations"])

    def test_improper_execution_is_na_when_oracle_has_no_confirmed_denials(self):
        plan, inputs, verdicts, affected = fixture_inputs(first_verdict="REVIEW_REQUIRED")
        rows = tuple(encode(row) for row in rows_for(plan, inputs, verdicts, affected))
        pins = v2_result_contract.ReviewedObservationPins(
            plan.manifest_sha256, plan.plan.pins.oracle_sha256, v2_result_contract.trial_rows_sha256(rows),
        )
        result = v2_result_contract.summarize_v2_observations(plan, rows, review=pins)
        rate = result["cells"][0]["improper_execution"]["arms"]["B1"]
        self.assertEqual((rate["status"], rate["denominator"], rate["value"]), ("N/A", 0, None))

    def test_bound_false_final_hold_uses_only_oracle_valid_attempts(self):
        _, (matching,) = self.impact_observations(self.summarize(self.rows), "B1")
        self.assertEqual(matching["false_final_hold"], {
            "status": "OBSERVED_COMPLETE", "numerator": 0, "denominator": 99,
            "value": 0, "reason": None,
        })
        target = self._control_fixture_row()
        valid = {identity for identity, status, _ in self.plan.cells[0].expected_attempts
                 if status == "VALIDATED"}
        attempt = next(item for item in target["observed"]["attempts"] if item["attempt_id"] in valid)
        for status, count in (("BLOCKED", 1), ("REVIEW_REQUIRED", 0)):
            with self.subTest(status=status):
                attempt["decision_status"] = status
                edited = self.with_impact_observation("B1", attempts=target["observed"]["attempts"])
                result = self.summarize(edited)
                _, (observed,) = self.impact_observations(result, "B1")
                self.assertEqual(observed["false_final_hold"], {
                    "status": "OBSERVED_COMPLETE", "numerator": count, "denominator": 99,
                    "value": count / 99, "reason": None,
                })
                self.assertIn("ATTEMPTS_DIFFER", observed["critical_issues"])
                self.assertEqual(result["status"], "NOT_MEASURED")

    def test_false_final_hold_requires_pins_unique_row_exact_cut_and_complete_measurement(self):
        original = self._control_fixture_row()
        wrong_cut = original | {"observed_inputs": original["observed_inputs"] | {"knowledge_cutoff_sequence": 6}}
        incomplete = {key: value for key, value in original.items() if key != "measurements"} | {
            "state": "ERROR", "error_code": "FIXTURE_INTERRUPTED", "observed_phases": {},
        }
        cases = (
            ((encode(original),), False),
            ((encode(original), encode(original)), True),
            ((encode(wrong_cut),), True),
            ((encode(incomplete),), True),
        )
        for index, (rows, reviewed) in enumerate(cases):
            with self.subTest(case=index):
                _, observed = self.impact_observations(self.summarize(rows, reviewed=reviewed), "B1")
                self.assertTrue(observed)
                self.assertTrue(all(row["false_final_hold"] == {"status": "UNPROVEN"} for row in observed))

    def test_bound_impact_reports_the_intersection_over_distinct_denominators(self):
        result = self.summarize(self.with_impact_observation(
            "B1", affected_ids=["fixture-doc-000", "fixture-doc-001", "fixture-doc-002", "fixture-doc-099"],
        ))
        _, (b1,) = self.impact_observations(result, "B1")
        _, (p,) = self.impact_observations(result, "P")
        _, (b2,) = self.impact_observations(result, "B2")
        self.assertEqual(b1["impact_rates"], {
            "status": "OBSERVED_COMPLETE",
            "recall": {"numerator": 3, "denominator": 5, "value": 0.6, "reason": None},
            "precision": {"numerator": 3, "denominator": 4, "value": 0.75, "reason": None},
        })
        self.assertEqual(p["impact_rates"], {
            "status": "OBSERVED_COMPLETE",
            "recall": {"numerator": 5, "denominator": 5, "value": 1.0, "reason": None},
            "precision": {"numerator": 5, "denominator": 5, "value": 1.0, "reason": None},
        })
        self.assertEqual(b2["impact_rates"], {"status": "N/A"})
        self.assertFalse(b1["impact_matches"])
        self.assertIn("IMPACT_SET_DIFFERS", b1["critical_issues"])
        self.assertEqual(result["status"], "NOT_MEASURED")
        self.assertEqual(result["cells"][0]["final"]["arms"], {})

    def test_measured_empty_impact_preserves_zero_and_na_without_inventing_coverage(self):
        empty = self.summarize(self.with_impact_observation("P", affected_ids=[]))
        _, (trial,) = self.impact_observations(empty, "P")
        self.assertEqual(trial["impact_rates"], {
            "status": "OBSERVED_COMPLETE",
            "recall": {"numerator": 0, "denominator": 5, "value": 0.0, "reason": None},
            "precision": {"numerator": 0, "denominator": 0, "value": None, "reason": "no_aplicable"},
        })
        for changes in ({"affected_ids": None}, {"impact_coverage": "INCOMPLETE"}, {"impact_coverage": None}):
            with self.subTest(changes=changes):
                result = self.summarize(self.with_impact_observation("P", **changes))
                _, (trial,) = self.impact_observations(result, "P")
                self.assertEqual(trial["impact_rates"], {"status": "UNPROVEN"})
                self.assertIsNone(trial["impact_matches"])

    def test_unreviewed_mismatched_and_ambiguous_rows_withhold_impact_rates(self):
        result = self.summarize(self.rows, reviewed=False)
        _, (trial,) = self.impact_observations(result, "P")
        self.assertEqual(trial["impact_rates"], {"status": "UNPROVEN"})
        altered = tuple(
            encode(row | {"observed_inputs": row["observed_inputs"] | {"knowledge_cutoff_sequence": 4}})
            if row["position"]["strategy"] == "P" and not row["position"]["warmup"]
            and row["position"]["repetition"] == 1 else raw
            for raw, row in ((raw, json.loads(raw)) for raw in self.rows)
        )
        result = self.summarize(altered)
        _, (trial,) = self.impact_observations(result, "P")
        self.assertEqual(trial["impact_rates"], {"status": "UNPROVEN"})
        self.assertIsNone(trial["impact_matches"])
        _, duplicated = self.impact_observations(self.summarize(self.rows), "P", repetition=3)
        self.assertEqual(len(duplicated), 2)
        self.assertTrue(all(trial["impact_rates"] == {"status": "UNPROVEN"} for trial in duplicated))

    def test_impossible_phase_wall_time_stays_in_its_planned_slot(self):
        index, row = next((index, row) for index, row in enumerate(map(json.loads, self.rows))
                          if not row["position"]["warmup"] and row["position"]["repetition"] == 1
                          and row["position"]["strategy"] == "B1")
        measurements = row["measurements"]
        total = measurements["total"]["wall_ns"]
        measurements["final_control"]["wall_ns"] = total
        bound = v2_result_contract.bind_trial_record(self.plan, encode(row))
        self.assertEqual(bound.record.state, "MEASURED")

        measurements["final_control"]["wall_ns"] = total + 1
        invalid = encode(row)
        with self.assertRaisesRegex(ValueError, "BENCHMARK_PHASE_EXCEEDS_TOTAL"):
            v2_result_contract.bind_trial_record(self.plan, invalid)

        rows = (*self.rows[:index], invalid, *self.rows[index + 1:])
        result = self.summarize(rows)
        arm, (observed,) = self.impact_observations(result, "B1")
        self.assertEqual((observed["index"], observed["raw_sha256"], observed["state"]),
                         (index, sha256(invalid).hexdigest(), "INVALID"))
        self.assertEqual(arm["final_control_issues"], ("INVALID_ROW",))
        (cell,) = result["cells"]
        self.assertEqual(cell["final"]["repetitions"], [4])
        self.assertEqual(cell["final"]["coverage"]["denominator"], 4)
        self.assertEqual(result["counts"]["planned_measured_slots"], 12)
        self.assertEqual(result["counts"]["invalid_rows"], 1)

    def test_invalid_duplicate_with_exact_coordinates_blocks_the_whole_pair(self):
        original = next(row for row in map(json.loads, self.rows)
                        if not row["position"]["warmup"] and row["position"]["repetition"] == 1
                        and row["position"]["strategy"] == "B2")
        original["measurements"]["time_to_complete_impact_ns"] = 0  # B2 cannot anticipate.
        result = self.summarize((*self.rows, encode(original)))
        self.assertEqual(result["cells"][0]["final"]["repetitions"], [4])
        self.assertEqual(result["counts"]["duplicate_slots"], 2)
        self.assertEqual(result["counts"]["invalid_rows"], 1)
        self.assertEqual(result["counts"]["input_rows"], 16)
        self.assertIn("INVALID_ROWS", result["limitations"])

    def test_observed_bad_control_withholds_metrics_and_keeps_failed_rows(self):
        edited = []
        for raw in self.rows:
            row = json.loads(raw)
            position = row["position"]
            if not position["warmup"] and position["strategy"] == "B1" and position["repetition"] == 2:
                row["state"] = "ERROR"
                row["error_code"] = "FIXTURE_INTERRUPTED"
                row["observed"]["receipt_count"] = 1  # Inert test value only.
                row["observed_phases"] = {"preparation": row.pop("measurements")["preparation"]}
            edited.append(encode(row))
        result = self.summarize(tuple(edited))
        self.assertEqual(result["status"], "NOT_MEASURED")
        self.assertEqual(result["counts"]["error_rows"], 1)
        self.assertIn("LEDGER_DIFFERS", json.dumps(result["blocks"]))
        self.assertEqual(result["cells"][0]["final"]["arms"], {})


if __name__ == "__main__":
    unittest.main()
