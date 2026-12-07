"""Compare the optional decision-center output with the persisted neutral replay."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate import demo_v2_binding, demo_v2_run, demo_v2_view
from proofgate.demo_v2 import prepare_document_scenario
from proofgate.demo_v2_run import replay_document
from proofgate_evaluation.pack_decisions import _read_proof
from proofgate_graph.versioned import VersionedStore


ROOT = Path(__file__).resolve().parents[1]
LOCK = "19f6b463a3d92c055060e57c9b2f4841d5c890f61e5ab07d8ec9e48a910a7d37"
DOCUMENT_V1 = sha256(b"fictional document v1").hexdigest()
DOCUMENT_V2 = sha256(b"fictional document v2").hexdigest()


def replay_fixture_with_mismatched_review(root):
    scenario = prepare_document_scenario()
    review = type(scenario).review

    def other_bytes(fixture, revision):
        version = review(fixture, revision)
        if fixture is not scenario or revision != 2:
            return version
        record = json.loads(version.raw_content)
        record["reviewed_digest"] = DOCUMENT_V1
        raw = json.dumps(record, sort_keys=True, separators=(",", ":"))
        return replace(version, raw_content=raw, content_hash=sha256(raw.encode()).hexdigest())

    # The test supplies a separate oracle. Publication and VERIFY still run
    # through their usual native owners and record the original FAIL.
    with patch.object(type(scenario), "review", other_bytes), patch.dict(
        demo_v2_run._EXPECTED, {"A2_with_support": {"status": "BLOCKED", "obligations": []}},
    ):
        return replay_document(scenario, root, view="decision-center")


class NeutralLauncherViewTests(unittest.TestCase):
    def run_launcher(self, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "packaging/local/v2_launch.py"),
             "--lock-sha256", LOCK, *args], cwd=ROOT, capture_output=True, text=True, timeout=30,
        )

    def test_local_view_uses_the_reopened_decision_at_publication(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-view-")))
        root = temporary / "new fictional replay"
        result = self.run_launcher("--mode", "replay", "--data-dir", str(root), "--view", "decision-center")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(result.stderr, "")
        view = json.loads(result.stdout)
        self.assertEqual((view["kind"], view["status"], view["evidence_origin"]),
                         ("NEUTRAL_DECISION_CENTER", "INCOMPLETE", "fictional_fixture"))
        self.assertEqual(view["verification"]["observation"], "VERIFIED")

        files = sorted(root.rglob("*.json"))
        report_file = root / "reports" / f"{view['run_id']}.json"
        report = json.loads(report_file.read_bytes())
        self.assertNotIn("verification", report)
        self.assertEqual(report["run_id"], view["run_id"])
        observed = view["verification"]["decision"]
        native = report["targeted_verification"]["A2_with_support"]
        fields = ("decision_id", "action_id", "revision_id", "action_revision", "payload_hash", "status",
                  "effective_at", "knowledge_cutoff_sequence")
        self.assertEqual({key: observed[key] for key in fields}, {key: native[key] for key in fields})
        cut = report["changes"][-1]["observed"]
        self.assertEqual((observed["effective_at"], observed["knowledge_cutoff_sequence"]),
                         (cut["effective_at"], cut["recorded_sequence"]))
        reopened = report["reopen"]["decisions"]["A2_with_support"]
        self.assertNotIn("document_binding", reopened)
        self.assertNotIn("binding_projection_sha256", reopened)
        self.assertNotIn("checks_projection_sha256", reopened)
        self.assertNotIn("check_rules", reopened)
        self.assertNotIn("coverage_projection_sha256", reopened)
        self.assertEqual((observed["decision_id"], view["verification"]["proof_sha256"]),
                         (reopened["decision_id"], reopened["proof_sha256"]))
        self.assertEqual(observed["coverage"]["validated_path_count"], len(native["coverage"]["validated_paths"]))
        history = view["verification"]["history"]
        self.assertEqual(history["status"], "RECORDED_IN_VERIFY")
        self.assertEqual([row["status"] for row in history["entries"]], ["BLOCKED", "REVIEW_REQUIRED"])
        self.assertEqual([[value["code"] for value in row["obligations"]] for row in history["entries"]],
                         [["APPROVAL_REQUIRED", "EVIDENCE_REQUIRED"], ["EVIDENCE_REQUIRED"]])
        approval, evidence = history["entries"][0]["obligations"]
        self.assertEqual((approval["required_roles"], approval["missing_count"]), (["approver"], 1))
        self.assertNotIn("input_slots", approval)
        self.assertEqual(evidence["input_slots"], ["observed"])
        self.assertNotIn("required_roles", evidence)
        self.assertNotIn("missing_count", evidence)
        self.assertEqual(history["entries"][1]["obligations"], [evidence])
        self.assertNotIn("fixture-document-reviewer", json.dumps(history))
        self.assertEqual(observed["obligation_codes"], [])
        binding = view["verification"]["document_binding"]
        self.assertEqual((binding["status"], binding["rule_id"], binding["rule_version"]),
                         ("MATCHED", "exact_document_review", 1))
        self.assertEqual((binding["required_digest"], binding["observed_digest"], binding["source_version_id"]),
                         (DOCUMENT_V2, DOCUMENT_V2, "fixture-document-review-v2"))
        self.assertEqual(binding["decision_id"], observed["decision_id"])
        for prior in history["entries"]:
            binding = prior["document_binding"]
            self.assertEqual((binding["status"], binding["decision_id"], binding["knowledge_cutoff_sequence"]),
                             ("MISSING", prior["decision_id"], prior["knowledge_cutoff_sequence"]))
            self.assertEqual(binding["reason_codes"], ["EVIDENCE_MISSING"])
            self.assertIsNone(binding["required_digest"])
            self.assertIsNone(binding["observed_digest"])
            self.assertIsNone(binding["source_version_id"])

        self.assertEqual([row["knowledge_cutoff_sequence"] for row in history["entries"]], [12, 13])
        self.assertIn("approval_summary", view["verification"])
        summaries = [entry["approval_summary"] for entry in history["entries"]] + [
            view["verification"]["approval_summary"],
        ]
        for summary, decision_record, (outcome, eligible, credited) in zip(
            summaries, [*history["entries"], observed],
            [("FAIL", 0, []), ("PASS", 1, ["approver"]), ("PASS", 1, ["approver"])], strict=True,
        ):
            self.assertEqual(summary, {
                "status": "RECORDED_IN_VERIFY", "decision_id": decision_record["decision_id"],
                "effective_at": decision_record["effective_at"],
                "knowledge_cutoff_sequence": decision_record["knowledge_cutoff_sequence"],
                "rule_id": "reviewer_intent", "rule_version": 1, "check_id": summary["check_id"],
                "outcome": outcome, "minimum": 1, "distinct_eligible_actors": eligible,
                "required_roles": ["approver"], "credited_roles": credited,
            })
        self.assertNotIn("fixture-document-reviewer", result.stdout)
        self.assertNotIn("fixture-document-author", result.stdout)
        self.assertTrue(all("approval_summary" not in item and "approval_projection_sha256" not in item
                            for item in report["reopen"]["decisions"].values()))
        for row, phase in zip(history["entries"], ("A2_without_review_or_approval", "A2_without_review"), strict=True):
            original = report["targeted_verification"][phase]
            self.assertEqual({key: row[key] for key in fields}, {key: original[key] for key in fields})
            self.assertEqual(row["proof_sha256"], report["reopen"]["decisions"][phase]["proof_sha256"])

        traces = view["verification"]["traces"]
        self.assertEqual((traces["status"], traces["reason"]), ("RECORDED_IN_VERIFY", None))
        native_paths = native["coverage"]["validated_paths"]
        aliased_paths = deepcopy(native_paths)
        aliases = {"pg16-fixture-fixture-document-author-v1": "authority-source-1",
                   "pg16-fixture-fixture-document-reviewer-v1": "authority-source-2"}
        for path in aliased_paths:
            for edge in path:
                for endpoint in (edge["source"], edge["target"]):
                    endpoint["id"] = aliases.get(endpoint["id"], endpoint["id"])
        self.assertEqual(traces["paths"], aliased_paths)
        self.assertGreater(len(traces["paths"]), 0)
        store = root / report["store_ref"]["path"]
        before = sha256(store.read_bytes()).hexdigest()
        with VersionedStore._open(store, read_only=True) as connection:
            rows = connection.execute(
                "MATCH (a:Action {workspace_id:$workspace,session_id:$session,scope_id:$scope,action_id:$action})"
                "-[:VERIFIED_BY]->(d:Decision {workspace_id:$workspace,session_id:$session,scope_id:$scope}) "
                "RETURN properties(d) AS record, a.current_decision_id AS pointer "
                "ORDER BY d.decision_sequence LIMIT 4",
                {"workspace": report["workspace_id"], "session": report["session_id"],
                 "scope": report["scope_id"], "action": observed["action_id"]},
            ).data()
        self.assertEqual([row["record"]["decision_sequence"] for row in rows], [1, 2, 3])
        self.assertEqual([row["record"]["decision_id"] for row in rows],
                         [row["decision_id"] for row in history["entries"]] + [observed["decision_id"]])
        self.assertEqual({row["pointer"] for row in rows}, {observed["decision_id"]})
        for row, entry in zip(rows[:2], history["entries"], strict=True):
            original = _read_proof(row["record"])
            self.assertEqual({key: original["record"][key] for key in fields}, {key: entry[key] for key in fields})
            self.assertEqual(original["record"]["decision_sequence"], entry["decision_sequence"])
            self.assertEqual(row["record"]["evaluation_contract_sha256"], entry["proof_sha256"])
            for item, shown in zip(original["obligations"], entry["obligations"], strict=True):
                withheld = {"action_id", "revision_id", "action_revision", "payload_hash"}
                self.assertEqual({key: value for key, value in item.items() if key not in withheld}, shown)
        proof = _read_proof(rows[-1]["record"])
        self.assertEqual(proof["obligations"], [])
        self.assertEqual(proof["record"]["knowledge_cutoff_sequence"], cut["recorded_sequence"])
        self.assertEqual(proof["paths"], [[
            [edge["source"]["label"], edge["source"]["id"], edge["relation"],
             edge["target"]["label"], edge["target"]["id"]] for edge in path
        ] for path in native_paths])
        self.assertEqual(sha256(store.read_bytes()).hexdigest(), before)
        self.assertEqual(report["reopen"]["store_sha256"], before)
        self.assertEqual(view["impact"]["observation"], "UNAVAILABLE")
        self.assertIn("ASSESS_IMPACT_NOT_ADMITTED", view["impact"]["limitations"])
        self.assertEqual(view["revalidation"]["observation"], "UNAVAILABLE")
        self.assertEqual((view["effect_outcome"], view["receipt_observation"], view["experiment"]),
                         ("UNKNOWN", "ABSENT_IN_FIXTURE_SNAPSHOT", "NOT_MEASURED"))
        self.assertEqual(len({path.name for path in files}), 3)
        self.assertEqual(len(list(root.rglob("*.rl"))), 1)

    def test_existing_directory_refuses_replay_and_withholds_decision(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="pg19-occupied-")))
        result = self.run_launcher("--mode", "replay", "--data-dir", str(root), "--view", "decision-center")
        self.assertEqual(result.returncode, 1, result.stderr)
        view = json.loads(result.stdout)
        self.assertEqual(view["status"], "UNAVAILABLE")
        self.assertEqual(view["verification"], {"observation": "UNAVAILABLE"})
        self.assertEqual(list(root.iterdir()), [])

    def test_projection_withholds_a_mismatched_cut_or_session(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-correlation-")))
        project = demo_v2_view.project_neutral_view

        def contrast(report, action, recorded):
            stale = deepcopy(report)
            stale["changes"][-1]["observed"]["recorded_sequence"] += 1
            foreign = deepcopy(report)
            foreign["reopen"]["session_id"] = "0" * 32
            for altered in (stale, foreign):
                summary = project(altered, action, recorded)
                self.assertEqual(summary["verification"], {"observation": "UNAVAILABLE"})
                self.assertEqual(summary["receipt_observation"], "UNAVAILABLE")
            return project(report, action, recorded)

        with patch.object(demo_v2_view, "project_neutral_view", side_effect=contrast):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual((code, result["verification"]["observation"]), (3, "VERIFIED"))

    def test_paths_stay_empty_when_the_reopened_proof_is_missing_or_incoherent(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-path-evidence-")))
        project = demo_v2_view.project_neutral_view

        def contrast(report, action, recorded):
            for proof in (None, "0" * 64):
                altered = deepcopy(report)
                reopened = altered["reopen"]["decisions"]["A2_with_support"]
                reopened["trace_proof_sha256"] = proof
                summary = project(altered, action, recorded)
                traces = summary["verification"]["traces"]
                self.assertEqual((traces["status"], traces["paths"]), ("INCOMPLETE", []))

            for changes in (
                {"validated_paths": ()},
                {"validated_paths": recorded.coverage.validated_paths * 3},
                {"limitations": ("ROUTE_TRUNCATED",)},
            ):
                altered = deepcopy(report)
                decision = replace(recorded, coverage=replace(recorded.coverage, **changes))
                altered["targeted_verification"]["A2_with_support"] = decision.as_report()
                self.assertEqual(project(altered, action, decision)["verification"],
                                 {"observation": "UNAVAILABLE"})
            altered = deepcopy(report)
            paths = ((), *recorded.coverage.validated_paths[1:])
            decision = replace(recorded, coverage=replace(recorded.coverage, validated_paths=paths))
            altered["targeted_verification"]["A2_with_support"] = decision.as_report()
            verification = project(altered, action, decision)["verification"]
            self.assertEqual(verification["traces"],
                             {"status": "INCOMPLETE", "reason": "VERIFY_PATHS_UNPROVEN", "paths": []})
            self.assertEqual(verification["decision"]["coverage"]["validated_path_count"], len(paths))
            return project(report, action, recorded)

        with patch.object(demo_v2_view, "project_neutral_view", side_effect=contrast):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual((code, result["verification"]["traces"]["status"]), (3, "RECORDED_IN_VERIFY"))

    def test_history_withholds_cross_revision_swapped_cuts_and_unproven_obligations(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-verify-history-")))
        project = demo_v2_view.project_neutral_view
        first, second = "A2_without_review_or_approval", "A2_without_review"

        def contrast(report, action, recorded):
            for change in (
                lambda r: r["targeted_verification"][first].update(revision_id="a" * 32),
                lambda r: r["targeted_verification"][first]["obligations"][0].update(reasons=["EVIDENCE_MISSING"]),
                lambda r: r["targeted_verification"][first]["obligations"][0].update(missing_count=2),
                lambda r: r["targeted_verification"][first]["obligations"][0].update(missing_count=True),
                lambda r: r["targeted_verification"][first]["obligations"][0].update(required_roles=["observer"]),
                lambda r: r["targeted_verification"][second]["obligations"][0].update(input_slots=["required"]),
                lambda r: r["targeted_verification"][second]["obligations"][0].pop("input_slots"),
                lambda r: r["targeted_verification"][second].update(knowledge_cutoff_sequence=12),
                lambda r: r["reopen"]["decisions"][second].pop("history_proof_sha256"),
                lambda r: r["reopen"]["decisions"][first].update(current=True),
                lambda r: r["reopen"]["decisions"][first].update(decision_sequence=2),
                lambda r: r["targeted_verification"].update({
                    first: r["targeted_verification"][second], second: r["targeted_verification"][first],
                }),
            ):
                altered = deepcopy(report)
                change(altered)
                verification = project(altered, action, recorded)["verification"]
                self.assertEqual(verification["history"], {"status": "INCOMPLETE", "entries": []})
                self.assertEqual(verification["decision"]["obligation_codes"], [])
            return project(report, action, recorded)

        with patch.object(demo_v2_view, "project_neutral_view", side_effect=contrast):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual((code, result["verification"]["history"]["status"]), (3, "RECORDED_IN_VERIFY"))

    def test_history_rejects_unapproved_details_even_if_the_report_agrees_with_the_proof(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-obligation-allowlist-")))
        project = demo_v2_view.project_neutral_view

        def contrast(report, action, recorded):
            for index, patch_values in (
                (0, {"required_roles": ["approver", "approver"]}),
                (0, {"required_roles": ["fixture-reviewer-hidden"]}),
                (0, {"missing_count": True}),
                (0, {"missing_count": 2}),
                (0, {"missing_count": 0}),
                (0, {"input_slots": ["observed"]}),
                (1, {"input_slots": ["required"]}),
                (1, {"input_slots": ["observed", "observed"]}),
                (1, {"input_slots": ["fictional-private-input"]}),
                (1, {"required_roles": ["approver"]}),
                (1, {"rule_version": 2}),
            ):
                # Both inputs carry the same unsupported metadata. This
                # exercises the display allowlist independently of SHA parity.
                altered = deepcopy(report)
                native = altered["targeted_verification"]["A2_without_review_or_approval"]
                native["obligations"][index].update(patch_values)
                row = native | {
                    key: altered[key] for key in ("workspace_id", "session_id", "scope_id")
                } | {"decision_sequence": 1, "evaluation_contract_sha256": "b" * 64}
                proof = {"record": row, "obligations": list(native["obligations"])}
                self.assertIsNone(demo_v2_view._reopened_history_digest(row, proof, native))
            return project(report, action, recorded)

        with patch.object(demo_v2_view, "project_neutral_view", side_effect=contrast):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual((code, result["verification"]["history"]["status"]), (3, "RECORDED_IN_VERIFY"))

    def test_real_verify_record_distinguishes_a_published_review_of_other_bytes(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-binding-drift-")))
        result, code = replay_fixture_with_mismatched_review(temporary / "new")
        self.assertEqual((code, result["verification"]["decision"]["status"]), (3, "BLOCKED"))
        binding = result["verification"]["document_binding"]
        self.assertEqual((binding["status"], binding["reason_codes"]), ("MISMATCH", ["DRIFT_BINDING_MISMATCH"]))
        self.assertEqual((binding["required_digest"], binding["observed_digest"], binding["source_version_id"]),
                         (DOCUMENT_V2, DOCUMENT_V1, "fixture-document-review-v2"))
        self.assertEqual(result["effect_outcome"], "UNKNOWN")

    def test_document_binding_withholds_changed_proof_or_cut(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-binding-correlation-")))
        project = demo_v2_view.project_neutral_view

        def contrast(report, action, recorded):
            for change in (
                lambda reopen: reopen.pop("document_binding"),
                lambda reopen: reopen["document_binding"].update(observed_digest=DOCUMENT_V1),
                lambda reopen: reopen["document_binding"].update(knowledge_cutoff_sequence=13),
            ):
                altered = deepcopy(report)
                change(altered["reopen"]["decisions"]["A2_with_support"])
                result = project(altered, action, recorded)["verification"]
                self.assertEqual(result["document_binding"], {"status": "INCOMPLETE"})
                self.assertEqual(result["decision"]["status"], "VALIDATED")
                self.assertEqual(result["traces"]["status"], "RECORDED_IN_VERIFY")
            return project(report, action, recorded)

        with patch.object(demo_v2_view, "project_neutral_view", side_effect=contrast):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual((code, result["verification"]["document_binding"]["status"]), (3, "MATCHED"))

    def test_missing_cannot_be_projected_from_a_proof_with_a_source_edge(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-binding-conflict-")))
        read_details = demo_v2_run.read_recorded_verify_details

        def contradict_missing(native, row, proof, decision, **kwargs):
            projected = deepcopy(proof)
            if row["knowledge_cutoff_sequence"] == 12:
                check = next(planned["check"]["id"] for planned in projected["planned_inputs"]
                             if planned["rule_id"] == "exact_document_review")
                projected["expected"].append(["CheckResult", check, "DEPENDS_ON", "SourceVersion",
                                              "fixture-document-review-v2"])
            return read_details(native, row, projected, decision, **kwargs)

        with patch.object(demo_v2_run, "read_recorded_verify_details", side_effect=contradict_missing):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual(code, 3)
        self.assertEqual(result["verification"]["document_binding"]["status"], "MATCHED")
        old = result["verification"]["history"]["entries"]
        self.assertEqual([row["status"] for row in old], ["BLOCKED", "REVIEW_REQUIRED"])
        self.assertEqual([row["document_binding"]["status"] for row in old], ["INCOMPLETE", "MISSING"])

    def test_approval_detail_is_unavailable_without_proof_from_its_cut(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-approval-correlation-")))
        project = demo_v2_view.project_neutral_view

        def contrast(report, action, recorded):
            for alter in (
                lambda row: row.pop("approval_summary"),
                lambda row: row["approval_summary"].update(knowledge_cutoff_sequence=13),
                lambda row: row["approval_summary"].update(distinct_eligible_actors=0),
            ):
                altered = deepcopy(report)
                alter(altered["reopen"]["decisions"]["A2_with_support"])
                view = project(altered, action, recorded)["verification"]
                self.assertEqual(view["approval_summary"], {"status": "UNAVAILABLE"})
                self.assertEqual(view["history"]["entries"][0]["approval_summary"]["outcome"], "FAIL")
                self.assertEqual(view["document_binding"]["status"], "MATCHED")
            return project(report, action, recorded)

        with patch.object(demo_v2_view, "project_neutral_view", side_effect=contrast):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual((code, result["verification"]["approval_summary"]["outcome"]), (3, "PASS"))

    def test_missing_recorded_approval_edge_does_not_hide_document_binding(self):
        temporary = Path(self.enterContext(TemporaryDirectory(prefix="pg19-approval-path-")))
        read_details = demo_v2_run.read_recorded_verify_details

        def omit_edge(native, row, proof, decision, **kwargs):
            projected = deepcopy(proof)
            if row["knowledge_cutoff_sequence"] == 14:
                projected["observed"] = [edge for edge in projected["observed"]
                                         if (edge[0], edge[2], edge[3]) != ("CheckResult", "DEPENDS_ON", "Approval")]
            return read_details(native, row, projected, decision, **kwargs)

        with patch.object(demo_v2_run, "read_recorded_verify_details", side_effect=omit_edge):
            result, code = replay_document(prepare_document_scenario(), temporary / "new", view="decision-center")
        self.assertEqual(code, 3)
        self.assertEqual(result["verification"]["approval_summary"], {"status": "UNAVAILABLE"})
        self.assertEqual(result["verification"]["document_binding"]["status"], "MATCHED")

    def test_plan_keeps_its_existing_shape(self):
        result = self.run_launcher("--mode", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "PLAN_ONLY")


class NativeCheckProjectionTests(unittest.TestCase):
    def test_summary_requires_both_original_bodies_in_the_order_of_the_native_proof(self):
        decision = {
            "action_id": "a" * 32, "revision_id": "b" * 32, "action_revision": 2, "payload_hash": "c" * 64,
            "decision_id": "d" * 32, "effective_at": "2026-11-22T12:00:00Z", "knowledge_cutoff_sequence": 14,
            "checks": [{"outcome": "PASS", "reason_codes": []}, {"outcome": "PASS", "reason_codes": ["REVIEWED"]}],
        }
        proof_sha = "e" * 64
        row = decision | {"evaluation_contract_sha256": proof_sha}
        proof = {"checks": [["1" * 64, "a" * 64], ["2" * 64, "b" * 64]]}
        rules = [{"rule_id": "exact_document_review", "rule_version": 1},
                 {"rule_id": "reviewer_intent", "rule_version": 1}]
        by_id = dict(zip(("1" * 64, "2" * 64), zip(decision["checks"], rules, strict=True), strict=True))
        summary = demo_v2_binding._checks_projection(row, proof, decision, by_id)
        reopened = summary | {"proof_sha256": proof_sha}
        self.assertEqual(demo_v2_binding.recorded_check_rules(reopened, decision), rules)
        swapped = decision | {"checks": decision["checks"][::-1]}
        self.assertIsNone(demo_v2_binding.recorded_check_rules(reopened, swapped))
        self.assertIsNone(demo_v2_binding.recorded_check_rules(reopened, decision | {"knowledge_cutoff_sequence": 13}))
        self.assertIsNone(demo_v2_binding.recorded_check_rules({"proof_sha256": proof_sha}, decision))
        for malformed in (rules[::-1], [rules[0], rules[0]], [rules[0]], [rules[0] | {"rule_version": True}, rules[1]]):
            with self.subTest(rules=malformed):
                self.assertIsNone(demo_v2_binding.recorded_check_rules(reopened | {"check_rules": malformed}, decision))
        self.assertEqual(demo_v2_binding._checks_projection(row, proof, swapped, by_id), {})
        self.assertEqual(demo_v2_binding._checks_projection(row, proof, decision, {"1" * 64: by_id["1" * 64]}), {})

    def test_summary_corroborates_native_incomplete_coverage(self):
        proof_sha = "e" * 64
        row = {
            "action_id": "a" * 32, "revision_id": "b" * 32, "action_revision": 2, "payload_hash": "c" * 64,
            "decision_id": "d" * 32, "effective_at": "2026-11-22T12:00:00Z", "knowledge_cutoff_sequence": 13,
            "workspace_id": "fixture", "session_id": "document-session", "scope_id": "DOCUMENTS",
            "coverage_status": "INCOMPLETE", "evaluation_contract_sha256": proof_sha,
        }
        proof = {"record": row, "limitations": ["EVIDENCE_MISSING"], "paths": []}
        fingerprint = demo_v2_binding._coverage_projection_digest(row, proof)
        self.assertIsNotNone(fingerprint)
        reopened = {"proof_sha256": proof_sha, "coverage_projection_sha256": fingerprint}
        summary = {"status": "INCOMPLETE", "limitations": ["EVIDENCE_MISSING"], "validated_path_count": 0}
        self.assertTrue(demo_v2_binding.recorded_coverage_matches(reopened, row, summary))
        self.assertFalse(demo_v2_binding.recorded_coverage_matches(
            reopened, row | {"knowledge_cutoff_sequence": 14}, summary,
        ))
        self.assertIsNone(demo_v2_binding._coverage_projection_digest(
            row, proof | {"limitations": []},
        ))


if __name__ == "__main__":
    unittest.main()
