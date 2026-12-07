"""Verify the passive launcher and benchmark reader with in-memory trial fixtures."""

from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import BytesIO, TextIOWrapper
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from proofgate import demo_v2, demo_v2_run
from proofgate_benchmark.v2_board import board_benchmark
from proofgate_benchmark.v2_comparability import prepare_comparable_inputs
from proofgate_benchmark.v2_result_contract import trial_rows_sha256

from test_pg22_v2_summary import CANDIDATE, CUT, TREE, encode, fixture_artifacts, rows_for
from test_pg24_local_board import LOCK, ROOT, launcher_module


def view_fixture():
    decision = {
        "action_id": "a" * 32, "revision_id": "b" * 32, "payload_hash": "c" * 64, "action_revision": 2,
        "decision_id": "d" * 32, "effective_at": CUT, "knowledge_cutoff_sequence": 5, "status": "VALIDATED",
        "coverage": {"status": "COMPLETE", "limitations": [], "validated_path_count": 0},
        "checks": [{"outcome": "PASS", "reason_codes": []}], "obligation_codes": [],
    }
    return {"kind": "NEUTRAL_DECISION_CENTER", "evidence_origin": "fictional_fixture", "status": "INCOMPLETE",
            "verification": {"observation": "VERIFIED", "decision": decision, "proof_sha256": "e" * 64},
            "experiment": "NOT_MEASURED"}


class PinnedLocalBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="pg22-board-"))).resolve()
        self.view = view_fixture()
        self.evidence = self.root / "benchmark"
        blob_path = self.evidence / "blobs"
        blob_path.mkdir(parents=True)
        manifest, blobs, inputs, verdicts, affected = fixture_artifacts(lock_bytes=(ROOT / "requirements.lock").read_bytes())
        self.manifest = manifest
        input_sha = sha256(manifest).hexdigest()
        plan = prepare_comparable_inputs(manifest, expected_manifest_sha256=input_sha, candidate_sha=CANDIDATE,
                                         tree_sha=TREE, blobs=blobs)
        for key, raw in blobs.items():
            (blob_path / key).write_bytes(raw)
        (self.evidence / "inputs.json").write_bytes(manifest)
        self.rows = tuple(encode(row) for row in rows_for(plan, inputs, verdicts, affected))
        self.review = {"schema_version": "proofgate.benchmark.board-review.v2.1", "run_id": "fictional-board-run",
                       "candidate_sha": CANDIDATE, "tree_sha": TREE, "lock_sha256": LOCK,
                       "input_manifest_sha256": input_sha, "oracle_sha256": plan.plan.pins.oracle_sha256,
                       "effective_at": CUT, "knowledge_cutoff_sequence": 5}
        self.fixture_sha = plan.plan.pins.fixture_sha256
        self.seal(self.rows)

    def seal(self, rows):
        (self.evidence / "observations.jsonl").write_bytes(b"\n".join(rows) + (b"\n" if rows else b""))
        declared = encode(self.review | {"raw_set_sha256": trial_rows_sha256(rows)})
        (self.evidence / "review.json").write_bytes(declared)
        self.pin = sha256(declared).hexdigest()

    def read(self, **overrides):
        return board_benchmark(self.evidence, **({
            "review_sha256": self.pin, "candidate_sha": CANDIDATE, "tree_sha": TREE, "lock_sha256": LOCK,
            "fixture_sha256": self.fixture_sha, "view": self.view,
        } | overrides))

    def launch(self, *, with_evidence=True):
        launcher = launcher_module()
        output = TextIOWrapper(BytesIO(), encoding="utf-8")
        self.addCleanup(output.close)
        unopened = self.root / "must-not-exist"
        args = ["--lock-sha256", LOCK, "--mode", "replay", "--view", "decision-center", "--local-board",
                "--data-dir", str(unopened)]
        if with_evidence:
            args += ["--benchmark-evidence", str(self.evidence), "--benchmark-review-sha256", self.pin,
                     "--candidate-sha", CANDIDATE, "--candidate-tree", TREE]
        with (patch.object(launcher, "_preflight", return_value=(ROOT / "app/src", {})),
              patch.object(demo_v2, "prepare_document_scenario", autospec=True) as scenario,
              patch.object(demo_v2_run, "replay_document", autospec=True, return_value=(deepcopy(self.view), 3)) as replay,
              redirect_stdout(output)):
            result = launcher.main(args)
        replay.assert_called_once_with(scenario.return_value, unopened, view="decision-center")
        self.assertEqual(result, 3)
        self.assertFalse(unopened.exists())
        output.flush()
        html = output.buffer.getvalue().decode("utf-8")
        payload = re.search(r"^const view = JSON[.]parse[(](.*)[)];$", html, re.MULTILINE)[1]
        return html, json.loads(json.loads(payload))

    def test_launcher_presents_pinned_same_cut_summary(self):
        html, view = self.launch()
        experiment = view["experiment"]
        self.assertEqual(experiment["status"], "DOCUMENTARY_OBSERVATIONS")
        self.assertEqual(experiment["knowledge_cutoff_sequence"], 5)
        (cell,) = experiment["cells"]
        self.assertEqual((cell["attempted_slots"], cell["valid_slots"], cell["failed_slots"]), (11, 6, 0))
        self.assertEqual(cell["arms"]["B1"]["agreement"], {"numerator": 400, "denominator": 400})
        self.assertEqual(cell["arms"]["B1"]["improper_execution"], {"numerator": 0, "denominator": 4})
        self.assertGreater(int(cell["arms"]["P"]["total_wall_p95_ns"]), int(cell["arms"]["B1"]["total_wall_p95_ns"]))
        self.assertNotIn("fixture-doc-", html)
        _, without = self.launch(with_evidence=False)
        self.assertEqual(without["experiment"], "NOT_MEASURED")
        self.assertEqual(self.view["experiment"], "NOT_MEASURED")

    def test_binding_requires_custodied_review_pin_matching_stage_fixture_and_cut(self):
        later = deepcopy(self.view)
        later["verification"]["decision"]["knowledge_cutoff_sequence"] = 6
        for override in ({"view": later}, {"candidate_sha": "f" * 40}, {"tree_sha": "f" * 40},
                         {"review_sha256": "f" * 64}, {"fixture_sha256": "f" * 64}, {"lock_sha256": "f" * 64}):
            with self.subTest(override=override):
                self.assertEqual(self.read(**override), "NOT_MEASURED")

    def test_altered_inputs_or_rows_and_empty_evidence_are_not_measured(self):
        (self.evidence / "inputs.json").write_bytes(self.manifest + b" ")
        self.assertEqual(self.launch()[1]["experiment"], "NOT_MEASURED")
        (self.evidence / "inputs.json").write_bytes(self.manifest)
        (self.evidence / "observations.jsonl").write_bytes(b"{}\n")
        self.assertEqual(self.read(), "NOT_MEASURED")
        self.seal(())
        self.assertEqual(self.read(), "NOT_MEASURED")

    def test_raw_rows_from_other_cut_do_not_contribute_counts(self):
        changed = []
        for raw in self.rows:
            row = json.loads(raw)
            row["observed_inputs"]["knowledge_cutoff_sequence"] = 6
            changed.append(encode(row))
        self.seal(tuple(changed))
        self.assertEqual(self.read(), "NOT_MEASURED")

    def test_disagreement_stays_visible_without_performance_or_missing_denominators(self):
        row = next(row for row in map(json.loads, self.rows)
                   if row["position"]["strategy"] == "B1" and not row["position"]["warmup"])
        row["observed"]["attempts"][0]["decision_status"] = "VALIDATED"
        self.seal((encode(row),))
        html, view = self.launch()
        (cell,) = view["experiment"]["cells"]
        self.assertTrue(cell["critical"])
        self.assertEqual(cell["arms"]["B1"]["agreement"], {"numerator": 99, "denominator": 100})
        self.assertIsNone(cell["arms"]["B1"]["total_wall_p95_ns"])
        self.assertTrue(all(value is None for value in cell["arms"]["B2"].values()))
        if os.environ.get("PROOFGATE_PG22_TEST_PAGES"):
            directory = Path(os.environ["PROOFGATE_PG22_TEST_PAGES"])
            with (directory / "discordant.html").open("x", encoding="utf-8") as stream:
                stream.write(html)
            unmeasured, _ = self.launch(with_evidence=False)
            with (directory / "unmeasured.html").open("x", encoding="utf-8") as stream:
                stream.write(unmeasured)
            self.seal(self.rows)
            measured, _ = self.launch()
            with (directory / "documentary.html").open("x", encoding="utf-8") as stream:
                stream.write(measured)


if __name__ == "__main__":
    unittest.main()
