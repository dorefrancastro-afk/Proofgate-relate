"""Audit the published eight FC-03 runs against independently computed fixture expectations."""

from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from unittest import TestCase

from proofgate_benchmark.equivalent.model import action_count, digest, expected, trace_oracle


DATA = Path(__file__).resolve().parents[1] / "docs" / "competitive" / "data"


class EquivalentEngineEvidenceTests(TestCase):
    def test_matched_raw_runs_and_historical_oracles(self):
        report = json.loads((DATA / "equivalent-engines.json").read_text())
        self.assertEqual([cell["nodes"] for cell in report["cells"]], [100, 1000, 10000, 100000])
        for cell in report["cells"]:
            total = action_count(cell["nodes"])
            selected = list(range(0, total, 8))
            self.assertEqual((cell["actions"], cell["affected"]), (total, len(selected)))
            self.assertEqual(cell["sha256"]["selection_sha256"], digest(selected))
            self.assertEqual(
                cell["sha256"]["decisions_sha256"], digest({a: expected(a, 2) for a in range(total)})
            )
            self.assertEqual(
                cell["sha256"]["replacement_decisions_sha256"],
                digest({a: expected(a, 3) for a in range(total)}),
            )
            for engine in ("relate", "sqlite"):
                name = f"{cell['nodes']}-{engine}.json"
                data = (DATA / "equivalent-engine-raw" / name).read_bytes()
                raw = json.loads(data)
                with self.subTest(nodes=cell["nodes"], engine=engine):
                    self.assertEqual(sha256(data).hexdigest(), cell["raw_sha256"][engine])
                    self.assertEqual({k: raw[k] for k in cell["sha256"]}, cell["sha256"])
                    self.assertEqual(
                        {k: median(v) / 1e6 for k, v in raw["durations_ns"].items()},
                        cell["engines"][engine]["median_ms"],
                    )
                    self.assertEqual(
                        raw["trace"], [trace_oracle(r["action"], r["cut"]) for r in raw["trace"]]
                    )
                    self.assertEqual(raw["trace_sha256"], digest(raw["trace"]))
                    self.assertEqual(raw["ledger_sha256"], digest(raw["ledger"]))
                    self.assertEqual(raw["process_restart"]["ledger_sha256"], raw["ledger_sha256"])
                    self.assertEqual(
                        raw["process_restart"]["replacements"],
                        [["p2", "p1"], ["v-0-2", "v-0-1"], ["v-0-3", "v-0-2"]],
                    )
                    self.assertEqual(
                        [r["reason"] for r in raw["calls"]],
                        [
                            "DENIED",
                            "UNAUTHORIZED",
                            "BINDING_MISMATCH",
                            "ROLLBACK",
                            "CREATED",
                            "KEY_CONFLICT",
                            "CREATED",
                            "EXISTING",
                            "DENIED",
                            "EXISTING",
                        ],
                    )
                    self.assertEqual([len(x) for x in raw["ledger"]], [2, 2, 9])
                    self.assertEqual(raw["calls"][6]["receipt"], raw["calls"][9]["receipt"])
