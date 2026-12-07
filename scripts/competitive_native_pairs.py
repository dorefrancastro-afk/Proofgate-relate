"""Compare exhaustive and selective native ProofGate with the independently fixed PG03 cases."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from proofgate.replay_seed import load_fixture
from proofgate_benchmark.cases import critical_cases
from proofgate_benchmark.checks import compare_trial
from proofgate_benchmark.native import run_native


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    bundle = load_fixture()
    for case in critical_cases(bundle.oracle):
        for strategy in ("P", "B1"):
            with TemporaryDirectory() as tmp:
                row = run_native(Path(tmp) / "run", strategy, case)
            row["differences"] = compare_trial(case, row)
            (args.output / f"native-{case.case_id}-{strategy}.json").write_text(json.dumps(row, indent=2) + "\n")
            assert not row["differences"], (case.case_id, strategy, row["differences"])


if __name__ == "__main__":
    main()
