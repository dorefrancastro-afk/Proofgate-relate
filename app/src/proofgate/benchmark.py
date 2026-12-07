"""Compare the three local ProofGate policies on authenticated fictional inputs."""

from argparse import ArgumentParser
import json
from pathlib import Path

from proofgate_benchmark.runner import benchmark


def main(argv=None):
    parser = ArgumentParser(prog="proofgate benchmark", description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--candidate-manifest", type=Path, required=True)
    parser.add_argument("--base-seal", type=Path, required=True)
    parser.add_argument("--critical-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = benchmark(args.config, args.output, args.candidate_manifest, args.base_seal,
                           critical_only=args.critical_only)
        reply = {key: result[key] for key in ("status", "run_id", "samples", "failed_samples")}
    except (OSError, ValueError, KeyError) as error:
        reply = {"status": "error", "code": type(error).__name__}
    print(json.dumps(reply, sort_keys=True))
    return int(reply["status"] == "error")


if __name__ == "__main__":
    raise SystemExit(main())
