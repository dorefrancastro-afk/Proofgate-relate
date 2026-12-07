#!/usr/bin/env bash
# Rebuild and exercise the candidate from a clean checkout using public dependencies.
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
  echo 'Usage: bash scripts/ce-verify.sh NEW_EVIDENCE_DIRECTORY' >&2
  exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
test -z "$(git -C "$root" status --porcelain)"
mkdir -m 700 -- "$1"
out=$(cd -- "$1" && pwd -P)
cd "$root"
git rev-parse HEAD > "$out/candidate.sha"
bash scripts/r3-verify.sh "$out/qualification"
native="$out/qualification/native-install/venv/bin/python"
export PYTHONPATH="$root:$root/app/src:$root/tests"

"$native" -B -m proofgate.jury_agent --mode offline --data-dir "$out/held" > "$out/held.json"
"$native" -B -m proofgate.jury_agent --mode offline --fixture-approval \
  --data-dir "$out/authorized" > "$out/authorized.json"
"$native" -B scripts/ce_public_evidence.py --output "$out/native-cases.json" --graph-dir "$out/native-graphs"
cmp docs/competitive/results/native-cases.json "$out/native-cases.json"
"$native" -B scripts/competitive_benchmark.py "$out/benchmark" > "$out/benchmark.log"
"$native" -B scripts/competitive_scale.py "$out/benchmark/scale.json" > "$out/scale.log"
"$native" -B scripts/verify_competitive_benchmark.py "$out/benchmark" > "$out/benchmark-check.txt"
"$native" -B scripts/competitive_native_pairs.py "$out/native-pairs" > "$out/native-pairs.log"
(cd docs/jury && sha256sum --check SHA256SUMS) > "$out/graphs-check.txt"

"$native" -I -B - "$out" <<'PY'
import json
from pathlib import Path
from sys import argv

root = Path(argv[1])
def read(name):
    return json.loads((root / name).read_bytes())

held = read("held.json")
assert held["mode"] == "offline" and held["direct_agent_attempt"] == "UNAUTHORIZED"
assert held["ledger"]["effect_count"] == held["ledger"]["receipt_count"] == 0
authorized = read("authorized.json")
assert authorized["mode"] == "offline" and authorized["status"] == "executed"
assert authorized["outcomes"] == ["CREATED", "EXISTING", "EXISTING"]
assert authorized["ledger"]["effect_count"] == authorized["ledger"]["receipt_count"] == 1
for profile in (held, authorized):
    assert profile["provider_requests"] == 0

observed = read("benchmark/architecture-summary.json")["arms"]
for arm in "CD":
    assert observed[arm]["correct_decisions"] == observed[arm]["attempts"]
    assert observed[arm]["unauthorized_effects"] == observed[arm]["duplicate_effects"] == 0
    assert observed[arm]["dependency"]["hits"] == observed[arm]["dependency"]["selected"] == observed[arm]["dependency"]["expected"]

print("Native gate, recovered receipt, and equivalent controlled benchmark arms verified.")
PY

cp -R -- web/relate-demo/dist "$out/dist"
(cd "$out/dist" && sha256sum --check SHA256SUMS) > "$out/dist-check.txt"
git diff --exit-code HEAD
printf 'Competitive candidate verified at %s\n' "$(cat "$out/candidate.sha")"
