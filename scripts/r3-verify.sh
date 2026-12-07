#!/usr/bin/env bash
# Qualify the browser build and the native decision oracle in a fresh checkout.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
  echo "Usage: bash scripts/r3-verify.sh NEW_EVIDENCE_DIRECTORY" >&2
  exit 2
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
mkdir -m 700 -- "$1"
out=$(cd -- "$1" && pwd -P)
cd "$root"
git rev-parse HEAD > "$out/candidate.sha"
git diff --quiet HEAD
export PYTHONPATH="$root:$root/app/src:$root/tests"
bash scripts/a1-purchases.sh "$out/native-install" > "$out/python-install.log" 2>&1
native="$out/native-install/venv/bin/python"
(
  cd web/relate-demo
  npm ci --ignore-scripts --no-audit --no-fund
  npm run build
  npm test
  python3 -B tests/autoprueba.py
) > "$out/build.log" 2>&1

"$native" -B web/relate-demo/tests/collect_python.py "$out/python" > "$out/python.log" 2>&1 &
native_pid=$!
(
  python3 -B web/relate-demo/tests/browser_suite.py "$out/browser"
  python3 -B web/relate-demo/tests/ui_quality.py "$out/ui-quality.json"
) > "$out/browser.log" 2>&1 &
browser_pid=$!
"$native" -I -B - "$root" > "$out/regressions.log" 2>&1 <<'PY' &
from pathlib import Path
import sys
import unittest

root = Path(sys.argv[1])
sys.path[:0] = [str(root), str(root / "app/src"), str(root / "tests")]
unittest.main(module=None, argv=["unittest", "discover", "-s", str(root / "tests"), "-v"])
PY
regression_pid=$!

status=0
wait "$native_pid" || status=1
wait "$browser_pid" || status=1
wait "$regression_pid" || status=1
if (( status )); then
  echo "A collector or regression failed. See $out." >&2
  exit "$status"
fi
python3 -B web/relate-demo/tests/verificar_116.py "$out/python/python.csv" "$out/browser/wasm.csv" |
  tee "$out/parity.txt"
python3 -B - "$out" <<'PY'
from pathlib import Path
from sys import argv
import csv

root = Path(argv[1])
def rows(path):
    with path.open() as stream:
        return list(csv.DictReader(stream))
a = rows(root / "python/python-extra.csv")
b = rows(root / "browser/wasm-extra.csv")
assert len(a) == len(b) == 24 and a == b
assert all(row["effects"] == row["receipts"] == "0" for row in a)
(root / "exploratory-parity.txt").write_text("24/24 additional order observations match in both engines.\n")
PY
(cd web/relate-demo/dist && sha256sum --check SHA256SUMS) > "$out/dist-check.txt"
cp web/relate-demo/dist/SHA256SUMS "$out/dist.sha256"
printf 'R3 verified at %s\n' "$(cat "$out/candidate.sha")"
