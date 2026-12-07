#!/usr/bin/env bash
# Rebuild, qualify and exercise the complete private candidate from a clean checkout.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
  echo 'Usage: bash scripts/fc-verify.sh NEW_EVIDENCE_DIRECTORY' >&2
  exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"
bash scripts/ce-verify.sh "$1"
out=$(cd -- "$1" && pwd -P)
native="$out/qualification/native-install/venv/bin/python"
export PYTHONPATH="$root:$root/app/src:$root/tests"

closure="$out/closure"
mkdir -m 700 "$closure"

python3 -B web/relate-demo/tests/domain_browser.py "$closure/domain-browser" > "$closure/domain-browser.log" 2>&1 &
browser_pid=$!
python3 -B web/relate-demo/tests/domain_artifacts.py "$closure/domain-displays.json" > "$closure/domain-displays.log" 2>&1 &
display_pid=$!
"$native" -B scripts/fc_domain_capture.py "$closure/native" > "$closure/native.log" 2>&1 &
native_pid=$!
"$native" -B scripts/fc_dependency_evidence.py --with-gateway "$closure/transitive" > "$closure/transitive.log" 2>&1 &
dependencies_pid=$!
"$native" -B scripts/equivalent_engines.py "$closure/equivalent" > "$closure/equivalent.log" 2>&1 &
benchmark_pid=$!

status=0
for check in "$browser_pid" "$display_pid" "$native_pid" "$dependencies_pid" "$benchmark_pid"; do
  wait "$check" || status=1
done
if (( status )); then
  echo "A final closure check failed. See $closure." >&2
  exit "$status"
fi
git diff --exit-code HEAD
printf 'Final closure checks passed at %s\n' "$(cat "$out/candidate.sha")"
