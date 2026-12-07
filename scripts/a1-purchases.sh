#!/usr/bin/env bash
# Install and run the private Taller Norte replay in a new directory.
set -euo pipefail
umask 077

if [[ $# != 1 ]]; then
  echo "Usage: bash scripts/a1-purchases.sh NEW_RUN_DIR" >&2
  exit 2
fi

source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
mkdir -m 700 -- "$1"
run=$(cd -- "$1" && pwd -P)
python3.12 -m venv "$run/venv"
python="$run/venv/bin/python"
install_args=()
if [[ -n ${PROOFGATE_WHEELHOUSE:-} ]]; then
  install_args+=(--no-index --find-links "$PROOFGATE_WHEELHOUSE")
fi
"$python" -m pip --isolated install --require-hashes --only-binary=:all: --no-deps \
  "${install_args[@]}" -r "$source_root/docs/a1-close/requirements.txt" > "$run/install.log"
"$python" -m pip check >> "$run/install.log"

export PYTHONPATH="$source_root/app/src"
"$python" -B -m proofgate.a1_purchases_cli --data-dir "$run/data" milestone --with-replacement > "$run/milestone.json"
(
  cd -- "$run"
  sha256sum -- milestone.json data/*.rl > SHA256SUMS
  sha256sum --check SHA256SUMS
)
git -C "$source_root" rev-parse HEAD > "$run/commit.txt"
uname -smr > "$run/platform.txt"
"$python" --version >> "$run/platform.txt"
printf '%s\n' "Replay evidence: $run/milestone.json"
