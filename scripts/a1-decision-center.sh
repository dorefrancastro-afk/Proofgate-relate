#!/usr/bin/env bash
# Serve the interactive and frozen Taller Norte views from one clean replay installation.
set -euo pipefail
umask 077
if [[ $# != 1 ]]; then
    printf '%s\n' 'Usage: bash scripts/a1-decision-center.sh NEW_RUN_DIR' >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
bash "$repo/scripts/a1-purchases.sh" "$1"
run=$(cd -- "$1" && pwd -P)
export PYTHONPATH="$repo/app/src"
python="$run/venv/bin/python"
session=$("$python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["closed"]["session_id"])' "$run/milestone.json")
live_port=${PROOFGATE_LIVE_PORT:-3002}
frozen_port=${PROOFGATE_FROZEN_PORT:-3003}

"$python" -B -m proofgate.a1_purchases_cli --data-dir "$run/live" serve --port "$live_port" > "$run/live.log" 2>&1 &
live_pid=$!
"$python" -B -m proofgate.a1_purchases_cli --data-dir "$run/data" serve --frozen --port "$frozen_port" > "$run/frozen.log" 2>&1 &
frozen_pid=$!
trap 'kill "$live_pid" "$frozen_pid" 2>/dev/null || true' EXIT
trap 'exit 0' INT TERM

printf '\nInteractive: http://127.0.0.1:%s/\n' "$live_port"
printf 'Frozen: http://127.0.0.1:%s/?session=%s\n' "$frozen_port" "$session"
wait -n "$live_pid" "$frozen_pid"
