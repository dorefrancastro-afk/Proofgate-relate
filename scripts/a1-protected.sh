#!/usr/bin/env bash
# Install the committed candidate and run the protected purchasing demo in a fresh sandbox.
set -euo pipefail
umask 077

if [[ $# -lt 1 || $# -gt 2 || ( $# == 2 && $2 != --prepare-only ) ]]; then
  printf '%s\n' 'Usage: bash scripts/a1-protected.sh NEW_RUN_DIR [--prepare-only]' >&2
  exit 2
fi
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
commit=$(git -C "$repo" rev-parse --verify HEAD)
tree=$(git -C "$repo" rev-parse --verify "$commit^{tree}")
mkdir -m 700 -- "$1"
run=$(cd -- "$1" && pwd -P)
installed="$run/installed"
source="$installed/source"
mkdir -m 700 -- "$installed" "$source" "$installed/state" "$installed/home" "$installed/tmp"
git -C "$repo" --no-replace-objects archive "$commit" -- app/src app/fixtures/packs/compras/3 \
    pg03/fixtures requirements.lock docs/a1-close/requirements.txt packaging/local/v2_launch.py \
    packaging/local/ejecutar-demo-aislada.sh | tar -x -C "$source"
python3.12 -m venv "$installed/venv"
python="$installed/venv/bin/python"
wheel_args=()
if [[ -n ${PROOFGATE_WHEELHOUSE:-} ]]; then
  wheel_args+=(--no-index --find-links "$(realpath -e -- "$PROOFGATE_WHEELHOUSE")")
fi
"$python" -I -B -m pip --isolated install --no-cache-dir --require-hashes --only-binary=:all: --no-deps \
  "${wheel_args[@]}" -r "$source/docs/a1-close/requirements.txt" > "$run/install.log"
"$python" -I -B -m pip --isolated check >> "$run/install.log"
lock_sha=$(sha256sum < "$source/requirements.lock" | cut -d' ' -f1)
printf '{"version":1,"commit":"%s","tree":"%s","lock_sha256":"%s"}\n' "$commit" "$tree" "$lock_sha" \
  > "$installed/installation.json"

cat > "$installed/proofgate-a1" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
exec env -i PATH=/usr/bin:/bin HOME="$root/home" TMPDIR="$root/tmp" LANG=C.UTF-8 TZ=UTC \
  "$root/venv/bin/python" -I -B "$root/source/packaging/local/v2_launch.py" a1-local "$@"
SHIM
chmod 700 "$installed/proofgate-a1"
"$python" -I -B "$source/packaging/local/v2_launch.py" --mode preflight --lock-sha256 "$lock_sha" > "$run/preflight.json"
printf '%s\n' "$commit" > "$run/commit.txt"
if [[ ${2:-} == --prepare-only ]]; then
  cat "$run/preflight.json"
  exit
fi
bash "$source/packaging/local/ejecutar-demo-aislada.sh" "$installed" "$run/demo"
(
  cd -- "$run"
  sha256sum -- commit.txt preflight.json demo/namespace-exterior.txt demo/resultados.json demo/relate/*.rl > SHA256SUMS
  sha256sum -c SHA256SUMS
)
