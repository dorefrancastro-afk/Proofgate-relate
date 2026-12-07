#!/usr/bin/env bash
set -euo pipefail
umask 077
if (( $# != 2 )); then
  printf '%s\n' 'Uso: bash ejecutar-demo-aislada.sh INSTALACION SALIDA_NUEVA' >&2
  exit 2
fi
installed=$(realpath -e -- "$1")
output=$(realpath -m -- "$2")
test -x "$installed/proofgate-a1"
test -x /usr/bin/bwrap
test "$(id -u)" != 0
case "$output/" in ("$installed/"*) exit 2 ;; esac
python=$(realpath -e -- "$installed/venv/bin/python")
runtime=$(dirname "$(dirname "$python")")
case "$installed/" in ("$runtime/"*) exit 2 ;; esac
test -r "$runtime/lib/python3.12/os.py"
bindings=()
case "$runtime" in
  (/usr|/usr/*) ;;
  (/*) bindings=(--ro-bind "$runtime" "$runtime") ;;
esac
mkdir -m700 -- "$output"
mkdir -m700 -- "$output/home"
readlink /proc/self/ns/net > "$output/namespace-exterior.txt"
/usr/bin/bwrap --unshare-net --unshare-pid --unshare-ipc --cap-drop ALL --die-with-parent \
  --clearenv --setenv HOME "$output/home" --setenv PATH /usr/bin:/bin \
  --setenv LD_LIBRARY_PATH "$runtime/lib" \
  --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
  --ro-bind /etc/os-release /etc/os-release --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
  "${bindings[@]}" --ro-bind "$installed" "$installed" --bind "$output" "$output" \
  --proc /proc --dev /dev --tmpfs /tmp --chdir "$output" \
  "$installed/proofgate-a1" demo-only --data-dir "$output/relate" | tee "$output/resultados.json"
