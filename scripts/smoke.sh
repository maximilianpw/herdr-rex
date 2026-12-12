#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release --locked
rex=${REX_BIN:-$(command -v rex || true)}
: "${rex:?put rex on PATH or set REX_BIN}"
herdr=${HERDR_BIN:-$(command -v herdr || true)}
if [[ -z $herdr ]]; then
  herdr=$(nix build github:ogulcancelik/herdr/v0.9.5 --no-link --print-out-paths)/bin/herdr
fi
root=$(mktemp -d /tmp/herdr-rex-XXXXXXXX)
export HOME="$root" XDG_RUNTIME_DIR="$root/run" XDG_CONFIG_HOME="$root/config"
export XDG_STATE_HOME="$root/state" XDG_DATA_HOME="$root/data" TMPDIR="$root"
mkdir -m 700 "$XDG_RUNTIME_DIR"
isolated=(env -i HOME="$HOME" XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" XDG_CONFIG_HOME="$XDG_CONFIG_HOME"
  XDG_STATE_HOME="$XDG_STATE_HOME" XDG_DATA_HOME="$XDG_DATA_HOME" TMPDIR="$TMPDIR"
  XDG_CACHE_HOME="$root/cache" HERDR_SESSION="herdr-rex-test-${root##*-}" HERDR_BIN_PATH="$herdr"
  PATH="$PATH" SHELL="$(command -v bash)" TERM=xterm-256color)
cleanup() {
  "${isolated[@]}" "$herdr" server stop || true
  if [[ -n ${server_pid:-} ]]; then
    wait "$server_pid" || true
  fi
  "${isolated[@]}" "$rex" server stop || true
  rm -rf -- "$root"
}
trap cleanup EXIT
"${isolated[@]}" "$rex" server start --extra-listen http://127.0.0.1:0 --allow-anonymous
"${isolated[@]}" setsid "$herdr" server >"$root/herdr.log" 2>&1 &
server_pid=$!
for _ in {1..100}; do
  if "${isolated[@]}" "$herdr" workspace list >/dev/null 2>&1; then break; fi
  sleep .05
done
"${isolated[@]}" "$herdr" workspace list >/dev/null || { cat "$root/herdr.log"; exit 1; }
"${isolated[@]}" python3 scripts/smoke.py "$rex"
