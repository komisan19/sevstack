#!/usr/bin/env sh
set -eu

PLUGIN_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CACHE_ROOT="${PLUGIN_DATA:-${XDG_CACHE_HOME:-$HOME/.cache}/sevstack}"
BIN_DIR="$CACHE_ROOT/bin"
BIN="$BIN_DIR/sevstack-gate"

needs_build=0
if [ ! -x "$BIN" ]; then
  needs_build=1
else
  for src in "$PLUGIN_DIR"/cmd/sevstack-gate/*.go "$PLUGIN_DIR"/internal/gate/*.go "$PLUGIN_DIR"/internal/gate/ui.html; do
    if [ -e "$src" ] && [ "$src" -nt "$BIN" ]; then
      needs_build=1
      break
    fi
  done
fi

if [ "$needs_build" -eq 1 ]; then
  if command -v go >/dev/null 2>&1; then
    mkdir -p "$BIN_DIR"
    (cd "$PLUGIN_DIR" && GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go build -o "$BIN" ./cmd/sevstack-gate >/dev/null 2>&1) || true
  fi
fi

if [ ! -x "$BIN" ]; then
  if command -v sevstack-gate >/dev/null 2>&1; then
    BIN="$(command -v sevstack-gate)"
  else
    if [ "${1:-}" = "lifecycle-hook" ]; then
      printf '{}\n'
      exit 0
    fi
    echo "error: sevstack-gate binary is unavailable and Go toolchain was not found" >&2
    exit 1
  fi
fi

exec "$BIN" "$@"
