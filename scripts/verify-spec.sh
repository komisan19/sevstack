#!/usr/bin/env sh
set -eu

# Runs Quint formal specification checks (when quint is available or --require-quint
# is passed) plus Go Spec-to-Code conformance and model-based property tests.

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
SPEC_FILE="$ROOT_DIR/spec/sevstack.qnt"
QUINT_VERSION="${QUINT_VERSION:-0.35.1}"
REQUIRE_QUINT=0

for arg in "$@"; do
  case "$arg" in
    --require-quint)
      REQUIRE_QUINT=1
      ;;
    -h|--help)
      echo "Usage: $0 [--require-quint]"
      echo "  --require-quint  Fail if the quint CLI is not installed (used in CI)"
      exit 0
      ;;
    *)
      echo "error: unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

cd "$ROOT_DIR"

QUINT_BIN=""
if command -v quint >/dev/null 2>&1; then
  QUINT_BIN="$(command -v quint)"
fi

FRESH_ITF=""
cleanup() {
  if [ -n "$FRESH_ITF" ] && [ -f "$FRESH_ITF" ]; then
    rm -f "$FRESH_ITF"
  fi
}
trap cleanup EXIT

if [ -n "$QUINT_BIN" ]; then
  echo "==> [1/5] quint typecheck spec/sevstack.qnt"
  "$QUINT_BIN" typecheck "$SPEC_FILE"

  echo "==> [2/5] quint test spec/sevstack.qnt"
  "$QUINT_BIN" test "$SPEC_FILE"

  echo "==> [3/5] quint run --max-samples=200 --invariant=safetyInv spec/sevstack.qnt"
  "$QUINT_BIN" run --max-samples=200 --invariant=safetyInv "$SPEC_FILE"

  FRESH_ITF="$(mktemp "${TMPDIR:-/tmp}/sevstack-trace-XXXXXX.itf.json")"
  echo "==> [4/5] Generating fresh ITF trace for Go conformance replay"
  "$QUINT_BIN" run --max-samples=50 --max-steps=20 --invariant=safetyInv \
    --out-itf="$FRESH_ITF" "$SPEC_FILE"

  echo "==> [5/5] Replaying fresh Quint ITF trace + golden traces + 250-trace Go SDD model tests"
  SEVSTACK_ITF_TRACE="$FRESH_ITF" go test -race -count=1 -v -run TestSpec ./internal/gate/...
else
  if [ "$REQUIRE_QUINT" -eq 1 ]; then
    echo "error: quint CLI not found on PATH (install with: npm install -g @informalsystems/quint@${QUINT_VERSION})" >&2
    exit 1
  fi
  echo "note: quint CLI not found on PATH; running offline Go golden ITF trace replay + 250-trace SDD model tests."
  echo "      To run full Quint checks locally: npm install -g @informalsystems/quint@${QUINT_VERSION}"
  go test -race -count=1 -v -run TestSpec ./internal/gate/...
fi
