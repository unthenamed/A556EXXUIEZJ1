#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WS="$ROOT/workspace"
DIST="${DIST_DIR:-$ROOT/out/dist/a556e-user}"
LOG="${LOG_FILE:-$ROOT/out/logs/build_a556e.log}"
TARGET="//projects/s5e8845:s5e8845_user_dist"

export HOME="${HOME:-/root}"

mkdir -p "$DIST" "$(dirname "$LOG")"
cd "$WS"

echo "=== BUILD $(date) ===" | tee -a "$LOG"
set +e
tools/bazel run \
  --nocheck_bzl_visibility \
  --config=stamp \
  --sandbox_debug \
  --verbose_failures \
  "${TARGET}" -- --dist_dir "$DIST" 2>&1 | tee -a "$LOG"
rc=${PIPESTATUS[0]}
set -e

echo "=== EXIT:$rc $(date) ===" | tee -a "$LOG"
if [ "$rc" -ne 0 ]; then
  exit "$rc"
fi

echo "DIST=$DIST" | tee -a "$LOG"
ls -lh "$DIST" | sed -n '1,40p'
