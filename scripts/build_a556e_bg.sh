#!/usr/bin/env bash
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WS="$ROOT/workspace"
DIST="${DIST_DIR:-$ROOT/out/dist/a556e-user}"
LOG="${LOG_FILE:-$ROOT/out/logs/build_a556e.log}"
TARGET="//projects/s5e8845:s5e8845_user_dist"

mkdir -p "$DIST" "$(dirname "$LOG")"
cd "$WS"
export HOME="${HOME:-/root}"

# Retry only when the previous attempt was interrupted (e.g. SIGTERM from the
# caller/session), not when the build failed with a real compiler error.
for i in 1 2 3 4 5; do
  start=$(sed -n '$=' "$LOG" 2>/dev/null || echo 0)
  echo "=== BUILD ATTEMPT $i $(date) ===" | tee -a "$LOG"
  tools/bazel run \
    --nocheck_bzl_visibility \
    --config=stamp \
    --sandbox_debug \
    --verbose_failures \
    "$TARGET" -- --dist_dir "$DIST" >>"$LOG" 2>&1
  rc=$?
  echo "=== ATTEMPT $i EXIT:$rc $(date) ===" | tee -a "$LOG"

  if [ "$rc" -eq 0 ]; then
    echo "DIST=$DIST" | tee -a "$LOG"
    ls -lh "$DIST" | tee -a "$LOG"
    exit 0
  fi

  attempt_log=$(tail -n +"$((start + 1))" "$LOG")
  if printf '%s' "$attempt_log" | grep -q "build interrupted"; then
    echo "Interrupted; retrying ($i/5)..." | tee -a "$LOG"
    sleep 5
    continue
  fi

  echo "Build failed with a real error; not retrying." | tee -a "$LOG"
  exit "$rc"
done

echo "Build did not finish after retries." | tee -a "$LOG"
exit 1
