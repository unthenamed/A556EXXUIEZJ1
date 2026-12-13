#!/usr/bin/env bash
#
# Recreate the extracted Kleaf toolchain in workspace/.
#
# The repositories store extracted trees only, so the Samsung toolchain
# archive is not part of git.  Download it from the Samsung Open Source
# Release Center (or reuse your local copy), then run:
#
#   ./scripts/extract_toolchain.sh /path/to/toolchain.tar.gz [update.tar.gz]
#
# Kleaf expects build/, external/, prebuilts/ and tools/ at the workspace
# root, so everything is extracted into workspace/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WS="$ROOT/workspace"

if [[ $# -lt 1 ]]; then
  echo "usage: $0 <toolchain.tar.gz> [update_for_Galaxy-A55-5g.tar.gz]" >&2
  exit 2
fi

for archive in "$@"; do
  [[ -f "$archive" ]] || { echo "missing archive: $archive" >&2; exit 1; }
done

mkdir -p "$WS"

for archive in "$@"; do
  echo ">> extracting $(basename "$archive") -> workspace/"
  tar -xzf "$archive" -C "$WS"
done

echo ">> toolchain ready:"
for d in build external prebuilts tools; do
  printf '   workspace/%s\n' "$d"
done
