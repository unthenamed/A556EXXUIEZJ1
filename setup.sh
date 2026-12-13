#!/usr/bin/env bash
# Siapkan workspace: satukan file besar yang dipotong untuk GitHub.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if [[ -x ./hydrate.sh ]]; then
    ./hydrate.sh
fi

cat <<'EOF'
[+] workspace siap.

    Build kernel   : ./scripts/build_a556e.sh
    Build kernelsu : ./scripts/build_kernelsu_lkm.sh
EOF
