#!/usr/bin/env bash
# Reassemble files that were split because of GitHub's 100 MiB file limit.
# The chunks are stored in git as <path>.part-NNNN.
set -euo pipefail
cd "$(dirname "$0")"

manifest=large-files.manifest
[[ -f "$manifest" ]] || { echo "missing $manifest" >&2; exit 1; }

shopt -s nullglob
while IFS=$'\t' read -r sha size mode path; do
    [[ -z "${sha:-}" ]] && continue
    [[ "$sha" == \#* ]] && continue

    if [[ -f "$path" ]]; then
        actual=$(stat -c %s -- "$path")
        if [[ "$actual" == "$size" ]] &&
           printf '%s  %s\n' "$sha" "$path" | sha256sum -c --quiet -; then
            continue
        fi
    fi

    parts=( "$path".part-* )
    if (( ${#parts[@]} == 0 )); then
        echo "missing chunks for $path" >&2
        exit 1
    fi
    echo "[*] $path"
    cat "${parts[@]}" > "$path"
    printf '%s  %s\n' "$sha" "$path" | sha256sum -c --quiet -
    chmod "$mode" "$path"
done < "$manifest"
echo "[+] large files restored"
