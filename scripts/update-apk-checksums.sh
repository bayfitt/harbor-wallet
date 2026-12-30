#!/usr/bin/env bash
# Atomically publish checksums for the exact APK files in one release directory.
set -euo pipefail
umask 077

if [[ "$#" -lt 2 ]]; then
    echo "Usage: $0 OUTPUT_DIRECTORY APK_FILENAME..." >&2
    exit 2
fi

out=$1
shift
[[ -d "$out" && ! -L "$out" ]] || {
    echo "APK output directory must be a real directory" >&2
    exit 2
}
out=$(realpath -e -- "$out")

for name in "$@"; do
    case "$name" in
        ''|.|..|*/*)
            echo "APK checksum entries must be simple filenames" >&2
            exit 2
            ;;
    esac
    [[ -f "$out/$name" && ! -L "$out/$name" ]] || {
        echo "APK checksum entry is not a regular file: $name" >&2
        exit 2
    }
done

tmp=$(mktemp "$out/.SHA256SUMS.XXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
(
    cd "$out"
    sha256sum -- "$@"
) > "$tmp"
chmod 0644 -- "$tmp"
mv -f -- "$tmp" "$out/SHA256SUMS"
trap - EXIT
