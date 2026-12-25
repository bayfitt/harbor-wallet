#!/usr/bin/env bash
# Public ACVP and Wycheproof known answers. The QA data cache is untracked.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export HARBOR_KATS="$(realpath -m "${HARBOR_KATS:-.local/pq-vectors}")"
export READER_KATS="$HARBOR_KATS"
manifest="$PWD/qa/pq/SHA256SUMS"
base=https://raw.githubusercontent.com
acvp=usnistgov/ACVP-Server/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files
wy=C2SP/wycheproof/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1
if [[ ${1:-} = --fetch || ${1:-} = --fetch-only ]]; then
    mkdir -p "$HARBOR_KATS"
    while read -r digest file; do
        [[ ! -e "$HARBOR_KATS/$file" ]] || continue
        case "$file" in
            xwing.json)
                [[ $(sha256sum <qa/pq/xwing.json |cut -d' ' -f1) = "$digest" ]]
                install -m 600 qa/pq/xwing.json "$HARBOR_KATS/$file"
                continue ;;
            *_test.json) url="$base/$wy/$file" ;;
            encapDecap.json|keyGen.json) url="$base/$acvp/ML-KEM-${file%.json}-FIPS203/internalProjection.json" ;;
            dsa-*.json)
                vector="${file#dsa-}"
                url="$base/$acvp/ML-DSA-${vector%.json}-FIPS204/internalProjection.json" ;;
            *) exit 2 ;;
        esac
        cache=$(mktemp "$HARBOR_KATS/download.XXXXXXXX")
        trap 'unlink "$cache"' EXIT
        curl --proto '=https' --proto-redir '=https' --max-time 90 --retry 2 -fsSL "$url" -o "$cache"
        [[ $(sha256sum <"$cache" |cut -d' ' -f1) = "$digest" ]]
        mv -n "$cache" "$HARBOR_KATS/$file"
        if [[ -f "$cache" ]]; then unlink "$cache"; fi
        trap - EXIT
    done <"$manifest"
elif [[ $# != 0 ]]; then
    echo 'Use check-pq.sh [--fetch|--fetch-only]' >&2
    exit 2
fi
(cd "$HARBOR_KATS" && sha256sum --check "$manifest")
if [[ ${1:-} = --fetch-only ]]; then exit 0; fi
cargo test --locked --offline -p harbor-pq -p control-proto -p reader-kem -p peer-wire
cargo test --locked --offline -p harbor-pq -p reader-kem --test vectors -- --ignored --nocapture --test-threads=1
cargo test --locked --offline -p harbor-pq --test openssl -- --ignored --test-threads=1
