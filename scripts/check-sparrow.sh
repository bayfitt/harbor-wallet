#!/usr/bin/env bash
# Independent compatibility test only. The reference distribution, including
# Drongo's native secp256k1, lives outside Cargo and both Harbor products.
# Requires Linux x86-64, JDK 25, curl and the locked Rust toolchain.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
repo="$PWD"
file=sparrowserver-2.5.7-x86_64.tar.gz
sha=42b04ecc8334c4c481a25821529a462d4eb467d47b75dc527e958843424f79fd
d="$(mktemp -d "${TMPDIR:-/tmp}/harbor-sparrow-XXXXXXXX")"
trap 'rm -rf -- "$d"' EXIT
if [[ -n "${SPARROW_ARCHIVE:-}" ]];then
    archive="$(realpath "$SPARROW_ARCHIVE")"
else
    archive="$d/$file"
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 2 --max-time 300 \
      "https://github.com/sparrowwallet/sparrow/releases/download/2.5.7/$file" -o "$archive"
fi
printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -
(
    cd "$d"
    tar xzf "$archive" Sparrow/lib/runtime/lib/modules Sparrow/lib/runtime/lib/libsecp256k1.so
    jimage extract --dir classes Sparrow/lib/runtime/lib/modules
    mkdir -p native/linux/x64
    ln -s "$d/Sparrow/lib/runtime/lib/libsecp256k1.so" native/linux/x64/libsecp256k1.so
    export CLASSPATH=".:$(find classes/ -maxdepth 1 -mindepth 1 -type d ! -name 'java.*' ! -name 'jdk.*' -printf '%p:' | tr : '\n' | LC_ALL=C sort | paste -sd: -)"
    javac -J-Xmx192m -proc:none -d . "$repo/qa/sparrow/Interop.java"
    for profile in "${@:-testnet4}";do
        case "$profile" in testnet4|signet|regtest|mainnet) ;; *) exit 2 ;; esac
        echo "Offline public QA vectors for $profile"
        rust=(cargo run --locked -q -p airgap --features "$profile" --example sparrow_vectors --)
        (cd "$repo" && "${rust[@]}" emit "$d/$profile")
        java --enable-native-access=ALL-UNNAMED -Djava.io.tmpdir="$d" -Xmx220m Interop "$profile"
        (cd "$repo" && "${rust[@]}" verify "$d/$profile")
    done
)
