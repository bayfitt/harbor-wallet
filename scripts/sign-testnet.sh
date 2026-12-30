#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
source scripts/android-env.sh
out="${OUT_DIR:-$PWD/dist}"
private="${HARBOR_TEST_KEYS:?Set HARBOR_TEST_KEYS to a private directory outside the repository}"
while [[ "$private" != / && "$private" == */ ]];do private=${private%/};done
[[ -n "$private" ]] || { echo "Test signing directory path is empty" >&2; exit 2; }
mkdir -p -- "$private"
[[ -d "$private" && ! -L "$private" && -O "$private" && "$(stat -c %a -- "$private")" == 700 ]] || {
    echo "Test signing directory must be owner-only and owned by the current user" >&2
    exit 2
}
private=$(realpath -e -- "$private")
repo=$(pwd -P)
case "$private/" in "$repo/"*) echo "Keep signing keys outside the repository" >&2;exit 2;; esac
store="$private/local-testing.p12"
password="$private/local-testing.pass"
if [[ ! -e "$store" ]];then
    if [[ -e "$password" || -L "$password" || -L "$store" ]];then
        echo "Existing signing password found without matching keystore" >&2
        exit 2
    fi
    ( set -C; head -c 36 /dev/urandom | base64 >"$password" )
    keytool -genkeypair -storetype PKCS12 -keystore "$store" -storepass:file "$password" \
        -alias harbor-testnet4 -keyalg RSA -keysize 3072 -validity 3650 -dname "CN=Harbor Local Testnet4 Only"
fi
for file in "$store" "$password";do
    [[ -f "$file" && -O "$file" && ! -L "$file" && "$(stat -c %a -- "$file")" == 600 ]] || {
        echo "Test signing keystore and password must be regular owner-only files" >&2
        exit 2
    }
done
apksigner sign --ks "$store" --ks-key-alias harbor-testnet4 --ks-pass "file:$password" \
    --v4-signing-enabled false --out "$out/Harbor-Testnet4.apk" "$out/harbor-unsigned.apk"
apksigner verify --verbose --print-certs "$out/Harbor-Testnet4.apk"
zipalign -c -P 16 4 "$out/Harbor-Testnet4.apk"
scripts/update-apk-checksums.sh "$out" Harbor-Testnet4.apk harbor-unsigned.apk
sha256sum "$out/Harbor-Testnet4.apk"
