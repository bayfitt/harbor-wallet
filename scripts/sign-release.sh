#!/usr/bin/env bash
# This makes a profile-specific local signing identity. Keep a private,
# encrypted backup. Never commit, upload or share the signing directory.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
network=${1:?Pass unified or one network}
version="1.0.0-$network"
case "$network" in
  unified) name=Wallet;package=org.harbor.wallet;version=1.0.0;;
  mainnet) name=Mainnet;package=org.harbor.mainnet;;
  testnet4) name=Testnet4;package=org.harbor.testnet;;
  signet) name=Signet;package=org.harbor.signet;;
  regtest) name=Regtest;package=org.harbor.regtest;;
  *) exit 2;;
esac
if [[ "$network" == unified || "$network" == mainnet ]]; then
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        echo "Refusing unified/Mainnet signing because the source is not inside a Git worktree." >&2
        exit 2
    fi
    if [[ -n "$(git status --porcelain=v1 --untracked-files=all)" ]]; then
        echo "Refusing unified/Mainnet signing from a dirty source tree; commit tracked and untracked changes first." >&2
        exit 2
    fi
fi
source scripts/android-env.sh
keys=${HARBOR_SIGNING_DIR:?Set HARBOR_SIGNING_DIR to an owner-only directory outside the source tree}
out=${OUT_DIR:-$PWD/dist/$network}
mkdir -p "$keys"
[[ ! -L "$keys" && -O "$keys" && "$(stat -c %a "$keys")" == 700 ]]
keys=$(realpath "$keys")
case "$keys/" in "$PWD/"*) echo "Use a directory outside the checkout" >&2;exit 2;;esac
src="$out/harbor-unsigned.apk"
signed="$out/Harbor-$name.apk"
if [[ "$network" == unified ]]; then signed="$out/Harbor.apk"; fi
badging=$(aapt2 dump badging "$src")
grep -Fq "package: name='$package'" <<<"$badging"
grep -Fq "versionName='$version'" <<<"$badging"
grep -Fq "native-code: 'arm64-v8a'" <<<"$badging"
if [[ "$network" == unified ]]; then
    grep -Fq "application-label:'Harbor'" <<<"$badging"
    if grep -Eiq "^application-label.*alpha|^package:.*versionName='[^']*alpha" <<<"$badging"; then
        echo "Unified release retains visible Alpha branding" >&2
        exit 2
    fi
fi
if grep -q 'application-debuggable' <<<"$badging";then exit 2;fi
if [[ "$network" == unified || "$network" == mainnet ]]; then
    attestation="$out/android-mainnet-signing-attestation.txt"
    case "$network" in
      unified)
        attested_features="mainnet,unified-android"
        mainnet_library="lib/arm64-v8a/libharbor_mainnet.so"
        mainnet_policy=local
        mainnet_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:0'
        forbidden_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:1'
        ;;
      mainnet)
        attested_features="mainnet"
        mainnet_library="lib/arm64-v8a/libharbor.so"
        mainnet_policy=local
        mainnet_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:0'
        forbidden_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:1'
        ;;
    esac
    [[ -f "$attestation" && ! -L "$attestation" && -O "$attestation" ]] || {
        echo "Missing current Mainnet signing attestation. Rebuild with scripts/build-phone.sh $network" >&2
        exit 2
    }
    source_tree_json=$(python3 scripts/source-tree-digest.py "$PWD")
    source_tree_sha256=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"])' <<<"$source_tree_json")
    source_git_head=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["git_commit"] or "")' <<<"$source_tree_json")
    [[ "$source_git_head" =~ ^[0-9a-f]{40,64}$ ]] || {
        echo "Could not identify the source Git commit for Android provenance" >&2
        exit 2
    }
    source_tree_dirty=0
    if [[ -n "$(git status --porcelain --untracked-files=all)" ]]; then
        source_tree_dirty=1
    fi
    apk_sha256=$(sha256sum "$src" | cut -d' ' -f1)
    for expected in \
      'format=harbor-android-mainnet-signing-v3' \
      "profile=$network" \
      "mainnet_policy=$mainnet_policy" \
      "mainnet_features=$attested_features" \
      "mainnet_library=$mainnet_library" \
      "mainnet_marker=$mainnet_marker" \
      "apk_sha256=$apk_sha256" \
      "source_tree_sha256=$source_tree_sha256" \
      "source_git_head=$source_git_head" \
      "source_tree_dirty=$source_tree_dirty" \
      'ndk_revision=27.1.12297006' \
      'android_platform=36' \
      'build_tools=36.0.0' \
      'release_toolchain=1'; do
        if ! grep -Fqx -- "$expected" "$attestation"; then
            echo "Mainnet signing attestation mismatch: $expected" >&2
            exit 2
        fi
    done
    if ! grep -Eq '^rustc=rustc 1\.99\.1([[:space:]]|$)' "$attestation" || \
       ! grep -Eq '^javac=javac 21\.' "$attestation"; then
        echo "Mainnet signer APK was not built with the documented Rust/JDK versions" >&2
        exit 2
    fi
    mainnet_so=$(mktemp "$out/.harbor-mainnet-signing-check.XXXXXXXX")
    chmod 600 "$mainnet_so"
    trap 'rm -f -- "$mainnet_so"' EXIT
    unzip -p "$src" "$mainnet_library" > "$mainnet_so"
    if ! grep -aFq "$mainnet_marker" "$mainnet_so" || \
       grep -aFq "$forbidden_marker" "$mainnet_so"; then
        echo "APK does not contain its attested Mainnet signing policy" >&2
        exit 2
    fi
    rm -f -- "$mainnet_so"
    trap - EXIT
    echo "Verified fresh source/APK attestation and Mainnet $mainnet_policy-signing policy."
fi
store="$keys/$network.p12"
password="$keys/$network.pass"
alias_name="harbor-$network"
legacy_alias_name="harbor-$network-alpha"
expected_unified_cert_sha256=40e2b8efc11b20cd65118d0d899f98a30c7430f59bbf9ec68ea2de0d59b3e356
if [[ ! -e "$store" ]];then
    [[ ! -e "$password" && ! -L "$password" && ! -L "$store" ]]
    if [[ "$network" == unified ]]; then
        echo "The unified app requires Harbor's existing signing identity; do not generate a replacement key." >&2
        exit 2
    fi
    [[ "${CREATE_RELEASE_KEY:-0}" == 1 ]] || { echo 'First signing requires CREATE_RELEASE_KEY=1' >&2;exit 2; }
    ( set -C;head -c 36 /dev/urandom |base64 >"$password" )
    keytool -genkeypair -storetype PKCS12 -keystore "$store" -storepass:file "$password" \
      -alias "$alias_name" -keyalg RSA -keysize 3072 -validity 10950 -dname "CN=Harbor $name"
fi
for file in "$store" "$password";do
    [[ -f "$file" && -O "$file" && ! -L "$file" && "$(stat -c %a "$file")" == 600 ]]
done
if [[ -e "$store" ]]; then
    if keytool -list -keystore "$store" -storepass:file "$password" -alias "$alias_name" >/dev/null 2>&1; then
        :
    elif keytool -list -keystore "$store" -storepass:file "$password" -alias "$legacy_alias_name" >/dev/null 2>&1; then
        # Preserve an existing private signing identity without changing its certificate.
        alias_name="$legacy_alias_name"
    else
        echo "The signing key does not contain the Harbor $network alias" >&2
        exit 2
    fi
fi
if [[ "$network" == unified ]]; then
    key_cert_sha256=$(keytool -exportcert -storetype PKCS12 -keystore "$store" \
        -storepass:file "$password" -alias "$alias_name" | sha256sum | cut -d' ' -f1)
    if [[ "$key_cert_sha256" != "$expected_unified_cert_sha256" ]]; then
        echo "Unified release key does not match the installed Harbor signer certificate" >&2
        exit 2
    fi
fi
apksigner sign --ks "$store" --ks-key-alias "$alias_name" --ks-pass "file:$password" \
    --v4-signing-enabled false --out "$signed" "$src"
signer_report=$(apksigner verify --verbose --print-certs "$signed")
printf '%s\n' "$signer_report"
if [[ "$network" == unified ]]; then
    apk_cert_sha256=$(sed -n 's/^Signer #1 certificate SHA-256 digest: *//p' <<<"$signer_report" | \
        head -n 1 | tr -d ':' | tr '[:upper:]' '[:lower:]')
    if [[ "$apk_cert_sha256" != "$expected_unified_cert_sha256" ]]; then
        echo "Signed unified APK does not match the installed Harbor signer certificate" >&2
        exit 2
    fi
fi
zipalign -c -P 16 4 "$signed"
scripts/update-apk-checksums.sh "$out" "$(basename "$signed")" "$(basename "$src")"
sha256sum "$signed"
