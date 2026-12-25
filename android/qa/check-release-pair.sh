#!/usr/bin/env bash
# Verify two independently built APKs without signing or installing either one.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
source scripts/android-env.sh

usage() {
  echo "Usage: $0 PROFILE FIRST_UNSIGNED.apk SECOND_UNSIGNED.apk [FIRST_SIGNED.apk SECOND_SIGNED.apk]" >&2
  exit 2
}
[[ "$#" == 3 || "$#" == 5 ]] || usage
profile="$1"
first_unsigned="$2"
second_unsigned="$3"
case "$profile" in
  unified) package=org.harbor.wallet; version_code=3; version_name=1.0.0 ;;
  testnet4) package=org.harbor.testnet; version_code=1; version_name=1.0.0-testnet4 ;;
  regtest) package=org.harbor.regtest; version_code=1; version_name=1.0.0-regtest ;;
  signet) package=org.harbor.signet; version_code=1; version_name=1.0.0-signet ;;
  mainnet) package=org.harbor.mainnet; version_code=1; version_name=1.0.0-mainnet ;;
  *) usage ;;
esac
expected_unified_signer_sha256=40e2b8efc11b20cd65118d0d8999f98a30c7430f59bbf9ec68ea2de0d59b3e356

check_identity() {
  local apk="$1" badging
  [[ -f "$apk" ]] || { echo "APK not found: $apk" >&2; exit 2; }
  badging="$(aapt2 dump badging "$apk")"
  grep -Fq "package: name='$package' versionCode='$version_code' versionName='$version_name'" <<<"$badging"
  grep -Fq "minSdkVersion:'30'" <<<"$badging"
  grep -Fq "targetSdkVersion:'36'" <<<"$badging"
  if [[ "$profile" == unified ]]; then
    grep -Fq "application-label:'Harbor'" <<<"$badging"
    if grep -Eiq "^application-label.*alpha|^package:.*versionName='[^']*alpha" <<<"$badging"; then
      echo "Unified release retains visible Alpha branding: $apk" >&2
      exit 2
    fi
  fi
  if grep -q 'application-debuggable' <<<"$badging"; then
    echo "Debuggable APK is not a release candidate: $apk" >&2
    exit 2
  fi
  zipalign -c -P 16 4 "$apk"
}

check_unsigned() {
  local apk="$1"
  check_identity "$apk"
  if unzip -Z -1 "$apk" | grep -Eiq '^META-INF/([^/]+\.(RSA|DSA|EC|SF)|MANIFEST\.MF)$'; then
    echo "Unsigned APK contains legacy signature metadata: $apk" >&2
    exit 2
  fi
  if apksigner verify "$apk" >/dev/null 2>&1; then
    echo "Expected an unsigned APK, but apksigner verified: $apk" >&2
    exit 2
  fi
}

check_unsigned "$first_unsigned"
check_unsigned "$second_unsigned"
if ! cmp -s -- "$first_unsigned" "$second_unsigned"; then
  echo 'Independent unsigned APKs differ:' >&2
  sha256sum "$first_unsigned" "$second_unsigned" >&2
  exit 1
fi
printf 'Unsigned APK pair SHA-256 (byte equality only, %s): ' "$profile"
sha256sum "$first_unsigned"

if [[ "$#" == 5 ]]; then
  first_signed="$4"
  second_signed="$5"
  check_identity "$first_signed"
  check_identity "$second_signed"
  first_result="$(apksigner verify --verbose --print-certs "$first_signed" 2>&1)"
  second_result="$(apksigner verify --verbose --print-certs "$second_signed" 2>&1)"
  first_cert="$(sed -n 's/^Signer #1 certificate SHA-256 digest: *//p' <<<"$first_result" | head -n 1 | tr -d ':' | tr '[:upper:]' '[:lower:]')"
  second_cert="$(sed -n 's/^Signer #1 certificate SHA-256 digest: *//p' <<<"$second_result" | head -n 1 | tr -d ':' | tr '[:upper:]' '[:lower:]')"
  [[ "$first_cert" =~ ^[a-f0-9]{64}$ && "$second_cert" =~ ^[a-f0-9]{64}$ ]] || {
    echo 'Could not read SHA-256 signer certificate metadata' >&2
    exit 2
  }
  [[ "$first_cert" == "$second_cert" ]] || {
    echo 'Signed APKs do not have the same release signer certificate' >&2
    exit 1
  }
  if [[ "$profile" == unified && "$first_cert" != "$expected_unified_signer_sha256" ]]; then
    echo 'Unified APK signer does not match the installed Harbor signer certificate' >&2
    exit 1
  fi
  if [[ -n "${HARBOR_EXPECTED_SIGNER_SHA256:-}" ]]; then
    expected="$(tr -d ':' <<<"$HARBOR_EXPECTED_SIGNER_SHA256" | tr '[:upper:]' '[:lower:]' | tr -d '\r\n')"
    [[ "$first_cert" == "$expected" ]] || {
      echo 'Signer certificate does not match HARBOR_EXPECTED_SIGNER_SHA256' >&2
      exit 1
    }
  fi
  printf 'Verified signer certificate SHA-256: %s\n' "$first_cert"
  sha256sum "$first_signed" "$second_signed"
fi
