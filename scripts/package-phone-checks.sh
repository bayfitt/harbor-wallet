#!/usr/bin/env bash
# Separate, private Android instrumentation APK for an empty, disposable AVD.
# Never install this on a real phone or an AVD containing user data.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
source scripts/android-env.sh
out="${OUT_DIR:?Set OUT_DIR to a private directory}"
keys="${HARBOR_TEST_KEYS:?Use the test signing key directory}"
key_store="${HARBOR_TEST_KEYSTORE:-$keys/local-testing.p12}"
key_pass_file="${HARBOR_TEST_KEY_PASS_FILE:-$keys/local-testing.pass}"
key_alias="${HARBOR_TEST_KEY_ALIAS:-harbor-testnet4}"
qa_network="${HARBOR_QA_NETWORK:-testnet4}"
case "$qa_network" in
  testnet4|regtest) ;;
  *) echo "HARBOR_QA_NETWORK must be testnet4 or regtest" >&2; exit 2 ;;
esac
[[ -f "$key_store" && -f "$key_pass_file" ]] || {
  echo "Missing disposable instrumentation signing key or password file" >&2
  exit 2
}
mkdir -p "$out"
work=$(mktemp -d "${TMPDIR:-/tmp}/harbor-qa.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{java,dex}
sed "s/org.harbor.wallet:testnet4,org.harbor.wallet:regtest/org.harbor.wallet:$qa_network/" \
  android/qa/AndroidManifest.xml > "$work/AndroidManifest.xml"
aapt2 link -o "$work/base.apk" -I "$ANDROID_JAR" --manifest "$work/AndroidManifest.xml" --min-sdk-version 30 --target-sdk-version 36
javac -g:none --release 17 -encoding UTF-8 -classpath "$ANDROID_JAR" -d "$work/java" android/qa/PhoneChecks.java
mapfile -t classes < <(find "$work/java" -name '*.class' | LC_ALL=C sort)
d8 --release --thread-count 1 --min-api 30 --lib "$ANDROID_JAR" --output "$work/dex" "${classes[@]}"
(cd "$work/dex" && zip -X -0 -q "$work/base.apk" classes.dex)
zipalign -f 4 "$work/base.apk" "$work/aligned.apk"
apksigner sign --ks "$key_store" --ks-key-alias "$key_alias" --ks-pass "file:$key_pass_file" \
  --v4-signing-enabled false --out "$out/Harbor-PhoneChecks.apk" "$work/aligned.apk"
apksigner verify "$out/Harbor-PhoneChecks.apk"
