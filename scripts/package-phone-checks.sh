#!/usr/bin/env bash
# Separate, private Android instrumentation APK for an empty, disposable AVD.
# Never install this on a real phone or an AVD containing user data.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
source scripts/android-env.sh
out="${OUT_DIR:?Set OUT_DIR to a private directory}"
keys="${HARBOR_TEST_KEYS:?Use the test signing key directory}"
mkdir -p "$out"
work=$(mktemp -d "${TMPDIR:-/tmp}/harbor-qa.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{java,dex}
aapt2 link -o "$work/base.apk" -I "$ANDROID_JAR" --manifest android/qa/AndroidManifest.xml --min-sdk-version 30 --target-sdk-version 36
javac -g:none --release 17 -encoding UTF-8 -classpath "$ANDROID_JAR" -d "$work/java" android/qa/PhoneChecks.java
mapfile -t classes < <(find "$work/java" -name '*.class' | LC_ALL=C sort)
d8 --release --thread-count 1 --min-api 30 --lib "$ANDROID_JAR" --output "$work/dex" "${classes[@]}"
(cd "$work/dex" && zip -X -0 -q "$work/base.apk" classes.dex)
zipalign -f 4 "$work/base.apk" "$work/aligned.apk"
apksigner sign --ks "$keys/local-testing.p12" --ks-key-alias harbor-testnet4 --ks-pass "file:$keys/local-testing.pass" \
  --v4-signing-enabled false --out "$out/Harbor-PhoneChecks.apk" "$work/aligned.apk"
apksigner verify "$out/Harbor-PhoneChecks.apk"
