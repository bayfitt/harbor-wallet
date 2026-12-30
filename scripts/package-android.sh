#!/usr/bin/env bash
# Assemble a deterministic, unsigned APK from the supplied Rust libraries.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
source scripts/android-env.sh
out="${OUT_DIR:-$PWD/dist}"
mkdir -p "$out"
out=$(realpath "$out")
work=$(mktemp -d "${TMPDIR:-/tmp}/harbor-apk.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work"/{dex,apk}
profile="${NETWORK:-unified}"
launcher=org.harbor.testnet.Main
case "$profile" in
    unified)
        cargo run --quiet --locked --offline -p android-glue -- "$work" --unified
        mapfile -t java_sources < <(find android/unified/java -name '*.java' -type f | LC_ALL=C sort)
        javac -encoding UTF-8 -g:none -source 8 -target 8 -bootclasspath "$ANDROID_JAR" \
            -classpath "$work/classes" -d "$work/classes" "${java_sources[@]}"
        launcher=org.harbor.testnet.NetworkPicker
        expected_package=org.harbor.wallet
        expected_version_code=3
        expected_version_name=1.0.0
        ;;
    testnet4|regtest|signet|mainnet)
        cargo run --quiet --locked --offline -p android-glue --features "$profile" -- "$work"
        case "$profile" in
            testnet4) expected_package=org.harbor.testnet ;;
            regtest) expected_package=org.harbor.regtest ;;
            signet) expected_package=org.harbor.signet ;;
            mainnet) expected_package=org.harbor.mainnet ;;
        esac
        expected_version_code=1
        expected_version_name="1.0.0-$profile"
        ;;
    *) echo 'Invalid profile' >&2; exit 2 ;;
esac
[[ "$(cat "$work/profile")" == "$profile" ]]
package="$(cat "$work/package")"
[[ "$package" == "$expected_package" ]] || { echo "Unexpected package identity: $package" >&2; exit 2; }
aapt2 compile --dir android/res -o "$work/resources.zip"
aapt2 link -o "$work/base.apk" -I "$ANDROID_JAR" --manifest "$work/AndroidManifest.xml" \
   --min-sdk-version 30 --target-sdk-version 36 --no-auto-version "$work/resources.zip"
mapfile -t entry_points < <(find "$work/classes" -name '*.class' -type f | LC_ALL=C sort)
d8 --release --thread-count 1 --min-api 30 --lib "$ANDROID_JAR" --output "$work/dex" "${entry_points[@]}"
unzip -qq "$work/base.apk" -d "$work/apk"
cp "$work/dex/"*.dex "$work/apk/"
install -Dm0644 crates/view/art/LICENSE "$work/apk/assets/licenses/fruit-icon-language.txt"
install -Dm0644 crates/view/assets/Lato.COPYRIGHT "$work/apk/assets/licenses/lato-ofl-1.1.txt"
install -Dm0644 LICENSE "$work/apk/assets/licenses/harbor-mit.txt"
install -Dm0644 ports/headscale_mini/LICENSE "$work/apk/assets/licenses/headscale-mini-mit.txt"
install -Dm0644 docs/third-party-licenses.html "$work/apk/assets/licenses/third-party-licenses.html"
install -Dm0644 docs/LicenseRef-Slint-Royalty-free-2.0.md \
    "$work/apk/assets/licenses/LicenseRef-Slint-Royalty-free-2.0.md"
cmp -s ports/headscale_mini/LICENSE "$work/apk/assets/licenses/headscale-mini-mit.txt" || {
    echo 'Headscale Mini MIT notice was not copied byte-for-byte' >&2
    exit 2
}
count=0
stage_lib() {
    local arch="$1" so="$2" filename="$3" genesis="$4"
    mkdir -p "$work/apk/lib/$arch"
    local lib="$work/apk/lib/$arch/$filename"
    "$NDK_BIN/llvm-strip" --strip-unneeded "$so" -o "$lib"
    grep -aFq "HARBOR-PROFILE:$genesis" "$lib" || { echo "Unexpected chain in $arch/$filename" >&2;exit 2; }
    if [[ "$profile" == unified ]]; then
        grep -aFq 'HARBOR-UNIFIED:1' "$lib"
    fi
    "$NDK_BIN/llvm-readelf" --dyn-syms --wide "$lib" | awk '/Java_org_harbor_/ {print $NF}' | LC_ALL=C sort > "$work/exports"
    diff -u "$work/symbols" "$work/exports"
    "$NDK_BIN/llvm-readelf" --file-header "$lib" > "$work/elf"
    case "$arch" in
        arm64-v8a) grep -q 'Machine:.*AArch64' "$work/elf" ;;
        x86_64) grep -q 'Machine:.*X86-64' "$work/elf" ;;
    esac
    "$NDK_BIN/llvm-readelf" --dynamic --wide "$lib" > "$work/dynamic"
    if grep NEEDED "$work/dynamic" |grep -Ev '\[lib(c|dl|m|log|android|unwind)\.so\]';then
        echo "Unexpected native dependency in $arch" >&2;exit 2
    fi
    "$NDK_BIN/llvm-readelf" --program-headers --wide "$lib" | awk '/ LOAD / && $NF!="0x4000" && $NF!="0x10000"{exit 1}'
    count=$((count+1))
}
if [[ "$profile" == unified ]]; then
    if [[ -n "${HARBOR_PROFILE_LIB_DIR:-}" ]]; then
        [[ -d "$HARBOR_PROFILE_LIB_DIR/arm64-v8a" ]]
        for arch in arm64-v8a x86_64; do
            [[ -d "$HARBOR_PROFILE_LIB_DIR/$arch" ]] || continue
            while read -r name genesis; do
                filename="libharbor_$name.so"
                stage_lib "$arch" "$HARBOR_PROFILE_LIB_DIR/$arch/$filename" "$filename" "$genesis"
            done < "$work/profiles"
        done
    fi
else
    genesis="$(cat "$work/genesis")"
    if [[ -n "${ARM64_LIB:-}" ]]; then
        stage_lib arm64-v8a "$ARM64_LIB" libharbor.so "$genesis"
    fi
    if [[ -n "${X86_64_LIB:-}" ]]; then
        stage_lib x86_64 "$X86_64_LIB" libharbor.so "$genesis"
    fi
fi
if [[ "$count" == 0 && "${HOST_CHECK_ONLY:-0}" != 1 ]];then echo 'No native library supplied' >&2;exit 2;fi
(
    cd "$work/apk"
    find . -type f -exec chmod 0644 {} + -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
    if [[ "$profile" == unified && "$count" != 0 ]]; then
        find . -type f ! -path './lib/*' -printf '%P\n' | LC_ALL=C sort | zip -X -0 -q "$work/plain.apk" -@
        find lib -type f -printf '%p\n' | LC_ALL=C sort | zip -X -9 -q "$work/plain.apk" -@
    else
        find . -type f -printf '%P\n' | LC_ALL=C sort | zip -X -0 -q "$work/plain.apk" -@
    fi
)
zipalign -f -P 16 4 "$work/plain.apk" "$work/unsigned.apk"
zipalign -c -P 16 4 "$work/unsigned.apk"
aapt2 dump badging "$work/unsigned.apk" >"$work/manifest.txt"
grep -F "package: name='$expected_package' versionCode='$expected_version_code' versionName='$expected_version_name'" "$work/manifest.txt" > /dev/null
grep -F "launchable-activity: name='$launcher'" "$work/manifest.txt" > /dev/null
unzip -Z -1 "$work/unsigned.apk" | grep -Fx 'assets/licenses/lato-ofl-1.1.txt' > /dev/null
unzip -Z -1 "$work/unsigned.apk" | grep -Fx 'assets/licenses/fruit-icon-language.txt' > /dev/null
unzip -Z -1 "$work/unsigned.apk" | grep -Fx 'assets/licenses/harbor-mit.txt' > /dev/null
unzip -Z -1 "$work/unsigned.apk" | grep -Fx 'assets/licenses/headscale-mini-mit.txt' > /dev/null
unzip -p "$work/unsigned.apk" assets/licenses/headscale-mini-mit.txt | \
    cmp -s - ports/headscale_mini/LICENSE || {
    echo 'APK Headscale Mini MIT notice differs from the source notice' >&2
    exit 2
}
unzip -Z -1 "$work/unsigned.apk" | grep -Fx 'assets/licenses/third-party-licenses.html' > /dev/null
unzip -Z -1 "$work/unsigned.apk" | grep -Fx \
    'assets/licenses/LicenseRef-Slint-Royalty-free-2.0.md' > /dev/null
grep -F "minSdkVersion:'30'" "$work/manifest.txt" > /dev/null
grep -F "targetSdkVersion:'36'" "$work/manifest.txt" > /dev/null
if [[ "$profile" == unified ]]; then
    grep -F "application-label:'Harbor'" "$work/manifest.txt" > /dev/null
fi
if grep -Eiq "^application-label.*alpha|^package:.*versionName='[^']*alpha" "$work/manifest.txt"; then
    echo 'Release manifest still contains the retired Alpha designation' >&2
    exit 2
fi
if grep -q 'application-debuggable' "$work/manifest.txt"; then
    echo 'Release APK must not be debuggable' >&2
    exit 2
fi
if unzip -Z -1 "$work/unsigned.apk" | grep -Eiq '^META-INF/([^/]+\.(RSA|DSA|EC|SF)|MANIFEST\.MF)$'; then
    echo 'Unsigned APK contains legacy signature metadata' >&2
    exit 2
fi
if apksigner verify "$work/unsigned.apk" >/dev/null 2>&1; then
    echo 'Unsigned APK unexpectedly verifies as signed' >&2
    exit 2
fi
if [[ "$count" == 0 ]];then echo "Platform bridge and resources compile.";exit 0;fi
cp "$work/unsigned.apk" "$out/harbor-unsigned.apk"
scripts/update-apk-checksums.sh "$out" harbor-unsigned.apk
sha256sum "$out/harbor-unsigned.apk"
