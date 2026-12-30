#!/usr/bin/env bash
# Build an unsigned APK. No signing material is needed here.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export NETWORK="${1:-unified}"
case "$NETWORK" in unified|testnet4|regtest|signet|mainnet);;*)exit 2;;esac
export OUT_DIR="${OUT_DIR:-$PWD/dist/$NETWORK}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export CARGO_INCREMENTAL=0
source scripts/android-env.sh
mkdir -p "$CARGO_TARGET_DIR" "$OUT_DIR"
CARGO_TARGET_DIR=$(realpath "$CARGO_TARGET_DIR")
OUT_DIR=$(realpath "$OUT_DIR")
export OUT_DIR
if [[ "$NETWORK" == unified || "$NETWORK" == mainnet ]]; then
    case "$OUT_DIR/" in
        "$PWD/dist/"*) ;;
        "$PWD/"*)
            echo "For an attested Mainnet build, OUT_DIR must be under dist/ or outside the checkout" >&2
            exit 2
            ;;
    esac
fi
rm -f "$OUT_DIR/android-mainnet-signing-attestation.txt"
mainnet_so=""
cleanup_build_temps() {
    if [[ -n "$mainnet_so" ]]; then
        rm -f -- "$mainnet_so"
    fi
    if [[ -n "${HARBOR_PROFILE_LIB_DIR:-}" ]]; then
        rm -rf -- "$HARBOR_PROFILE_LIB_DIR"
    fi
}
trap cleanup_build_temps EXIT
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS ARM64_LIB X86_64_LIB HARBOR_PROFILE_LIB_DIR HOST_CHECK_ONLY
if [[ "${ALLOW_DIFFERENT_TOOLCHAIN:-0}" != 1 ]]; then
    [[ "$(rustc --version |cut -d' ' -f2)" == 1.99.1 ]] || { echo "Rust 1.99.1 required for release comparison" >&2;exit 2; }
    grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*27\.1\.12297006$' "$ANDROID_NDK_HOME/source.properties"
fi
source_tree_sha256_before=""
source_git_head_before=""
source_tree_dirty_before=""
if [[ "$NETWORK" == unified || "$NETWORK" == mainnet ]]; then
    source_tree_json=$(python3 scripts/source-tree-digest.py "$PWD")
    source_tree_sha256_before=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"])' <<<"$source_tree_json")
    source_git_head_before=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["git_commit"] or "")' <<<"$source_tree_json")
    [[ "$source_git_head_before" =~ ^[0-9a-f]{40,64}$ ]] || {
        echo "Could not identify the source Git commit for Android provenance" >&2
        exit 2
    }
    source_tree_dirty_before=0
    if [[ -n "$(git status --porcelain --untracked-files=all)" ]]; then
        source_tree_dirty_before=1
    fi
fi
build_abi() {
    local target="$1"
    local features="$2"
    # Pass remaps as distinct arguments, including when paths contain spaces.
    local flags="--remap-path-prefix=$PWD=/build/harbor"
    flags+=$'\x1f'"--remap-path-prefix=$(realpath "$CARGO_HOME")=/build/cargo"
    flags+=$'\x1f'"--remap-path-prefix=$CARGO_TARGET_DIR=/build/target"
    CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --frozen --profile android \
        --target "$target" --features "$features" -p app --lib
}
if [[ "$NETWORK" == unified ]]; then
    abi_profiles=(aarch64-linux-android:arm64-v8a)
    if [[ "${INCLUDE_EMULATOR:-0}" == 1 ]]; then
        abi_profiles+=(x86_64-linux-android:x86_64)
    fi
    HARBOR_PROFILE_LIB_DIR=$(mktemp -d "$CARGO_TARGET_DIR/harbor-profile-libs.XXXXXXXX")
    export HARBOR_PROFILE_LIB_DIR
    for pair in "${abi_profiles[@]}"; do
        target="${pair%:*}"
        libs="$HARBOR_PROFILE_LIB_DIR/${pair#*:}"
        mkdir "$libs"
        for profile in testnet4 regtest signet mainnet; do
            build_abi "$target" "$profile,unified-android"
            cp "$CARGO_TARGET_DIR/$target/android/libharbor.so" "$libs/libharbor_$profile.so"
        done
    done
else
    android_features="$NETWORK"
    build_abi aarch64-linux-android "$android_features"
    export ARM64_LIB="$CARGO_TARGET_DIR/aarch64-linux-android/android/libharbor.so"
    if [[ "${INCLUDE_EMULATOR:-0}" == 1 ]]; then
        build_abi x86_64-linux-android "$android_features"
        export X86_64_LIB="$CARGO_TARGET_DIR/x86_64-linux-android/android/libharbor.so"
    fi
fi
scripts/package-android.sh

# Bind each packaged Mainnet library's signing policy to this exact APK.
if [[ "$NETWORK" == unified || "$NETWORK" == mainnet ]]; then
    if [[ "$NETWORK" == unified ]]; then
        mainnet_features="mainnet,unified-android"
        mainnet_library="lib/arm64-v8a/libharbor_mainnet.so"
        mainnet_policy="local"
        mainnet_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:0'
        forbidden_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:1'
    else
        mainnet_features="mainnet"
        mainnet_library="lib/arm64-v8a/libharbor.so"
        mainnet_policy="local"
        mainnet_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:0'
        forbidden_marker='HARBOR-EXTERNAL-MAINNET-SIGNER:1'
    fi
    mainnet_so=$(mktemp "$OUT_DIR/.harbor-mainnet-marker.XXXXXXXX")
    chmod 600 "$mainnet_so"
    unzip -p "$OUT_DIR/harbor-unsigned.apk" "$mainnet_library" > "$mainnet_so"
    if ! grep -aFq "$mainnet_marker" "$mainnet_so"; then
        echo "Expected Mainnet signing policy marker missing from $mainnet_library" >&2
        exit 2
    fi
    if grep -aFq "$forbidden_marker" "$mainnet_so"; then
        echo "Mainnet library contains a conflicting signing policy marker" >&2
        exit 2
    fi
    rm -f -- "$mainnet_so"
    mainnet_so=""

    source_tree_json=$(python3 scripts/source-tree-digest.py "$PWD")
    source_tree_sha256_after=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"])' <<<"$source_tree_json")
    source_git_head_after=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["git_commit"] or "")' <<<"$source_tree_json")
    source_tree_dirty_after=0
    if [[ -n "$(git status --porcelain --untracked-files=all)" ]]; then
        source_tree_dirty_after=1
    fi
    if [[ "$source_tree_sha256_after" != "$source_tree_sha256_before" || \
          "$source_git_head_after" != "$source_git_head_before" || \
          "$source_tree_dirty_after" != "$source_tree_dirty_before" ]]; then
        echo "Source tree changed during the Android release build; refusing to attest the APK" >&2
        exit 2
    fi
    source_tree_sha256="$source_tree_sha256_before"
    source_git_head="$source_git_head_before"
    source_tree_dirty="$source_tree_dirty_before"
    apk_sha256=$(sha256sum "$OUT_DIR/harbor-unsigned.apk" | cut -d' ' -f1)
    ndk_revision=$(sed -n 's/^Pkg.Revision[[:space:]]*=[[:space:]]*//p' "$ANDROID_NDK_HOME/source.properties" | head -n 1)
    # JAVA_TOOL_OPTIONS causes the JVM to print an informational line before
    # `javac -version`. Keep only the actual version line for the release
    # toolchain attestation; otherwise a valid JDK 21 is mislabeled as a
    # non-release toolchain and the signer correctly refuses the APK.
    javac_version=$(javac -version 2>&1 | sed -n '/^javac [0-9]/p' | tail -n 1)
    release_toolchain=0
    if [[ "$(rustc --version | cut -d' ' -f2)" == 1.99.1 && \
          "$ndk_revision" == 27.1.12297006 && "$javac_version" == "javac 21."* ]]; then
        release_toolchain=1
    fi
    attestation="$OUT_DIR/android-mainnet-signing-attestation.txt"
    {
        printf 'format=harbor-android-mainnet-signing-v3\n'
        printf 'profile=%s\n' "$NETWORK"
        printf 'mainnet_policy=%s\n' "$mainnet_policy"
        printf 'mainnet_features=%s\n' "$mainnet_features"
        printf 'mainnet_library=%s\n' "$mainnet_library"
        printf 'mainnet_marker=%s\n' "$mainnet_marker"
        printf 'apk_sha256=%s\n' "$apk_sha256"
        printf 'source_tree_sha256=%s\n' "$source_tree_sha256"
        printf 'source_git_head=%s\n' "$source_git_head"
        printf 'source_tree_dirty=%s\n' "$source_tree_dirty"
        printf 'rustc=%s\n' "$(rustc --version)"
        printf 'ndk_revision=%s\n' "$ndk_revision"
        printf 'javac=%s\n' "$javac_version"
        printf 'android_platform=36\n'
        printf 'build_tools=36.0.0\n'
        printf 'release_toolchain=%s\n' "$release_toolchain"
    } > "$attestation"
    chmod 600 "$attestation"
    printf 'Verified Mainnet %s-signing policy in %s\n' "$mainnet_policy" "$mainnet_library"
    printf 'Wrote current-source Mainnet signing attestation: %s\n' "$attestation"
fi
