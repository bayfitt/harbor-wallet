#!/usr/bin/env bash
# shellcheck shell=bash
set -euo pipefail
: "${ANDROID_HOME:?Set ANDROID_HOME to an Android SDK with platform 36}"
: "${ANDROID_NDK_HOME:=$ANDROID_HOME/ndk/27.1.12297006}"
export ANDROID_NDK_HOME
export NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export ANDROID_TOOLS="$ANDROID_HOME/build-tools/36.0.0"
export ANDROID_JAR="$ANDROID_HOME/platforms/android-36/android.jar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_BIN/aarch64-linux-android28-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$NDK_BIN/x86_64-linux-android28-clang"
export CC_aarch64_linux_android="$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"
export CC_x86_64_linux_android="$CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar" AR_x86_64_linux_android="$NDK_BIN/llvm-ar"
export PATH="$ANDROID_TOOLS:$ANDROID_HOME/platform-tools:$PATH"
export LC_ALL=C.UTF-8 TZ=UTC SOURCE_DATE_EPOCH=1704067200
export JAVA_TOOL_OPTIONS="-Duser.timezone=UTC -Duser.language=en -Djava.io.tmpdir=${TMPDIR:-/tmp} -Xmx384m"
[[ -f "$ANDROID_JAR" ]] || { echo "Missing Android platform $ANDROID_JAR" >&2;exit 2; }
for required in \
  "$ANDROID_TOOLS/aapt2" \
  "$ANDROID_TOOLS/apksigner" \
  "$ANDROID_TOOLS/d8" \
  "$ANDROID_TOOLS/zipalign" \
  "$NDK_BIN/llvm-readelf" \
  "$NDK_BIN/llvm-strip"; do
  [[ -x "$required" ]] || { echo "Missing or non-executable Android SDK tool $required" >&2;exit 2; }
done
