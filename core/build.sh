#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

MODE="${1:-all}"
DIST="dist"
HOST_TAG="${HOST_TAG:-linux-x86_64}"
mkdir -p "$DIST"

build_host() {
    cargo build --release --bin cairn
    cp target/release/cairn "$DIST/cairn"
    echo "Built $DIST/cairn"
}

build_android() {
    local ndk="$1" api="$2" triple="$3" tdir="$4" out="$5"
    local bin="$ndk/toolchains/llvm/prebuilt/$HOST_TAG/bin"
    local clang
    case "$triple" in
        aarch64-linux-android)   clang="aarch64-linux-android${api}-clang" ;;
        x86_64-linux-android)    clang="x86_64-linux-android${api}-clang" ;;
        armv7-linux-androideabi) clang="armv7a-linux-androideabi${api}-clang" ;;
        *) echo "Unknown target $triple"; exit 1 ;;
    esac
    if [ ! -x "$bin/$clang" ]; then
        echo "Missing $bin/$clang: this NDK does not provide API $api for $triple"
        exit 1
    fi

    rustup target add "$triple"

    local under="${triple//-/_}"
    local upper="${under^^}"
    env \
        "CC_${under}=$bin/$clang" \
        "AR_${under}=$bin/llvm-ar" \
        "CARGO_TARGET_${upper}_LINKER=$bin/$clang" \
        cargo build --release --lib --target "$triple" --target-dir "$tdir"

    local so="$tdir/$triple/release/libcairn.so"
    mkdir -p "$(dirname "$DIST/$out")"
    cp "$so" "$DIST/$out"
    if [ -x "$bin/llvm-strip" ]; then
        "$bin/llvm-strip" --strip-all "$DIST/$out"
    fi
    echo "Built $DIST/$out ($triple, API $api)"
}

case "$MODE" in
    host)
        build_host
        ;;
    new)
        : "${NDK:?Set NDK to a current Android NDK folder}"
        build_android "$NDK" 21 aarch64-linux-android target/android-new cairn.so
        ;;
    old)
        : "${NDK_OLD:?Set NDK_OLD to an NDK that still has API 19 compilers}"
        build_android "$NDK_OLD" 19 armv7-linux-androideabi target/android-old cairn4old.so
        ;;
    x86)
        : "${NDK:?Set NDK to a current Android NDK folder}"
        build_android "$NDK" 21 x86_64-linux-android target/android-x86 cairn-x86_64.so
        ;;
    armv7new)
        : "${NDK_OLD:?Set NDK_OLD to an NDK that still has API 19 compilers (it also has API 21)}"
        build_android "$NDK_OLD" 21 armv7-linux-androideabi target/android-armv7new cairn-armv7-api21.so
        ;;
    android4)
        # Android 4.1+ (API 16), armeabi-v7a. Needs an NDK that still ships API 16 compilers (e.g. r20).
        : "${NDK_OLD:?Set NDK_OLD to an NDK that has API 16 armv7 compilers}"
        build_android "$NDK_OLD" 16 armv7-linux-androideabi target/android-api16 v4/armeabi-v7a/libcairn.so
        ;;
    android5)
        # Android 5.0+ (API 21), armeabi-v7a and arm64-v8a.
        : "${NDK:?Set NDK to a current Android NDK folder}"
        build_android "$NDK" 21 armv7-linux-androideabi target/android-v5-armv7 v5/armeabi-v7a/libcairn.so
        build_android "$NDK" 21 aarch64-linux-android target/android-v5-arm64 v5/arm64-v8a/libcairn.so
        ;;
    all)
        build_host
        : "${NDK:?Set NDK to a current Android NDK folder}"
        : "${NDK_OLD:?Set NDK_OLD to an NDK that still has API 19 compilers}"
        build_android "$NDK" 21 aarch64-linux-android target/android-new cairn.so
        build_android "$NDK_OLD" 19 armv7-linux-androideabi target/android-old cairn4old.so
        ;;
    *)
        echo "Usage: $0 [all|host|new|old|x86|armv7new|android4|android5]"
        exit 1
        ;;
esac