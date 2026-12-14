#!/usr/bin/env bash
# Build ksud (aarch64-linux-android) from our submodule with the two LKM
# assets already placed in userspace/ksud/bin/aarch64 by the LKM scripts.
set -euo pipefail

ROOT=${ROOT:-/root/A556EXXUIEZJ1}
KSU_REPO=${KSU_REPO:-$ROOT/third_party/KernelSU-Next-Samsung}
KSUD_DIR=$KSU_REPO/userspace/ksud
NDK=${NDK:-$ROOT/toolchains/ndk/android-ndk-r27c}
NDKBIN=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
SYSROOT=$NDK/toolchains/llvm/prebuilt/linux-x86_64/sysroot
DIST=${DIST:-$ROOT/out/dist/a556e-user}
TARGET_DIR=${TARGET_DIR:-$ROOT/out/ksud/target}
API=${API:-26}

die() { echo "error: $*" >&2; exit 1; }

# The distro rustc cannot build against the Android std it ships, so use the
# matching rustup toolchain if it is present.
RUSTUP_TC=${RUSTUP_TC:-/root/.rustup/toolchains/1.93.1-aarch64-unknown-linux-gnu}
if [ -x "$RUSTUP_TC/bin/rustc" ]; then
	export PATH="$RUSTUP_TC/bin:$PATH"
	export RUSTC="$RUSTUP_TC/bin/rustc"
fi

[ -x "$NDKBIN/aarch64-linux-android${API}-clang" ] || die "NDK clang not found in $NDKBIN"
[ -f "$KSUD_DIR/bin/aarch64/android14-6.1_kernelsu.ko" ] || die "ksud asset kernelsu.ko missing"
[ -f "$KSUD_DIR/bin/aarch64/android14-6.1_susfs_guard_lkm.ko" ] || die "ksud asset susfs ko missing"

export ANDROID_NDK_HOME=$NDK
export ANDROID_NDK_ROOT=$NDK
export CC_aarch64_linux_android="$NDKBIN/aarch64-linux-android${API}-clang"
export CXX_aarch64_linux_android="$NDKBIN/aarch64-linux-android${API}-clang++"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android="--sysroot=$SYSROOT -I$SYSROOT/usr/include/aarch64-linux-android -I$SYSROOT/usr/include"
export CARGO_TARGET_DIR="$TARGET_DIR"

cd "$KSUD_DIR"
cargo build --release --target aarch64-linux-android

OUT=$TARGET_DIR/aarch64-linux-android/release/ksud
[ -f "$OUT" ] || die "ksud binary not produced"

mkdir -p "$DIST"
cp -f "$OUT" "$DIST/ksud"
echo "== built: $DIST/ksud"
file "$OUT" | cut -d: -f2-
