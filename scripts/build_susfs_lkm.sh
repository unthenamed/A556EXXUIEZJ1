#!/usr/bin/env bash
# Build the standalone SUSFS guard LKM against the A556E objtree produced by
# the Kleaf kernel build.  Mirrors scripts/build_kernelsu_lkm.sh: source and
# objtree are our own OSS tree, never a foreign prebuilt.
set -euo pipefail

ROOT=${ROOT:-/root/A556EXXUIEZJ1}
SRC=${SRC:-$ROOT/workspace/kernel}
KSU_REPO=${KSU_REPO:-$ROOT/third_party/KernelSU-Next-Samsung}
OBJ=${OBJ:-$ROOT/out/kbuild/a556e}
BUILD_REPO=${BUILD_REPO:-$ROOT/out/susfs/KernelSU-Next-Samsung}
DIST=${DIST:-$ROOT/out/dist/a556e-user}
KMI=${KMI:-android14-6.1}

CLANG_BIN=$ROOT/workspace/prebuilts/clang/host/linux-x86/clang-r487747c/bin
BUILD_TOOLS=$ROOT/workspace/prebuilts/build-tools/linux-x86/bin

die() { echo "error: $*" >&2; exit 1; }

[ -d "$SRC" ] || die "kernel source not found: $SRC"
[ -d "$KSU_REPO/kernel/susfs" ] || die "susfs source not found: $KSU_REPO/kernel/susfs"
[ -n "$(ls -A "$OBJ/include/config" 2>/dev/null)" ] || die "objtree not prepared: $OBJ (run build_kernelsu_lkm.sh first)"
[ -s "$OBJ/Module.symvers" ] || die "objtree has no Module.symvers: $OBJ"

# Build from a copy so the submodule stays clean.
if [ ! -d "$BUILD_REPO/kernel/susfs" ] || [ "${FORCE_COPY:-0}" = 1 ]; then
	mkdir -p "$(dirname "$BUILD_REPO")"
	rm -rf "$BUILD_REPO"
	mkdir -p "$BUILD_REPO/kernel"
	cp -a "$KSU_REPO/kernel/susfs" "$BUILD_REPO/kernel/susfs"
fi

export PATH="$CLANG_BIN:$BUILD_TOOLS:$PATH"
export ARCH=arm64

echo "== kernel source : $SRC"
echo "== objtree       : $OBJ"
echo "== module source : $BUILD_REPO/kernel/susfs"
echo "== release       : $(cat "$OBJ/include/config/kernel.release")"

make -C "$SRC" O="$OBJ" M="$BUILD_REPO/kernel/susfs" \
	ARCH=arm64 LLVM=1 LLVM_IAS=1 \
	CONFIG_DEBUG_INFO_BTF_MODULES= \
	KBUILD_MODPOST_WARN=1 \
	modules -j"$(nproc)"

KO=$BUILD_REPO/kernel/susfs/susfs_guard_lkm.ko
[ -f "$KO" ] || die "susfs_guard_lkm.ko was not produced"

mkdir -p "$DIST"
if [ -x "$CLANG_BIN/llvm-strip" ]; then
	"$CLANG_BIN/llvm-strip" --strip-debug "$KO"
fi
cp -f "$KO" "$DIST/${KMI}_susfs_guard_lkm.ko"
echo "== built: $DIST/${KMI}_susfs_guard_lkm.ko"

if command -v modinfo >/dev/null 2>&1; then
	modinfo "$DIST/${KMI}_susfs_guard_lkm.ko" | grep -E '^(filename|vermagic|name):' || true
fi
