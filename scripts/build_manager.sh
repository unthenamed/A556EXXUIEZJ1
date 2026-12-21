#!/usr/bin/env bash
# Build the renamed A556E manager APK from our KernelSU-Next-Samsung submodule.
# The build copy lives in out/, so the submodule keeps only the ksud changes.
set -euo pipefail

ROOT=${ROOT:-/root/A556EXXUIEZJ1}
KSU_REPO=${KSU_REPO:-$ROOT/third_party/KernelSU-Next-Samsung}
BUILD=${BUILD:-$ROOT/out/manager/KernelSU-Next-Samsung}
KSUD=${KSUD:-$ROOT/out/dist/a556e-user/ksud}
DIST=${DIST:-$ROOT/out/dist/a556e-user}
SDK=${SDK:-/root/android-sdk}
JAVA_HOME=${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-arm64}

SPOOF_ENV=${SPOOF_ENV:-$ROOT/scripts/a556e-spoof.env}
if [ -z "${CERT_ENV:-}" ]; then
	if [ -f "$ROOT/scripts/certs/credentials.env" ]; then
		CERT_ENV=$ROOT/scripts/certs/credentials.env
	else
		CERT_ENV=/root/keys/credentials.env
	fi
fi
PUB_ENV=${PUB_ENV:-$ROOT/scripts/certs/manager-cert.env}
[ -f "$SPOOF_ENV" ] || { echo "missing $SPOOF_ENV" >&2; exit 1; }
[ -f "$CERT_ENV" ] || { echo "missing $CERT_ENV" >&2; exit 1; }
. "$SPOOF_ENV"
. "$CERT_ENV"
if [ -f "$PUB_ENV" ]; then . "$PUB_ENV"; fi
case "${KEYSTORE_FILE:-}" in
	/*) ;;
	*) KEYSTORE_FILE="$(cd "$(dirname "$CERT_ENV")" && pwd)/$KEYSTORE_FILE" ;;
esac
[ -f "$KEYSTORE_FILE" ] || { echo "missing keystore $KEYSTORE_FILE" >&2; exit 1; }
[ -x "$KSUD" ] || { echo "ksud not built yet: $KSUD" >&2; exit 1; }

PKG=${MANAGER_PACKAGE:?}
LABEL=${MANAGER_LABEL:-Updates}
LABEL_PREFIX=${LABEL}_
PKG_PATH=${PKG//./\/}
WORDS=(${PKG//./ })
# Version code is pinned to the A556E manager release identity (33569) so
# KernelSU submodule commits do not silently change the installed APK's
# version.  Override VERSION_CODE only for a deliberate new manager release.
VERSION_CODE=${VERSION_CODE:-33569}
VERSION_NAME=${VERSION_NAME:-v3.2.0-a556e}

echo "== manager package : $PKG"
echo "== manager label   : $LABEL"
echo "== version         : $VERSION_NAME ($VERSION_CODE)"

# 1. Fresh copy of the manager project.
rm -rf "$BUILD"
mkdir -p "$(dirname "$BUILD")"
cp -a "$KSU_REPO/manager" "$BUILD"
# app/src/main/cpp/uapi symlinks five levels up to the repo-level uapi/.
rm -rf "$(dirname "$BUILD")/uapi"
cp -a "$KSU_REPO/uapi" "$(dirname "$BUILD")/uapi"

# 2. Rename the package directories and rewrite every reference.
for base in app/src/main/java app/src/main/aidl; do
	d="$BUILD/$base/com/rifsxd/ksunext"
	if [ -d "$d" ]; then
		mkdir -p "$BUILD/$base/${WORDS[0]}/${WORDS[1]}"
		mv "$d" "$BUILD/$base/${WORDS[0]}/${WORDS[1]}/${WORDS[2]}"
		rmdir "$BUILD/$base/com/rifsxd" "$BUILD/$base/com" 2>/dev/null || true
	fi
done

python3 - "$BUILD" "$PKG" <<'PY'
import os, sys
root, pkg = sys.argv[1], sys.argv[2]
repl = {
    "com.rifsxd.ksunext": pkg,
    "com/rifsxd/ksunext": pkg.replace(".", "/"),
    "com_rifsxd_ksunext": pkg.replace(".", "_"),
}
skip = {".gradle", ".git", ".kotlin", "build", "captures", ".cxx"}
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip]
    for name in filenames:
        p = os.path.join(dirpath, name)
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        new = data
        for a, b in repl.items():
            new = new.replace(a, b)
        if new != data:
            with open(p, "w", encoding="utf-8") as f:
                f.write(new)
PY

# 3. Neutral label + fixed version (no git in the build copy) + arm64 only,
#    plus manifest-visible class/alias/style/native-lib neutralization.
python3 - "$BUILD" "$LABEL" "$VERSION_CODE" "$VERSION_NAME" "$LABEL_PREFIX" <<'PY'
import glob, os, re, sys
root, label, vcode, vname, label_prefix = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
gradle = os.path.join(root, "build.gradle.kts")
s = open(gradle, encoding="utf-8").read()
s = s.replace("val managerVersionCode by extra(getVersionCode())",
              "val managerVersionCode by extra(%s)" % vcode)
s = s.replace("val managerVersionName by extra(getVersionName())",
              'val managerVersionName by extra("%s")' % vname)
s = s.replace('abiFilters("arm64-v8a", "x86_64", "riscv64")', 'abiFilters("arm64-v8a")')
s = s.replace('abiFilters += listOf("arm64-v8a", "x86_64", "riscv64")',
              'abiFilters += listOf("arm64-v8a")')
open(gradle, "w", encoding="utf-8").write(s)

# Every locale must show the neutral label, not just the default resource.
for p in glob.glob(os.path.join(root, "app/src/main/res/values*/strings.xml")):
    s = open(p, encoding="utf-8").read()
    s = re.sub(r'(<string name="app_name"[^>]*>).*?(</string>)',
               lambda m: m.group(1) + label + m.group(2), s, flags=re.S)
    open(p, "w", encoding="utf-8").write(s)

# Neutralize identifiers that are visible in the manifest or package metadata.
# Rename the application source file too so the class name is not a fingerprint.
app_dir = os.path.join(root, "app/src/main/java")
for dirpath, _, filenames in os.walk(app_dir):
    for name in filenames:
        if name == "KernelSUApplication.kt":
            os.rename(os.path.join(dirpath, name),
                      os.path.join(dirpath, "RuntimeApplication.kt"))

# The CMake source file follows its target name so the native build stays valid.
cpp_dir = os.path.join(root, "app/src/main/cpp")
adbroot_cc = os.path.join(cpp_dir, "adbroot.cc")
if os.path.exists(adbroot_cc):
    os.rename(adbroot_cc, os.path.join(cpp_dir, "apphelper.cc"))

replacements = [
    (r"\bKernelSUApplication\b", "RuntimeApplication"),
    (r"\bFlashModules\b", "ArchiveBundles"),
    (r"\bFlashAnyKernel\b", "ArchiveLegacy"),
    (r"\bFlashModule\b", "ArchiveOpener"),
    (r"\bTheme\.KernelSU\b", "Theme.Runtime"),
    (r'"kernelsu"', '"appcore"'),
    (r"libksud\.so", "libappexec.so"),
    (r"libadbroot\.so", "libapphelper.so"),
    (r"libkernelsu\.so", "libappcore.so"),
]
text_exts = {".kt", ".java", ".xml", ".cc", ".c", ".h", ".cpp",
             ".kts", ".gradle", ".txt", ".md", ".sh", ".pro"}
skip = {".gradle", ".git", ".kotlin", "build", "captures", ".cxx"}
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in skip]
    for name in filenames:
        p = os.path.join(dirpath, name)
        if os.path.splitext(name)[1] not in text_exts and name not in {
            "CMakeLists.txt", "AndroidManifest.xml", "shortcuts.xml",
            "update_binary.sh", "update-binary", "updater-script",
        }:
            continue
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        new = data
        for pat, repl in replacements:
            new = re.sub(pat, repl, new)
        if os.path.basename(p) == "CMakeLists.txt":
            new = re.sub(r"\bkernelsu\b", "appcore", new)
            new = re.sub(r"\badbroot\b", "apphelper", new)
        # Keep the display string neutral in user-facing installer/UI strings.
        if os.path.basename(p) in {"update_binary.sh", "updater_script.sh"}:
            new = new.replace("KernelSU-Next", label)
        if p.endswith("app/build.gradle.kts"):
            new = new.replace("KernelSU_Next_", label_prefix)
        if os.path.basename(p) == "settings.gradle.kts":
            new = new.replace('rootProject.name = "KernelSU-Next"',
                              'rootProject.name = "%s"' % label)
        if os.path.basename(p) in {"MainActivity.kt", "Flash.kt",
                                   "Module.kt", "Install.kt", "Settings.kt",
                                   "LogEvent.kt", "ExecuteModuleAction.kt"}:
            new = new.replace("KernelSU_Next_", label_prefix)
        if os.path.basename(p) in {"jni.cc", "RuntimeApplication.kt"}:
            new = new.replace("KernelSU-Next", label)
        if new != data:
            with open(p, "w", encoding="utf-8") as f:
                f.write(new)
PY

# 4. ksud as a neutrally named native library (manager runs it from nativeLibraryDir).
mkdir -p "$BUILD/app/src/main/jniLibs/arm64-v8a"
cp -f "$KSUD" "$BUILD/app/src/main/jniLibs/arm64-v8a/libappexec.so"

# 5. Gradle properties: signing material + local SDK.
{
	echo 'android.experimental.enableNewResourceShrinker.preciseShrinking=true'
	echo 'android.enableAppCompileTimeRClass=true'
	echo 'android.useAndroidX=true'
	echo 'org.gradle.parallel=true'
	echo 'org.gradle.vfs.watch=true'
	echo 'org.gradle.jvmargs=-Xmx3g'
	echo 'android.r8.maxWorkers=4'
	echo "KEYSTORE_FILE=$KEYSTORE_FILE"
	echo "KEYSTORE_PASSWORD=$STORE_PASSWORD"
	echo "KEY_ALIAS=$KEY_ALIAS"
	echo "KEY_PASSWORD=$KEY_PASSWORD"
} > "$BUILD/gradle.properties"
echo "sdk.dir=$SDK" > "$BUILD/local.properties"

# 6. Build.
export JAVA_HOME
export ANDROID_HOME=$SDK
export ANDROID_SDK_ROOT=$SDK
export PATH="$JAVA_HOME/bin:$PATH"
cd "$BUILD"
./gradlew --no-daemon clean assembleRelease

APK=$(find "$BUILD/app/build/outputs/apk/release" -maxdepth 1 -name '*.apk' | head -1)
[ -n "$APK" ] || { echo "APK not produced" >&2; exit 1; }
mkdir -p "$DIST"
cp -f "$APK" "$DIST/a556e-manager.apk"
echo "== built: $DIST/a556e-manager.apk"
SIGNER=$("$SDK/build-tools/36.1.0/apksigner" verify --print-certs "$DIST/a556e-manager.apk" |
	grep 'Signer #1 certificate SHA-256 digest' | awk '{print $NF}')
echo "== signer SHA-256: ${SIGNER:-unknown}"
if [ -n "${MANAGER_CERT_HASH:-}" ] && [ -n "$SIGNER" ]; then
	if [ "$SIGNER" != "$MANAGER_CERT_HASH" ]; then
		echo "error: APK cert hash does not match the hash baked into kernelsu.ko" >&2
		exit 1
	fi
	echo "== certificate matches scripts/certs/manager-cert.env"
fi
