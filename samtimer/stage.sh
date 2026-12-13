#!/system/bin/sh
# SamTimer-a55x: uji gate & jalankan rantai UMH untuk SM-A556E/A556EXXUIEZJ1.
# Pakai:  sh stage.sh [gate|leak|umhread|umhpipe]
# Catatan: alur manual ini memakai workdir /data/local/tmp/samtimer/ (sama dengan
# APK SamTimer/Shizuku), tapi binary dinamai samtimer-bin agar tidak menimpa
# direktori workdir milik app. Jangan jalankan dua rantai bersamaan.
set -u
SER=""
[ -n "${ANDROID_SERIAL:-}" ] && SER="-s $ANDROID_SERIAL"
BIN=/data/local/tmp/samtimer-bin
KSUD=/data/local/tmp/samtimer/ksud
UMH=/data/local/tmp/samtimer
HERE="$(cd "$(dirname "$0")" && pwd)"

adb $SER wait-for-device
adb $SER shell "mkdir -p $UMH; chmod 755 $UMH"
# Single production binary (already stripped via -s flag in Makefile)
adb $SER push "$HERE/samtimer" "$BIN" >/dev/null
adb $SER push "$HERE/assets/ksud" "$KSUD" >/dev/null
adb $SER shell "chmod 755 $BIN $KSUD"
echo "[*] pushed $(adb $SER shell ls -l $BIN | tr -d '\r')"

case "${1:-gate}" in
gate)
    echo "== mode ids (page event discovery) =="
    timeout 120 adb $SER shell "$BIN ids" 2>&1 | tail -20
    echo "== tracefs gate =="
    adb $SER shell 'ls -l /sys/kernel/tracing/events/kmem/rss_stat/trigger 2>&1; echo x > /sys/kernel/tracing/events/kmem/rss_stat/trigger 2>&1; echo write_rc=$?'
    ;;
leak)
    timeout 180 adb $SER shell "$BIN leak" 2>&1 | tail -30
    ;;
umhread)
    timeout 240 adb $SER shell "$BIN umhread" 2>&1 | tail -60
    ;;
umhpipe)
    timeout 300 adb $SER shell "$BIN umhpipe" 2>&1 | tee /tmp/samtimer-umhpipe.log | tail -80
    echo "[*] log: /tmp/samtimer-umhpipe.log"
    ;;
*)
    echo "pakai: $0 [gate|leak|umhread|umhpipe]"
    ;;
esac
