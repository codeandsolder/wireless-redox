#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Execute the actual image's ARM64 BusyBox admission and wireless feature
# queries. Synthetic mountinfo/receipt inputs; no device operation.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 VERIFIED_DIAGNOSTIC_ROOT SCRATCH" >&2; exit 2; }
root=$(realpath -e "$1")
test_scratch=$(realpath -e "$2")
[[ "$root" != / ]]
work=$(mktemp -d "$test_scratch/target-policy-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/sys/class/watchdog"
cp "$root/etc/wave7/native-radio-policy" "$work/marker"
qemu=$(command -v qemu-aarch64)
loader="$root/lib/ld-musl-aarch64.so.1"
target() {
    "$qemu" -L "$root" "$loader" --library-path "$root/lib:$root/usr/lib" "$@"
}
cat > "$work/test.sh" <<'TARGET'
set -eu
root=$1
work=$2
qemu=$3
applet() {
    "$qemu" -L "$root" "$root/lib/ld-musl-aarch64.so.1" \
        --library-path "$root/lib:$root/usr/lib" "$root/bin/busybox" "$@"
}
# Every external command reached by the original admission predicate uses
# the actually installed target BusyBox, not host GNU utilities.
awk() { applet awk "$@"; }
cmp() { applet cmp "$@"; }
cat() { applet cat "$@"; }
wc() { applet wc "$@"; }
mkdir() { applet mkdir "$@"; }
. "$root/lib/functions/wave7-native-radio.sh"
cmdline='root=mtd:ubi_rootfs root=/dev/ram0 rdinit=/init panic=0 wave7.coldboot=1 clk_ignore_unused ubi.no_autoattach=1'
admit() {
    wave7_native_coldboot_admit "$work/marker" "$cmdline" "$work/sys" "$work/panic" \
        "$work/ready" "$work/hard-pid" "$work/mountinfo" "$work/attempt"
}
reject() {
    if "$@"; then printf 'unexpected acceptance: %s\n' "$*" >&2; exit 1; fi
}
wave7_native_coldboot_valid "$work/marker" "$cmdline"
reject wave7_native_coldboot_valid "$work/marker" "$cmdline panic=1"
reject wave7_native_coldboot_valid "$work/marker" "$cmdline wave7.autoprobe=1"
printf '%s\n' '0' > "$work/panic"
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' > "$work/mountinfo"
reject admit
: > "$work/ready"
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs rw' > "$work/mountinfo"
reject admit
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' \
    '13 1 0:4 /devices /alias rw,nosuid shared:2 - sysfs sysfs ro' > "$work/mountinfo"
reject admit
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' \
    '13 12 0:5 / /sys/kernel/debug ro - debugfs debugfs ro' > "$work/mountinfo"
reject admit
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' > "$work/mountinfo"
admit
[ -d "$work/attempt" ]
reject admit
wave7_native_radio_no_autoload "$root/etc"
printf '%s\n' 'WAVE7_ACTUAL_ARM64_BUSYBOX_ADMISSION_PASS'
TARGET
target "$root/bin/busybox" ash "$work/test.sh" "$root" "$work" "$qemu"
hostapd_status=0
target "$root/usr/sbin/hostapd" -v > "$work/hostapd.version" 2>&1 || hostapd_status=$?
test "$hostapd_status" = 1
target "$root/usr/sbin/wpa_supplicant" -v > "$work/supplicant.version"
rg '^hostapd v[0-9]' "$work/hostapd.version"
rg '^wpa_supplicant v[0-9]' "$work/supplicant.version"
for applet in hostapd wpa_supplicant; do
    for feature in 11ac 11ax 11be sae; do
        target "$root/usr/sbin/$applet" "-v$feature"
        printf '%s compiled feature %s PASS\n' "$applet" "$feature"
    done
done
target "$root/usr/sbin/iw" --version | rg '^iw version [0-9]'
echo WAVE7_DIAGNOSTIC_TARGET_USERSPACE_PASS
