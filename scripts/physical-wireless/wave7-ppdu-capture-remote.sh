#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Runs only on the exact leased stock device. Stdout is the binary capture.
set -eu
[ "$#" = 6 ]
module=$1 boot=$2 sha=$3 seconds=$4 wbm_parent=$5 plugin=$6
name=wireless_wave7_ppdu_capture
stock=0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30
dir=$(dirname "$module")
snapshot() {
    test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot" || return 1
    if [ "$wbm_parent" != 0 ]; then
        # The host has verified the exact caller instruction and derived
        # the return PC from this base. Recheck both before and after.
        test "$(cat /sys/module/ath12k_wifi7/sections/.text)" = "$plugin" || return 1
        printf '%s  %s\n' 8d1ba9898861aa194c10f86e9f798effa846c5160ac216c1d0ab22431b3a9bf3 "/lib/modules/$(uname -r)/ath12k_wifi7.ko" |
            sha256sum -c || return 1
    fi
    changes=$(uci changes wireless) || return 1
    test -z "$changes" || return 1
    sha256sum /etc/config/wireless || return 1
    for member in c000000.wifi soc@0:wifi; do
        driver=$(readlink "/sys/bus/platform/devices/$member/driver") || return 1
        test "${driver##*/}" = ath12k_wifi7_ahb || return 1
        printf '%s %s\n' "$member" "$driver"
    done
    printf '%s  %s\n' "$stock" "/lib/modules/$(uname -r)/ath12k.ko" |
        sha256sum -c || return 1
    # Dynamic multicast TXQ counters can legitimately change during
    # capture. Compare the original AP/link identity and RF configuration,
    # rather than treating traffic as a reconfiguration.
    info=$(iw dev ap-mld0 info) || return 1
    printf '%s\n' "$info" | awk '
        /^[[:space:]]*(Interface |ifindex |wdev |addr |ssid |type |MLD with links:| - link ID|channel |txpower |Radios:)/ { print }
    ' || return 1
    for remoteproc in /sys/class/remoteproc/remoteproc*/state; do
        test -f "$remoteproc" || return 1
        state=$(cat "$remoteproc") || return 1
        test "$state" = running || return 1
        printf '%s %s\n' "$remoteproc" "$state"
    done
}
test ! -e "/sys/module/$name"
printf '%s  %s\n' "$sha" "$module" | sha256sum -c >&2
snapshot > "$dir/before"
grep -q 'MLD with links:' "$dir/before"
dmesg | tail -n 40 >&2
cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    if [ -e "/sys/module/$name" ]; then
        rmmod "$name" >&2 || rc=1
    fi
    if [ -e "/sys/module/$name" ]; then
        echo 'observer removal failed' >&2
        rc=1
    fi
    if snapshot > "$dir/after" && cmp -s "$dir/before" "$dir/after"; then
        echo 'original stock binding/configuration restored' >&2
    else
        echo 'stock binding/configuration mismatch' >&2
        rc=1
    fi
    dmesg | tail -n 40 >&2
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
if [ "$wbm_parent" = 0 ]; then
    insmod "$module" >&2
else
    insmod "$module" "wbm_parent=$wbm_parent" >&2
fi
sleep "$seconds"
cat "/sys/kernel/debug/$name/reports"
