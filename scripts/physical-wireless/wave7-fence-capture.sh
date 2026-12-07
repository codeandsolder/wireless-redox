#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
usage() {
    die "usage: $0 build NEW_BUILD_DIRECTORY KERNEL_MAKE_WRAPPER [MAKE_ARGS...] | sample NEW_RECEIPT_DIRECTORY LEASE_RECEIPT {gcc|bridge|pcie} PHASE"
}
(( $# > 0 )) || usage
case $1 in
build)
    (( $# >= 3 )) || usage
    out=$(realpath -m "$2")
    wrapper=$(realpath "$3")
    [[ -x $wrapper ]] || die "kernel make wrapper is not executable"
    shift 3
    root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
    mkdir -- "$out"
    cp -- "$root/kernel/probe/wave7_fence_capture.Kbuild" "$out/Kbuild"
    cp -- "$root/kernel/probe/"{wave7_fence_capture.c,wave7_dma_fence_helper.c,wave7_dma_fence.h} "$out/"
    "$wrapper" "$@" M="$out" modules
    sha256sum "$out/wireless_wave7_fence_capture.ko"
    ;;
sample)
    [[ $# == 5 ]] || usage
    out=$2 lease=$3 kind=$4 phase=$5
    [[ -s $lease && -f $lease ]] || die "explicit physical lease receipt required"
    case $kind in gcc|bridge|pcie) ;; *) usage ;; esac
    token "$phase" || die "invalid qualification phase"
    mkdir -- "$out"
    cp -- "$lease" "$out/lease.txt"
    printf 'incomplete\n' > "$out/status"
    printf '%s\n' "$phase" > "$out/phase"
    wave "$kind" > "$out/snapshot.txt" <<'REMOTE'
set -eu
kind=$1
boot=$(cat /proc/sys/kernel/random/boot_id)
printf 'boot=%s\nkernel=%s\n' "$boot" "$(uname -r)"
tr '\000' '\n' < /sys/firmware/devicetree/base/compatible | grep -Fxq acer,wave7
module=/sys/module/wireless_wave7_fence_capture
test -d "$module"
printf 'raw_opt_in=%s\n' "$(cat "$module/parameters/qualify_raw")"
case "$kind" in gcc|bridge|pcie) ;; *) exit 1 ;; esac
printf 'kind=%s\n' "$kind"
cat "/sys/kernel/debug/wireless_wave7_fence/$kind"
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
printf 'boot-end=%s\n' "$boot"
REMOTE
    printf 'observation-not-fenced\n' > "$out/status"
    printf '%s\n' "$out"
    ;;
*) usage ;;
esac
