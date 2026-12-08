#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Read-only topology receipt. Never grants a DMA fence.
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
[[ $# == 1 ]] || die "usage: $0 NEW_RECEIPT_DIRECTORY"
mkdir -- "$1"
out=$1
printf 'incomplete\n' > "$out/status"
# shellcheck disable=SC2119 # No remote arguments: the inventory is fixed.
wave > "$out/inventory.txt" <<'REMOTE'
set -eu
dt=/sys/firmware/devicetree/base
soc=$dt/soc@0
hex() { hexdump -v -e '1/1 "%02x"' "$1"; printf '\n'; }
boot=$(cat /proc/sys/kernel/random/boot_id)
printf 'boot=%s\nkernel=%s\n' "$boot" "$(uname -r)"
printf 'compatible:\n'
tr '\000' '\n' < "$dt/compatible"
tr '\000' '\n' < "$dt/compatible" | grep -Fxq acer,wave7
root=$soc/remoteproc@d100000
printf 'root boot-args='; hex "$root/boot-args"
for spec in c000000.wifi:1 soc@0:wifi:2; do
    pd=${spec##*:}
    dev=${spec%:*}
    p=/sys/bus/platform/devices/$dev
    node=$(readlink -f "$p/of_node")
    child=$root/remoteproc-pd$pd
    link=$(hex "$node/qcom,rproc")
    expected=$(hex "$child/phandle")
    test "${#link}" = 8
    test "$link" = "$expected"
    printf 'device=%s node=%s pd=%s phandle=%s\n' "$dev" "$node" "$pd" "$link"
    printf 'driver='
    if test -L "$p/driver"; then readlink -f "$p/driver"; else echo unbound; fi
    tr '\000' '\n' < "$node/compatible"
done
for node in "$root" "$root/remoteproc-pd1" "$root/remoteproc-pd2"; do
    matches=0
    for p in /sys/class/remoteproc/remoteproc*; do
        test -e "$p" || continue
        test "$(readlink -f "$p/device/of_node")" = "$node" || continue
        matches=$((matches + 1))
        printf 'remoteproc=%s name=%s state=%s node=%s\n' "$p" "$(cat "$p/name")" "$(cat "$p/state")" "$node"
    done
    test "$matches" = 1
done
for p in "$soc"/pcie@*; do
    printf 'controller=%s status=' "$p"
    if test -r "$p/status"; then tr '\000' '\n' < "$p/status"; else echo unspecified; fi
    printf 'reg='; hex "$p/reg"
    printf 'reg-names:\n'; tr '\000' '\n' < "$p/reg-names"
done
for p in /sys/bus/pci/devices /sys/class/iommu /sys/kernel/iommu_groups; do
    printf 'inventory=%s\n' "$p"
    if test -d "$p"; then ls -1 "$p"; else echo unavailable; fi
done
printf 'clock-summary:\n'
if test -r /sys/kernel/debug/clk/clk_summary; then
    head -n 3 /sys/kernel/debug/clk/clk_summary
    grep -E 'gcc_(pcie3x2|snoc_pcie3_2lane|wcss|q6_)' /sys/kernel/debug/clk/clk_summary
else
    echo unavailable
fi
printf 'gcc-readback:\n'
map=/sys/kernel/debug/regmap/1800000.clock-controller
test "$(cat "$map/range")" = 0-3f024
for reg in 18000 18004 18008 2500c 25010 25014 25018 2501c 25020 25024 25058 250a0 2505c 25060 25068 25074 25098 2509c 2e0b0 2e0b4 28000 28030 28038 28040 28048 28054 28058 28070; do
    line=$(dd if="$map/registers" bs=16 skip=$((0x$reg / 4)) count=1 2>/dev/null)
    printf "%s\n" "$line" | grep -Eq "^$reg: [0-9a-f]{8}$"
    printf "%s\n" "$line"
done
printf 'tcsr-provider:\n'
tcsr=$soc/syscon@1937000
tr '\000' '\n' < "$tcsr/compatible"
printf 'reg='; hex "$tcsr/reg"
printf 'gpio47:\n'
grep -E "gpio47[[:space:]]*:|pin 47 " /sys/kernel/debug/gpio /sys/kernel/debug/pinctrl/*/pinmux-pins
printf 'iomem:\n'; cat /proc/iomem
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
printf 'boot-end=%s\n' "$boot"
REMOTE
printf 'inventory-observed-not-fenced\n' > "$out/status"
printf '%s\n' "$out"
