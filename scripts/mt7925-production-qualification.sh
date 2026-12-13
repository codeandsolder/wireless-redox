#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the actual production entry, never load or bind it.
# Usage: mt7925-production-qualification.sh x86_64|arm64 KERNEL_OUTPUT SCRATCH
#        MANAGED_KERNEL_MAKE [original target kernel arguments...]
set -eu
arch=${1:?expected target architecture}
case "$arch" in
    x86_64) setting=CONFIG_X86_64; machine='Advanced Micro Devices X86-64' ;;
    arm64) setting=CONFIG_ARM64; machine=AArch64 ;;
    *) echo "unsupported target architecture: $arch" >&2; exit 2 ;;
esac
output=$(realpath "${2:?prepared target output}")
scratch=$(realpath "${3:?scratch directory}")
shift 3
: "${1:?exact managed kernel make command required}"
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
config="$output/.config"
test -f "$config"
for required in "$setting" CONFIG_RUST CONFIG_MODULES CONFIG_PCI; do
    rg -qx "$required=y" "$config" || { echo "missing $required=y" >&2; exit 1; }
done
if rg -q '^CONFIG_(CFG80211|MAC80211)=[ym]$' "$config"; then
    echo "legacy wireless ownership must be absent in native target" >&2
    exit 1
fi
test -s "$output/Module.symvers"
for symbol in netlink_unicast_cookie genl_sender_cookie genl_register_family genl_unregister_family sha256; do
    awk -v sym="$symbol" '$2==sym {found=1} END {exit !found}' "$output/Module.symvers" ||
        { echo "missing original kernel symbol: $symbol" >&2; exit 1; }
done
limit=$(sed -n 's/^CONFIG_FRAME_WARN=//p' "$config")
case "$limit" in ''|*[!0-9]*) echo "invalid target frame threshold" >&2; exit 1;; esac
test "$limit" -gt 0
# The native target contract caps frames at 2048 bytes even when a
# kernel configuration permits a larger warning threshold.
test "$limit" -le 2048 || limit=2048
work=$(mktemp -d "$scratch/native-mt7925-production.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
sha256sum "$config" "$output/Module.symvers" > "$work/inputs.sha256"
revision=$(git -C "$repo" rev-parse HEAD)
"$@" O="$output" M="$repo/kernel/production/mt7925" MO="$work" wireless_mt7925_native.ko
module="$work/wireless_mt7925_native.ko"
object="$work/wireless_mt7925_native.o"
test -s "$module" && test -s "$object"
llvm-readelf -h "$module" > "$work/elf"
rg -q "Machine:.*$machine" "$work/elf"
test "$(modinfo -F name "$module")" = wireless_mt7925_native
release=$(cat "$output/include/config/kernel.release")
vermagic=$(modinfo -F vermagic "$module")
test "${vermagic%% *}" = "$release"
modinfo -F alias "$module" > "$work/aliases"
rg -iq '^pci:v000014c3d00007925' "$work/aliases"
llvm-nm --undefined-only "$object" > "$work/undefined"
if rg '(__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4| U (cfg80211_|ieee80211_|wiphy_))' "$work/undefined"; then
    echo "unexpected arithmetic or legacy wireless symbol" >&2
    exit 1
fi
# Check all target-metadata Rust objects and the actual final linked ELF.
"$repo/kernel/probe/check-stack.sh" "$limit" \
    "$work/module.o" "$work/wireless_mt7925.o" "$work/wireless_mac80211.o" \
    "$work/wireless_cfg80211.o" "$work/wireless_ieee80211.o" "$module"
sha256sum -c "$work/inputs.sha256"
test "$(git -C "$repo" rev-parse HEAD)" = "$revision"
printf 'revision: %s\narchitecture: %s\nvermagic: %s\n' "$revision" "$arch" "$vermagic"
sha256sum "$module"
printf 'MT7925 PRODUCTION MODULE STATIC QUALIFICATION PASS (%s; no physical bind)\n' "$arch"
