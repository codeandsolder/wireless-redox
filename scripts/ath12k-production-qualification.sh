#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the actual Wave7 production entry; never load or bind it.
# Usage: ath12k-production-qualification.sh KERNEL_OUTPUT SCRATCH
#        MANAGED_KERNEL_MAKE [original target kernel arguments...]
set -eu
output=$(realpath "${1:?prepared Wave7 kernel output}")
scratch=$(realpath "${2:?scratch directory}")
shift 2
: "${1:?exact managed kernel make command required}"
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
config="$output/.config"
test -f "$config"
for required in CONFIG_ARM64 CONFIG_RUST CONFIG_MODULES CONFIG_OF CONFIG_REMOTEPROC; do
    rg -qx "$required=y" "$config" || { echo "missing $required=y" >&2; exit 1; }
done
rg -qx 'CONFIG_QRTR=[ym]' "$config"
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
work=$(mktemp -d "$scratch/native-ath12k-production.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
sha256sum "$config" "$output/Module.symvers" > "$work/inputs.sha256"
revision=$(git -C "$repo" rev-parse HEAD)
"$@" O="$output" M="$repo/kernel/production/ath12k" MO="$work" wireless_ath12k_native.ko
module="$work/wireless_ath12k_native.ko"
object="$work/wireless_ath12k_native.o"
test -s "$module" && test -s "$object"
llvm-readelf -h "$module" > "$work/elf"
rg -q 'Machine:.*AArch64' "$work/elf"
test "$(modinfo -F name "$module")" = wireless_ath12k_native
release=$(cat "$output/include/config/kernel.release")
vermagic=$(modinfo -F vermagic "$module")
test "${vermagic%% *}" = "$release"
modinfo -F alias "$module" > "$work/aliases"
for compatible in qcom,ipq5332-wifi qcom,qcn6432-wifi; do
    rg -qx "of:N\*T\*C$compatible(C\*)?" "$work/aliases" ||
        { echo "missing production OF alias: $compatible" >&2; exit 1; }
done
llvm-nm --undefined-only "$object" > "$work/undefined"
if rg '(__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4| U (cfg80211_|ieee80211_|wiphy_))' "$work/undefined"; then
    echo "unexpected arithmetic or legacy wireless symbol" >&2
    exit 1
fi
"$repo/kernel/probe/check-stack.sh" "$limit" "$work/module.o" "$work/wireless_ath12k.o" "$work/wireless_mac80211.o"
sha256sum -c "$work/inputs.sha256"
test "$(git -C "$repo" rev-parse HEAD)" = "$revision"
printf 'revision: %s\narchitecture: arm64\nvermagic: %s\n' "$revision" "$vermagic"
sha256sum "$module"
printf 'WAVE7 PRODUCTION MODULE STATIC QUALIFICATION PASS (arm64; no physical bind)\n'
