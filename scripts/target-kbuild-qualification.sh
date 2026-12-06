#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Qualify native diagnostic composites using the exact ARM64 kernel
# build command supplied by the caller. Never substitutes a compiler, kernel
# configuration, symbol table or host module load.
# Usage: target-kbuild-qualification.sh object|modules|genl-modules KERNEL_OUTPUT SCRATCH
#        MAKE_COMMAND [original target kernel arguments...]
set -eu
mode=${1:?object, modules or genl-modules}
case "$mode" in object|modules|genl-modules) ;; *) exit 2 ;; esac
output=$(realpath "${2:?prepared target output}")
scratch=$(realpath "${3:?scratch directory}")
shift 3
: "${1:?exact managed kernel make command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
probe="$repo/kernel/probe"
config="$output/.config"
test -f "$config"
for required in CONFIG_ARM64 CONFIG_RUST CONFIG_MODULES; do
    rg -qx "$required=y" "$config" || { echo "missing $required=y" >&2; exit 1; }
done
limit=$(sed -n 's/^CONFIG_FRAME_WARN=//p' "$config")
case "$limit" in ''|*[!0-9]*) echo "invalid target frame threshold" >&2; exit 1;; esac
test "$limit" -gt 0 || { echo "target frame threshold is disabled" >&2; exit 1; }
if [ "$mode" != object ]; then
    # A full symbol table must come from the complete, identically configured
    # patched kernel, not modules_prepare or a constructed stub.
    test -s "$output/Module.symvers" || { echo "complete target Module.symvers required" >&2; exit 1; }
    for symbol in netlink_unicast_cookie genl_sender_cookie genl_register_family genl_unregister_family; do
        awk -v sym="$symbol" '$2==sym { found=1 } END { exit !found }' "$output/Module.symvers" ||
            { echo "target symbol missing: $symbol" >&2; exit 1; }
    done
    sha256sum "$output/Module.symvers"
fi
sha256sum "$config"
work=$(mktemp -d "$scratch/native-target-qualification.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir "$work/genl"
if [ "$mode" != genl-modules ]; then mkdir "$work/drivers"; fi
if [ "$mode" != object ]; then
    "$@" O="$output" M="$probe" MO="$work/genl" WIRELESS_REDOX_GENL_PROBE=1 modules
    if [ "$mode" = modules ]; then
        "$@" O="$output" M="$probe" MO="$work/drivers" WIRELESS_REDOX_GENL_PROBE=0 modules
    fi
    for module in "$work/genl/wireless_genl_probe.ko" "$work/drivers/wireless_redox_probe.ko" "$work/drivers/wireless_mt7925_probe.ko"; do
        if [ "$mode" = genl-modules ] && [ "$module" != "$work/genl/wireless_genl_probe.ko" ]; then
            continue
        fi
        test -s "$module"
        llvm-readelf -h "$module" | rg -q 'Machine:.*AArch64'
        modinfo "$module" | rg '^(name|vermagic):'
    done
else
    "$@" O="$output" M="$probe" MO="$work/genl" WIRELESS_REDOX_GENL_PROBE=1 wireless_genl_probe.o
    "$@" O="$output" M="$probe" MO="$work/drivers" WIRELESS_REDOX_GENL_PROBE=0 wireless_redox_probe.o wireless_mt7925_probe.o
fi
for object in "$work/genl/wireless_genl_probe.o" "$work/drivers/wireless_redox_probe.o" "$work/drivers/wireless_mt7925_probe.o"; do
    if [ "$mode" = genl-modules ] && [ "$object" != "$work/genl/wireless_genl_probe.o" ]; then
        continue
    fi
    test -s "$object"
    llvm-readelf -h "$object" | rg -q 'Machine:.*AArch64'
    llvm-nm --undefined-only "$object" > "$work/undefined"
    if rg '__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4' "$work/undefined"; then
        echo "unsupported wide arithmetic in $object" >&2
        exit 1
    fi
    printf 'qualified ARM64 %s (%s)\n' "${object##*/}" "$mode"
done
# Only objects with deliberately emitted compiler metadata are measured.
# Individual frame maxima are not a full call-chain/interrupt bound.
"$probe/check-stack.sh" "$limit" "$work/genl/genl_probe_main.o" "$work/genl/wireless_mac80211.o"
if [ "$mode" != genl-modules ]; then
    "$probe/check-stack.sh" "$limit" "$work/drivers/mt7925_adapter_check.o" \
        "$work/drivers/wireless_mt7925.o" "$work/drivers/wireless_mac80211.o"
fi
printf 'TARGET QUALIFICATION PASS (%s; target frame limit %s)\n' "$mode" "$limit"
