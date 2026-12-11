#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build the actual Wave7 production entry; never load or bind it.
# Usage: ath12k-production-qualification.sh OPENWRT KERNEL_OUTPUT SCRATCH ARTIFACT_DIR
#        MANAGED_KERNEL_MAKE [original target kernel arguments...]
# SCRATCH and the parent of ARTIFACT_DIR must exist. ARTIFACT_DIR must not.
set -eu
tree=$(realpath -e "${1:?original OpenWrt provider tree}")
output=$(realpath -e "${2:?prepared Wave7 kernel output}")
scratch=$(realpath -e "${3:?scratch directory}")
artifact=$(realpath -m "${4:?new qualified artifact directory}")
shift 4
: "${1:?exact managed kernel make command required}"
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
config="$output/.config"
test -d "$scratch"
test -d "$(dirname -- "$artifact")"
test ! -e "$artifact"
# The receipt identifies committed source, including every external-module
# dependency. Do not label an uncommitted build with a misleading git hash.
test -z "$(git -C "$repo" status --porcelain=v1 --untracked-files=all)" ||
    { echo "production qualification requires a clean source tree" >&2; exit 1; }
revision=$(git -C "$repo" rev-parse HEAD)
test -f "$config"
for required in CONFIG_ARM64 CONFIG_RUST CONFIG_MODULES CONFIG_MODULE_UNLOAD \
    CONFIG_WIRELESS_REDOX_REGDB_VERIFY CONFIG_SYSTEM_DATA_VERIFICATION \
    CONFIG_OF CONFIG_REMOTEPROC CONFIG_MTD CONFIG_FILE_LOCKING CONFIG_WERROR; do
    rg -qx "$required=y" "$config" || { echo "missing $required=y" >&2; exit 1; }
done
rg -qx 'CONFIG_QRTR=[ym]' "$config"
if rg -q '^CONFIG_(CFG80211|MAC80211)=[ym]$' "$config"; then
    echo "legacy wireless ownership must be absent in native target" >&2
    exit 1
fi
test -s "$output/Module.symvers"
for symbol in netlink_unicast_cookie genl_sender_cookie genl_register_family genl_unregister_family sha256 verify_pkcs7_signature keyring_alloc key_create_or_update request_firmware_direct get_mtd_device_nm put_mtd_device mtd_read misc_register misc_deregister; do
    awk -v sym="$symbol" '$2==sym {found=1} END {exit !found}' "$output/Module.symvers" ||
        { echo "missing original kernel symbol: $symbol" >&2; exit 1; }
done
# The actual Wave7 package requires fatal C frame warnings at 2 KiB.
# A more permissive target threshold must not silently weaken this gate.
limit=2048
rg -qx "CONFIG_FRAME_WARN=$limit" "$config" ||
    { echo "expected CONFIG_FRAME_WARN=$limit" >&2; exit 1; }
work=$(mktemp -d "$scratch/native-ath12k-production.XXXXXXXX")
stage=
trap 'rm -rf -- "$work"; if [ -n "$stage" ]; then rm -rf -- "$stage"; fi' EXIT
trap 'exit 1' HUP INT TERM
sha256sum "$config" "$output/Module.symvers" "$output/rust/libkernel.rmeta" \
    "$output/include/generated/autoconf.h" "$output/include/config/kernel.release" \
    "$output/modules.order" "$output/vmlinux" "$output/arch/arm64/boot/Image" \
    > "$work/inputs.sha256"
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
    rg -qx "of:N\\*T\\*C$compatible(C\\*)?" "$work/aliases" ||
        { echo "missing production OF alias: $compatible" >&2; exit 1; }
done
# A valid entry must contain the actual module initialization/exit symbols,
# not only an OF table or a collection of adapter objects.
llvm-nm --defined-only "$module" > "$work/defined"
for symbol in init_module cleanup_module __this_module; do
    awk -v sym="$symbol" '$NF==sym {found=1} END {exit !found}' "$work/defined" ||
        { echo "missing production module symbol: $symbol" >&2; exit 1; }
done
llvm-nm --undefined-only "$object" > "$work/undefined"
if rg '(__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4| U (cfg80211_|ieee80211_|wiphy_))' "$work/undefined"; then
    echo "unexpected arithmetic or legacy wireless symbol" >&2
    exit 1
fi
"$repo/kernel/probe/check-stack.sh" "$limit" \
    "$work/module.o" "$work/wireless_ath12k.o" "$work/wireless_mac80211.o" \
    "$work/wireless_cfg80211.o" "$work/wireless_ieee80211.o" > "$work/stack"
cat "$work/stack"
# Modpost is necessary but not sufficient: independently prove the real
# linked export tables and recursively selected provider dependencies.
"$repo/scripts/wave7-kbuild-closure.sh" "$tree" "$output" "$module" "$work" > "$work/closure.json"
sha256sum -c "$work/inputs.sha256"
test "$(git -C "$repo" rev-parse HEAD)" = "$revision"
test -z "$(git -C "$repo" status --porcelain=v1 --untracked-files=all)"
# Publish only the already-qualified bytes. The scratch build is always
# deleted; no second build is needed for the eventual physical test.
stage=$(mktemp -d "$(dirname -- "$artifact")/.native-ath12k-artifact.XXXXXXXX")
cp -- "$module" "$stage/wireless_ath12k_native.ko"
cmp -s "$module" "$stage/wireless_ath12k_native.ko"
cp -- "$work/inputs.sha256" "$work/aliases" "$work/undefined" "$work/stack" "$work/closure.json" "$stage/"
(
    cd -- "$stage"
    printf 'revision: %s\narchitecture: arm64\nvermagic: %s\nframe_limit: %s\nphysical_bind: not_performed\n' \
        "$revision" "$vermagic" "$limit" > qualification.txt
    sha256sum wireless_ath12k_native.ko > module.sha256
)
mv -T --no-clobber -- "$stage" "$artifact"
test ! -e "$stage"
stage=
cat "$artifact/qualification.txt" "$artifact/module.sha256"
printf 'artifact: %s\n' "$artifact"
printf 'WAVE7 PRODUCTION MODULE STATIC QUALIFICATION PASS (arm64; no physical bind)\n'
