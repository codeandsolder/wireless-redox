#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Link a Wave7 entry without loading or binding it. The optional
# cold-boot composition profiles check the non-removable module off-board,
# diagnostic and retained PPE graph. It cannot qualify a production entry.
# Usage: ath12k-production-qualification.sh [--coldboot-composition|--coldboot-ap-composition] KERNEL_OUTPUT SCRATCH ARTIFACT_DIR
#        MANAGED_KERNEL_MAKE [original target kernel arguments...]
# SCRATCH and the parent of ARTIFACT_DIR must exist. ARTIFACT_DIR must not.
set -eu
profile=production
name=wireless_ath12k_native
ap=0
rf_pin=
case "${1:-}" in
    --coldboot-composition|--coldboot-ap-composition)
        profile=${1#--}
        shift
        name=wireless_ath12k_coldboot_native
        if [ "$profile" = coldboot-ap-composition ]; then
            # The empty input cannot parse as a board record. This check
            # exercises the real AP linkage without authorizing any RF use.
            ap=1
            rf_pin=$(printf '' | sha256sum | cut -d' ' -f1)
        fi
        ;;
esac
output=$(realpath "${1:?prepared Wave7 kernel output}")
scratch=$(realpath "${2:?scratch directory}")
artifact=$(realpath -m "${3:?new qualified artifact directory}")
shift 3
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
for required in CONFIG_ARM64 CONFIG_RUST CONFIG_MODULES \
    CONFIG_WIRELESS_REDOX_REGDB_VERIFY CONFIG_SYSTEM_DATA_VERIFICATION \
    CONFIG_OF CONFIG_REMOTEPROC CONFIG_MTD CONFIG_FILE_LOCKING CONFIG_WERROR; do
    rg -qx "$required=y" "$config" || { echo "missing $required=y" >&2; exit 1; }
done
rg -qx 'CONFIG_QRTR=[ym]' "$config"
if [ "$profile" = production ]; then
    rg -qx 'CONFIG_MODULE_UNLOAD=y' "$config" ||
        { echo "production requires CONFIG_MODULE_UNLOAD=y" >&2; exit 1; }
else
    if ! rg -qx '# CONFIG_MODULE_UNLOAD is not set' "$config" ||
        rg -q '^CONFIG_MODULE_UNLOAD=' "$config"; then
        echo "cold-boot composition requires a non-removable kernel" >&2
        exit 1
    fi
    set -- "$@" WIRELESS_REDOX_COLD_BOOT=1 WIRELESS_REDOX_COMPOSITION_CHECK=1 \
        WIRELESS_REDOX_LIVE_UMAC_RECOVERY=0 WIRELESS_REDOX_LIVE_UMAC_TEST=0 \
        WIRELESS_REDOX_POWERED_DIAGNOSTIC=0 WIRELESS_REDOX_POWERED_IDLE_TRIAL=0
fi
set -- "$@" "WIRELESS_REDOX_WAVE7_AP=$ap" "WIRELESS_REDOX_WAVE7_RF_SHA256=$rf_pin"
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
sha256sum "$config" "$output/Module.symvers" "$output/rust/libkernel.rmeta" "$output/include/config/kernel.release" > "$work/inputs.sha256"
"$@" O="$output" M="$repo/kernel/production/ath12k" MO="$work" "$name.ko"
module="$work/$name.ko"
object="$work/$name.o"
test -s "$module" && test -s "$object"
llvm-readelf -h "$module" > "$work/elf"
rg -q 'Machine:.*AArch64' "$work/elf"
test "$(modinfo -F name "$module")" = "$name"
test "$(modinfo -F wave7_rf_sha256 "$module")" = "$rf_pin"
test -s "$work/.module.o.cmd" && test -s "$work/.firmware_helper.o.cmd"
ap_cfg='(^|[[:space:]])--cfg=wireless_redox_wave7_ap([[:space:]]|$)'
rf_cfg='-DWIRELESS_REDOX_WAVE7_RF_SHA256='
if [ "$ap" = 1 ]; then
    rg -q -- "$ap_cfg" "$work/.module.o.cmd"
    rg -q -- "${rf_cfg}${rf_pin}([[:space:]]|$)" "$work/.firmware_helper.o.cmd"
elif rg -q -- "$ap_cfg" "$work/.module.o.cmd" || rg -q -- "$rf_cfg" "$work/.firmware_helper.o.cmd"; then
    echo "unexpected AP configuration" >&2
    exit 1
fi
release=$(cat "$output/include/config/kernel.release")
vermagic=$(modinfo -F vermagic "$module")
test "${vermagic%% *}" = "$release"
modinfo -F alias "$module" > "$work/aliases"
llvm-nm --defined-only "$module" > "$work/defined"
llvm-nm --undefined-only "$module" > "$work/linked-undefined"
if [ "$profile" = production ]; then
    for compatible in qcom,ipq5332-wifi qcom,qcn6432-wifi; do
        rg -qx "of:N\\*T\\*C$compatible(C\\*)?" "$work/aliases" ||
            { echo "missing production OF alias: $compatible" >&2; exit 1; }
    done
    required_symbols="init_module cleanup_module __this_module"
else
    test ! -s "$work/aliases" || { echo "cold-boot module autoloads" >&2; exit 1; }
    # Rust's module! emits an addressable cleanup_module even with
    # CONFIG_MODULE_UNLOAD=n. The linked module descriptor must have
    # only an init callback. Inspect its actual relocations, not the
    # compiler's unused .exit.data address witness.
    llvm-readelf -rW "$module" > "$work/relocations"
    awk '
        /^Relocation section / { descriptor = $3 == "\047.rela.gnu.linkonce.this_module\047"; next }
        descriptor && $5 == "init_module" { ++init }
        descriptor && $5 == "cleanup_module" { ++cleanup }
        END { exit !(init == 1 && !cleanup) }
    ' "$work/relocations" ||
        { echo "unexpected cold-boot module callbacks" >&2; exit 1; }
    case " $vermagic " in
        *" mod_unload "*) echo "removable cold-boot kernel ABI" >&2; exit 1 ;;
    esac
    required_symbols="init_module __this_module"
    test -s "$work/.module.o.cmd"
    for flag in cold_boot composition_check; do
        rg -q -- "(^|[[:space:]])--cfg=wireless_redox_${flag}([[:space:]]|$)" "$work/.module.o.cmd" ||
            { echo "missing cold-boot composition flag: $flag" >&2; exit 1; }
    done
    if rg -q -- '--cfg=wireless_redox_(live_umac_|powered_)' "$work/.module.o.cmd"; then
        echo "unexpected active diagnostic flags" >&2
        exit 1
    fi
    modinfo -F depends "$module" | tr ',' '\n' | rg -qx 'qcom[-_]ppe' ||
        { echo "missing linked qcom-ppe dependency" >&2; exit 1; }
    for symbol in qcom_ppe_ds_recover qcom_ppe_ds_restart; do
        awk -v sym="$symbol" '$2==sym && $3~/\/qcom-ppe$/ && $4=="EXPORT_SYMBOL_GPL" {found=1} END {exit !found}' "$output/Module.symvers" ||
            { echo "missing qcom-ppe export: $symbol" >&2; exit 1; }
        awk -v sym="$symbol" '$(NF-1)=="U" && $NF==sym {found=1} END {exit !found}' "$work/linked-undefined" ||
            { echo "missing linked qcom-ppe call: $symbol" >&2; exit 1; }
    done
fi
for symbol in $required_symbols; do
    awk -v sym="$symbol" '$NF==sym {found=1} END {exit !found}' "$work/defined" ||
        { echo "missing module symbol: $symbol" >&2; exit 1; }
done
llvm-nm --undefined-only "$object" > "$work/undefined"
if rg '(__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4| U (cfg80211_|ieee80211_|wiphy_))' "$work/undefined"; then
    echo "unexpected arithmetic or legacy wireless symbol" >&2
    exit 1
fi
"$repo/kernel/probe/check-stack.sh" "$limit" \
    "$work/module.o" "$work/wireless_ath12k.o" "$work/wireless_mac80211.o" \
    "$work/wireless_cfg80211.o" "$work/wireless_ieee80211.o" \
    "$module" > "$work/stack" || { cat "$work/stack" >&2; exit 1; }
cat "$work/stack"
sha256sum -c "$work/inputs.sha256"
test "$(git -C "$repo" rev-parse HEAD)" = "$revision"
test -z "$(git -C "$repo" status --porcelain=v1 --untracked-files=all)"
# Publish only the already-qualified bytes. The scratch build is always
# deleted; no second build is needed for the eventual physical test.
stage=$(mktemp -d "$(dirname -- "$artifact")/.native-ath12k-artifact.XXXXXXXX")
cp -- "$module" "$stage/$name.ko"
cmp -s "$module" "$stage/$name.ko"
cp -- "$work/inputs.sha256" "$work/aliases" "$work/undefined" "$work/linked-undefined" "$work/stack" "$stage/"
(
    cd -- "$stage"
    printf 'revision: %s\narchitecture: arm64\nvermagic: %s\nframe_limit: %s\nphysical_bind: not_performed\n' \
        "$revision" "$vermagic" "$limit" > qualification.txt
    printf 'profile: %s\n' "$profile" >> qualification.txt
    sha256sum "$name.ko" > module.sha256
)
mv -T --no-clobber -- "$stage" "$artifact"
test ! -e "$stage"
stage=
cat "$artifact/qualification.txt" "$artifact/module.sha256"
printf 'artifact: %s\n' "$artifact"
if [ "$profile" = production ]; then
    printf 'WAVE7 PRODUCTION MODULE STATIC QUALIFICATION PASS (arm64; no physical bind)\n'
else
    printf 'WAVE7 COLD-BOOT COMPOSITION PASS (arm64; off-board only)\n'
fi
