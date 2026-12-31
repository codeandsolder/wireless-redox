#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build a disposable RAM diagnostic replacement against an already admitted
# OpenWrt kernel. This is not a new FIT, package or physical qualification.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=wave7-production-package.sh
source "$here/wave7-production-package.sh"
[[ $# == 7 ]] || fail 'usage: PROFILE OPENWRT KERNEL ADMISSION_DIR ORIGINAL_MODULE SOURCE_REV NEW_EVIDENCE_DIR'
development_profile=$1
jobs=${WAVE7_DEVELOPMENT_JOBS:-8}
[[ $jobs =~ ^[1-9][0-9]*$ ]] || fail 'WAVE7_DEVELOPMENT_JOBS must be a positive integer'
live=${WIRELESS_REDOX_LIVE_UMAC_TEST:-0}
[[ $live == 0 || ( $live == 1 && $development_profile == coldboot ) ]] ||
    fail 'live UMAC test requires the coldboot profile'
shift
original_name=wireless_ath12k_coldboot_native
ap=0
rf=
admission_status=verified-diagnostic-ram
admission_label=diagnostic
case "$development_profile" in
    coldboot) module=$original_name; powered=0; idle=0 ;;
    coldboot-ap)
        module=$original_name; powered=0; idle=0; ap=1
        admission_status=verified-coldboot-ap-ram
        admission_label=AP
        # shellcheck source=wave7-coldboot-ap-receipt.sh
        source "$here/wave7-coldboot-ap-receipt.sh"
        ;;
    powered-reo) module=wireless_ath12k_powered_diagnostic; powered=1; idle=0 ;;
    powered-idle) module=wireless_ath12k_powered_diagnostic; powered=1; idle=1 ;;
    *) fail 'unknown development module profile' ;;
esac
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
admission=$(realpath -e "$3")
abi="$admission/abi-inputs.sha256"
original=$(realpath -e "$4")
revision=$5
evidence=$(realpath -m "$6")
repo=$(git -C "$here" rev-parse --show-toplevel)
[[ $revision =~ ^[0-9a-f]{40}$ ]] &&
    [[ $(git -C "$repo" rev-parse --verify "$revision^{commit}") == "$revision" ]] ||
    fail 'exact committed wireless source required'
check_clean_tree "$tree"
rg -Fxq 'CONFIG_EXTERNAL_SCCACHE=y' "$tree/.config"
rg -Fxq 'CONFIG_EXTERNAL_SCCACHE_COMMAND="/usr/local/libexec/sccache-client"' "$tree/.config"
rg -Fxq /usr/local/libexec/sccache-client "$tree/staging_dir/host/bin/kernel-cache.command"
check_kernel_frame_gate "$kernel/.config"
for setting in CONFIG_ARM64 CONFIG_RUST CONFIG_MODULES; do
    rg -Fxq "$setting=y" "$kernel/.config"
done
reject_match '^CONFIG_(MODULE_UNLOAD|CFG80211|MAC80211)=[ym]$' "$kernel/.config"
test "$(modinfo -F name "$original")" = "$original_name"
vermagic=$(modinfo -F vermagic "$original")
[[ -n "$vermagic" && " $vermagic " != *" mod_unload "* ]] || fail 'wrong diagnostic module vermagic'
# Bind all witnesses to the one completed admission, including the
# exact ordered Kbuild input inventory. No independent ABI argument.
test "$(cat "$admission/status")" = "$admission_status" ||
    fail "verified $admission_label RAM admission required"
test "$(cat "$admission/openwrt-revision")" = "$(git -C "$tree" rev-parse HEAD)" ||
    fail 'admitted OpenWrt revision differs'
test -f "$abi" || fail 'admitted kernel ABI receipt missing'
inputs=$(kernel_build_abi_receipt "$kernel")
printf '%s\n' "$inputs" | cmp -s - "$abi" || fail 'admitted kernel ABI input differs'
release=$(cat "$kernel/include/config/kernel.release")
test "$(cat "$admission/kernel-release")" = "$release" ||
    fail 'admitted kernel release differs'
base=$(dirname "$kernel")
ram_debug="$base/vmlinux-initramfs.debug"
ram_image="$base/vmlinux-initramfs"
admission_files=(status openwrt-revision kernel-release inputs.sha256 abi-inputs.sha256 module-closure.json kernel-payload.expected)
image_inputs=("$tree/.config" "$kernel/.config" "$kernel/Module.symvers" "$ram_debug" "$ram_image" "$original")
if (( ap )); then
    [[ -f $admission/ap-package.sha256 && ! -L $admission/ap-package.sha256 ]] ||
        fail 'AP package seal missing'
    ap_seal=$(wave7_ap_receipt_manifest "$admission") || fail 'incomplete AP package admission'
    printf '%s\n' "$ap_seal" | cmp -s - "$admission/ap-package.sha256" || fail 'AP package seal differs'
    root=${original%/lib/modules/"$release/$original_name.ko"}
    [[ $root != "$original" ]] || fail 'original AP module must be in the admitted RAM root'
    rf_profile="$root/lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin"
    [[ -f $rf_profile && ! -L $rf_profile && $(stat -c %s "$rf_profile") == 76 ]] ||
        fail 'original AP RF profile missing'
    rf=$(cat "$admission/wave7-rf.sha256")
    [[ $rf =~ ^[0-9a-f]{64}$ ]] &&
        printf '%s\n' "$rf" | cmp -s - <(modinfo -F wave7_rf_sha256 "$original") &&
        [[ $(sha256sum "$rf_profile") == "$rf  $rf_profile" ]] ||
        fail 'original AP module and RF profile differ'
    ram_config="$base/vmlinux-initramfs.config"
    [[ $(sed -n '5p' "$admission/inputs.sha256") == "$(sha256sum "$ram_config")" ]] ||
        fail 'admitted embedded RAM kernel configuration differs'
    admission_files+=(ap-package.sha256 wave7-rf.sha256)
    image_inputs+=("$ram_config" "$rf_profile")
fi
admitted_inputs=$(sha256sum "${image_inputs[@]}")
while IFS= read -r line; do
    rg -Fxq -- "$line" "$admission/inputs.sha256" || fail 'admitted RAM image input differs'
done <<< "$admitted_inputs"
module_dir=$(dirname "$original")
test "${module_dir##*/}" = "$release" && test "${original##*/}" = "$original_name.ko" ||
    fail 'original module must be in the admitted release inventory'
module_root=$(dirname "$module_dir")
payload="$admission/kernel-payload.expected"
check_kernel_payload_receipt "$module_root" "$payload" "$release"
test -f "$admission/module-closure.json" || fail 'admitted module closure required'
# Distinct names still replace the one original native radio owner.
jq -e --arg old "$original_name" --arg new "$module" \
    '.modules | has($old) and ($old == $new or (has($new) | not))' \
    "$admission/module-closure.json" >/dev/null ||
    fail 'admitted module inventory has conflicting radio owners'
mkdir -m 700 -- "$evidence"
printf '%s\n' incomplete > "$evidence/status"
work=$(mktemp -d "$evidence/work.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s\n' "$inputs" > "$evidence/abi-inputs.sha256"
printf '%s\n' "$admitted_inputs" > "$evidence/admitted-inputs.sha256"
sha256sum "${admission_files[@]/#/$admission/}" \
    > "$evidence/admission-receipt.sha256"
printf '%s\n' "$revision" > "$evidence/module-source.txt"
printf '%s\n' "$development_profile" > "$evidence/module-profile.txt"
git -C "$tree" rev-parse HEAD > "$evidence/openwrt-revision"
sha256sum "$original" > "$evidence/original-module.sha256"
if (( ap )); then
    printf '%s\n' "$ap_seal" > "$evidence/ap-package.sha256"
    cp -- "$admission/inputs.sha256" "$evidence/ap-inputs.sha256"
    printf '%s\n' "$rf" > "$evidence/wave7-rf.sha256"
fi
mkdir "$work/source" "$work/module"
git -C "$repo" archive "$revision" | tar -xf - -C "$work/source"
cmp "$work/source/kernel/probe/patches/0002-genl-native-dispatch.patch" \
    "$tree/target/linux/qualcommbe/patches-6.18/0508-netlink-native-family-dispatch-and-socket-cookie.patch"
# Use the original OpenWrt KERNEL_MAKE, including its managed compiler,
# target linker, Rust metadata and architecture selection. MO isolates all
# regenerable objects from the source checkout and admitted kernel.
# The package makefile clears MAKEFLAGS. Pass the finite job limit through
# PKG_JOBS so Kbuild starts its own jobserver.
cat > "$work/development.mk" <<'MAKE'
.PHONY: wave7-development-module
wave7-development-module:
	test "$(LINUX_DIR)" -ef "$(DEV_KERNEL)"
	+$(KERNEL_MAKE) $(PKG_JOBS) M="$(DEV_SOURCE)" MO="$(DEV_OUTPUT)" WIRELESS_REDOX_COLD_BOOT=1 WIRELESS_REDOX_WAVE7_AP=$(DEV_AP) WIRELESS_REDOX_WAVE7_RF_SHA256=$(DEV_RF) WIRELESS_REDOX_LIVE_UMAC_RECOVERY=$(DEV_LIVE) WIRELESS_REDOX_LIVE_UMAC_TEST=$(DEV_LIVE) WIRELESS_REDOX_POWERED_DIAGNOSTIC=$(DEV_POWERED) WIRELESS_REDOX_POWERED_IDLE_TRIAL=$(DEV_IDLE) modules
MAKE
make -C "$tree/package/kernel/wireless-redox" "TOPDIR=$tree" -f Makefile \
    -f "$work/development.mk" "DEV_KERNEL=$kernel" \
    "DEV_AP=$ap" "DEV_RF=$rf" "DEV_LIVE=$live" "DEV_SOURCE=$work/source/kernel/production/ath12k" \
    "DEV_OUTPUT=$work/module" "DEV_POWERED=$powered" "DEV_IDLE=$idle" \
    "PKG_JOBS=-j$jobs" V=s wave7-development-module > "$evidence/build.log" 2>&1
# Verify actual Kbuild switch selection; an older source may ignore a
# newly introduced switch instead of refusing it.
check_cfg() {
    local cfg=$1 expected=$2 present=0
    if rg -q -- "(^|[[:space:]])--cfg=wireless_redox_${cfg}([[:space:]]|$)" "$work/module/.module.o.cmd"; then
        present=1
    fi
    test "$present" = "$expected" || fail "actual module configuration differs: $cfg"
}
test -s "$work/module/.module.o.cmd"
check_cfg cold_boot 1
check_cfg wave7_ap "$ap"
check_cfg live_umac_recovery "$live"
check_cfg live_umac_test "$live"
printf 'live_umac_recovery=%s\nlive_umac_test=%s\n' "$live" "$live" > "$evidence/live-config.txt"
check_cfg powered_diagnostic "$powered"
check_cfg powered_idle_trial "$idle"
printf 'cold_boot=1\npowered_diagnostic=%s\npowered_idle_trial=%s\n' "$powered" "$idle" > "$evidence/module-config.txt"
if (( ap )); then
    check_cfg powered_pas_trial 0
    printf 'wave7_ap=1\n' >> "$evidence/module-config.txt"
fi
check_kbuild_stack "$work/module" "$module" > "$evidence/stack.log"
# Retain a smaller uncompressed ELF suitable for tmpfs insmod, preserving
# the exact linked build ID. No package or boot policy is changed.
llvm-objcopy --strip-debug "$work/module/$module.ko" "$work/$module.ko"
check_packaged_stack "$work/module/$module.ko" "$work/$module.ko" > "$evidence/packaged-stack.log"
check_kbuild_module "$work/module" "$module" "$work/$module.ko" "$work"
test "$(modinfo -F vermagic "$work/$module.ko")" = "$vermagic"
llvm-readelf -h "$work/$module.ko" > "$evidence/module.elf"
rg -q 'Machine:[[:space:]]+AArch64' "$evidence/module.elf"
if (( ap )); then
    modinfo -F wave7_rf_sha256 "$work/$module.ko" | cmp -s - "$evidence/wave7-rf.sha256" ||
        fail 'development AP module RF pin differs'
    llvm-objcopy --dump-section ".note.gnu.build-id=$work/original.note" "$original" /dev/null
    test -s "$work/original.note" || fail 'missing original AP module build ID'
    ! cmp -s "$work/kbuild.note" "$work/original.note" || fail 'AP replacement has the original module build ID'
else
    test -z "$(modinfo -F wave7_rf_sha256 "$work/$module.ko")" || fail 'development module must not carry an AP profile'
fi
modinfo "$work/$module.ko" > "$evidence/modinfo.txt"
test -z "$(modinfo -F alias "$work/$module.ko")" || fail 'development module must not autoload'
# Replay the real kernel's complete module closure with just this
# one replacement. Reflink where available; never alter image files.
mkdir "$work/closure"
cp -a --reflink=auto "$module_root/." "$work/closure/"
check_kernel_payload_receipt "$work/closure" "$payload" "$release"
rm -- "$work/closure/$release/$original_name.ko"
cp "$work/$module.ko" "$work/closure/$release/"
audit="$tree/scripts/wave7/host/wmi-transport-lifetime/audit-kernel-module-closure.py"
uv run --offline --no-project python -B "$audit" \
    --candidate "$work/closure" --kernel-symvers "$kernel/Module.symvers" \
    --linked-image "$ram_debug" "$ram_image" --nm llvm-nm \
    --kernel "$release" --vermagic "$vermagic" --require-module "$module.ko" \
    > "$evidence/module-closure.json"
jq -e --arg old "$original_name" --arg new "$module" --slurpfile original "$admission/module-closure.json" \
    '(.modules | has($new) and ($old == $new or (has($old) | not))) and
     (del(.modules[$new]) == ($original[0] | del(.modules[$old])))' \
    "$evidence/module-closure.json" >/dev/null ||
    fail 'development module closure differs from the original provider inventory'
sha256sum -c "$evidence/abi-inputs.sha256"
sha256sum -c "$evidence/admitted-inputs.sha256"
sha256sum -c "$evidence/admission-receipt.sha256"
sha256sum -c "$evidence/original-module.sha256"
if (( ap )); then
    wave7_ap_receipt_manifest "$admission" | cmp -s - "$evidence/ap-package.sha256" ||
        fail 'AP package admission changed during build'
    cmp -s "$admission/inputs.sha256" "$evidence/ap-inputs.sha256"
fi
check_kernel_payload_receipt "$module_root" "$payload" "$release"
check_clean_tree "$tree"
mv "$work/$module.ko" "$evidence/"
mv "$work/kbuild.note" "$evidence/module.note"
(cd "$evidence"; sha256sum "$module.ko" module.note > module.sha256)
printf '%s\n' development-module > "$evidence/status"
printf '%s\n' 'WAVE7 DEVELOPMENT MODULE PASS (no FIT change or hardware action)'
