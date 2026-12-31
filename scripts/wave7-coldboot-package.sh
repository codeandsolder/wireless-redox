#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Separate diagnostic admission: actual signed package set and linked RAM FIT.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=wave7-production-package.sh
source "$here/wave7-production-package.sh"
# shellcheck source=wave7-coldboot-ap-receipt.sh
source "$here/wave7-coldboot-ap-receipt.sh"
fail() { printf 'Wave7 cold-boot package: %s\n' "$*" >&2; exit 1; }
ap=0
firmware_root=
if [[ ${1:-} == --ap ]]; then
    [[ $# -ge 12 ]] || fail 'supply --ap PROFILE.json EVIDENCE before the nine image arguments'
    ap=1
    review=$(realpath -e "$2")
    measurements=$(realpath -e "$3")
    shift 3
    if [[ ${1:-} == --firmware-root ]]; then
        [[ $# == 11 ]] || fail 'supply --firmware-root PRIVATE_OVERLAY before the nine image arguments'
        firmware_root=$(realpath -e "$2")
        shift 2
    fi
fi
[[ $# == 9 ]] || fail 'usage: [--ap PROFILE.json EVIDENCE [--firmware-root PRIVATE_OVERLAY]] OPENWRT KERNEL ROOT RAM_FIT RAM_DTB BUILT_RAM_CONFIG SOURCE_REV OPENWRT_HOST_VERIFIER_REV EVIDENCE_DIR'
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
root=$(realpath -e "$3")
fit=$(realpath -e "$4")
dtb=$(realpath -e "$5")
ram_config=$(realpath -e "$6")
revision=$7
host_revision=$8
evidence=$(realpath -m "$9")
repo=$(git -C "$here" rev-parse --show-toplevel)
[[ "$revision" =~ ^[0-9a-f]{40}$ && "$root" != / ]] || fail 'invalid source/root'
# An unpublished diagnostic is permitted only from its explicitly pinned,
# remote integration history, not from an arbitrary local checkpoint.
check_clean_tree "$tree"
pin="$tree/package/kernel/wireless-redox/source.mk"
owrt_revision=$(git -C "$tree" rev-parse HEAD)
module=wireless_ath12k_coldboot_native
package=kmod-wireless-redox-ath12k-coldboot
base=$(dirname "$kernel")
module_build="$base/wireless-redox-$revision/kernel/production/ath12k"
fit_args=()
if (( ap )); then
    source_receipt=$(check_coldboot_ap_source "$repo" "$revision" "$pin")
    package+=-ap
    fit_args+=("$module_build")
else
    source_receipt=$(check_diagnostic_source "$repo" "$revision" "$pin")
fi
archive="$tree/dl/wireless-redox-$revision.tar.gz"
vendor=$(dfs_vendor_archive "$tree")
apk="$tree/staging_dir/host/bin/apk"
inventory="$tree/tmp/.packageinfo"
config="$tree/.config"
package_repo="$tree/staging_dir/packages/qualcommbe"
release=$(cat "$kernel/include/config/kernel.release")
abi=$(cat "$kernel/.vermagic")
[[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$abi" =~ ^[0-9a-f]{32}$ ]] || fail 'invalid kernel ABI'
rg -Fxq "WIRELESS_REDOX_SOURCE_VERSION:=$revision" "$pin"
for pair in "SOURCE_HASH:$archive" "DFS_VENDOR_HASH:$vendor"; do
    hash=$(sha256sum "${pair#*:}")
    rg -Fxq "WIRELESS_REDOX_${pair%%:*}:=${hash%% *}" "$pin"
done
test ! -e "$evidence" && test ! -L "$evidence" || fail 'new evidence directory required'
mkdir "$evidence"
work=$(mktemp -d "$evidence/work.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s\n' incomplete > "$evidence/status"
# Host-side verification is not part of the linked artifact. Pin its
# published revision independently, so a verifier correction does not
# relabel or rebuild the image it is verifying.
host_receipt=$(check_remote_source "$tree" "$host_revision" refs/heads/main)
host_head=${host_receipt%%$'\t'*}
mkdir "$evidence/host-verifier"
printf '%s\n' "$host_revision" > "$evidence/host-verifier/revision"
printf '%s\n' "$host_head" > "$evidence/host-verifier/remote-main"
git -C "$tree" show "$host_revision:scripts/wave7/host/verify-wave7-regdb.sh" > "$evidence/host-verifier/regdb.sh"
test -s "$evidence/host-verifier/regdb.sh"
version=$(inventory_field "$package" Version "$inventory")
version=${version//<LINUX_VERSION>/$release}
native_apk="$package_repo/$package-$version.apk"
dfs_version=$(inventory_field wireless-dfs-store Version "$inventory")
dfs_apk="$package_repo/wireless-dfs-store-$dfs_version.apk"
regdb_version=$(inventory_field wireless-regdb Version "$inventory")
regdb_apk="$package_repo/wireless-regdb-$regdb_version.apk"
installed="$root/lib/modules/$release/$module.ko"
# Bind the actual original inputs before any expensive acceptance check.
# A changed file may not inherit a receipt from an earlier validation.
sha256sum "$fit" "$base/vmlinux-initramfs" "$base/vmlinux-initramfs.debug" "$dtb" "$ram_config" \
    "$config" "$kernel/.config" "$kernel/Module.symvers" "$kernel/.vermagic" \
    "$kernel/include/config/kernel.release" "$pin" "$archive" "$vendor" \
    "$inventory" "$tree/public-key.pem" "$package_repo/packages.adb" \
    "$native_apk" "$dfs_apk" "$regdb_apk" "$installed" \
    "$evidence/host-verifier/"{revision,remote-main,regdb.sh} > "$evidence/inputs.sha256"
if (( ap )); then
    sha256sum "$review" "$measurements" "$module_build/.module.o.cmd" \
        "$module_build/.firmware_helper.o.cmd" "$module_build/$module.ko" \
        "$root/lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin" \
        "$root/lib/functions/wave7-native-ap.sh" "$root/etc/wave7/native-radio-firmware-ap.sha256" \
        >> "$evidence/inputs.sha256"
fi
# Future development builds can consume this exact ABI receipt directly.
# Do not derive it later from an independently modified build directory.
kernel_build_abi_receipt "$kernel" > "$evidence/abi-inputs.sha256"
check_image_dtb_replay "$tree" "$kernel" "$work" "$dtb"
cp "$work/dtb-replay.log" "$evidence/"
check_source_archive "$repo" "$tree" "$archive" "$revision" "$work" \
    "$base/wireless-redox-$revision" "$module"
"$tree/scripts/wave7/host/check-native-coldboot-kernel.sh" "$kernel/.config"
check_kernel_frame_gate "$kernel/.config"
check_kernel_crypto "$kernel/.config"
rg -Fxq CONFIG_PACKAGE_kmod-qcom-ppe=y "$config" || fail 'missing wired PPE image package'
check_dynamic_providers "$kernel/.config" "$root" "$release"
"$tree/scripts/wave7/host/check-native-regdb-kernel.sh" "$kernel"
"$tree/scripts/wave7/host/verify-wave7-coldboot-fit.sh" "$fit" "$base/vmlinux-initramfs" \
    "$base/vmlinux-initramfs.debug" "$dtb" "$config" "$ram_config" "$root" "$kernel" "${fit_args[@]}"

check_image_package_authenticity "$tree" "$root" "$work" "$release" "$abi" "$native_apk" "$dfs_apk" "$regdb_apk"
replay_overlay="$tree/files"
if [[ -n $firmware_root ]]; then
    replay_overlay="$work/verified-firmware-overlay"
    prepare_coldboot_ap_replay_overlay "$tree" "$config" "$firmware_root" "$replay_overlay"
fi
check_image_root_replay "$tree" "$root" "$work" "$evidence/root-replay.json" "$replay_overlay"
check_image_source_revision "$tree" "$owrt_revision" "$root"
check_boot_policy_source "$tree" "$owrt_revision" "$root" "$work"
check_wireless_script_package_sources "$tree" "$tree" "$root" "$package_repo" \
    "$work/image-keys" "$work" "$evidence/wireless-script-source.json"
cp "$work/installed-archives.sha256" "$evidence/"
bash "$evidence/host-verifier/regdb.sh" "$tree" "$kernel" "$regdb_apk" "$root" "$work" > "$evidence/regdb.log"
# Reject any host verifier which mutates the actual linked root, including
# empty APK cache directories; do not normalize the measured image.
"$here/wave7-package-tool.sh" "$work" wave7-root-inventory \
    --verify-report "$root" "$evidence/root-replay.json"
[[ "${version%-r*}" == "$release.${dfs_version%-r*}" ]] || fail 'driver and DFS source versions differ'
test "$(inventory_field "$package" Source "$inventory")" = "${archive##*/}"
"$apk" adbdump "$native_apk" > "$evidence/driver-apk.metadata"
metadata="$evidence/driver-apk.metadata"
test "$(apk_field name "$metadata")" = "$package"
test "$(apk_field arch "$metadata")" = "$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$config")"
test "$(apk_field version "$metadata")" = "$version"
test "$(apk_field license "$metadata")" = GPL-2.0-only
apk_list depends "$metadata" > "$work/depends"
rg -q "^kernel=$release~$abi-r[0-9]+$" "$work/depends" || fail 'wrong diagnostic APK kernel ABI'
for conflict in cfg80211 mac80211 wireless-redox-qualification; do
    rg -Fxq "!kmod-$conflict" "$work/depends" || fail "missing conflict $conflict"
done
for dependency in kmod-qrtr-smd kmod-qrtr-mhi kmod-crypto-cmac wireless-regdb wireless-dfs-store; do
    rg -q "^${dependency}([-=~<>]|$)" "$work/depends" || fail "missing dependency $dependency"
done
mkdir "$work/driver" "$work/dfs"
"$apk" --allow-untrusted extract --destination "$work/driver" --no-chown "$native_apk"
"$apk" --allow-untrusted extract --destination "$work/dfs" --no-chown "$dfs_apk"
binary="$work/driver/lib/modules/$release/$module.ko"
mapfile -t modules < <(find "$work/driver" -name '*.ko*' -print)
[[ "${#modules[@]}" == 1 && "${modules[0]}" == "$binary" ]] || fail 'wrong module inventory'
cmp "$binary" "$installed"
test "$(modinfo -F name "$binary")" = "$module"
if (( ap )); then
    check_coldboot_ap_profile "$tree" "$owrt_revision" "$root" "$work/driver" "$config" \
        "$work" "$review" "$measurements" > "$evidence/wave7-rf.sha256"
    modinfo -F wave7_rf_sha256 "$binary" | cmp -s - "$evidence/wave7-rf.sha256" ||
        fail 'RF pin differs from packaged AP module'
    rg -q '^kmod-qcom-ppe([-=~<>]|$)' "$work/depends" || fail 'missing native AP PPE dependency'
else
    modinfo -F wave7_rf_sha256 "$binary" | cmp -s - /dev/null ||
        fail 'AP module requires explicit AP package verification'
fi
llvm-readelf -h "$binary" > "$evidence/module.elf"
rg -q 'Machine:[[:space:]]+AArch64' "$evidence/module.elf"
check_kbuild_module "$base/wireless-redox-$revision/kernel/production/ath12k" "$module" "$binary" "$work"
check_kbuild_packaging "$tree" "$base/wireless-redox-$revision/kernel/production/ath12k/$module.ko" "$binary" "$work"
cp "$work/kbuild-rstrip.log" "$evidence/"
check_kbuild_stack "$base/wireless-redox-$revision/kernel/production/ath12k" "$module" > "$evidence/stack.log"
check_packaged_stack "$base/wireless-redox-$revision/kernel/production/ath12k/$module.ko" \
    "$binary" > "$evidence/packaged-stack.log"
IFS= read -r witness < "$kernel/modules.order"
[[ "$witness" == *.o && "$witness" != /* && "$witness" != *..* ]] || fail 'invalid kernel module witness'
vermagic=$(modinfo -F vermagic "$kernel/${witness%.o}.ko")
test "$(modinfo -F vermagic "$binary")" = "$vermagic"
[[ " $vermagic " != *" mod_unload "* ]] || fail 'unloadable diagnostic module'
for path in etc/wave7/native-radio-policy etc/wave7/native-radio-firmware-5g.sha256 etc/wave7/native-radio-firmware-6g.sha256; do
    cmp "$work/driver/$path" "$root/$path"
done
for path in usr/sbin/wireless-dfs-store etc/init.d/wireless-dfs-store etc/hotplug.d/misc/90-wireless-dfs-store; do
    cmp "$work/dfs/$path" "$root/$path"
done
check_dfs_package_source "$tree" "$kernel" "$work/pinned/wireless-redox-$revision" "$work" \
    "$work/dfs/usr/sbin/wireless-dfs-store"
cp "$work/"{dfs-inputs.sha256,dfs-source.log,dfs-rstrip.log,dfs-build-paths.txt,dfs-cargo-metadata.json} "$evidence/"
for path in etc/wireless-redox-dfs overlay/persistent; do
    test ! -e "$work/dfs/$path" && test ! -L "$work/dfs/$path"
    test ! -e "$root/$path" && test ! -L "$root/$path"
done
uv run --offline --no-project python -B "$tree/scripts/wave7/host/wmi-transport-lifetime/audit-kernel-module-closure.py" \
    --candidate "$root/lib/modules" --kernel-symvers "$kernel/Module.symvers" \
    --linked-image "$base/vmlinux-initramfs.debug" "$base/vmlinux-initramfs" \
    --nm llvm-nm --kernel "$release" --vermagic "$vermagic" --require-module "$module.ko" > "$evidence/module-closure.json"
arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$config")
test -n "$arch"
check_module_package_dependencies "$apk" "$package_repo" "$work/image-keys" "$work" "$arch" \
    "$evidence/module-closure.json" "$evidence/module-package-dependencies.json"
check_image_userspace "$apk" "$root" "$package_repo" "$work/image-keys" "$work" "$arch" "$evidence"
printf '%s\n' "$owrt_revision" > "$evidence/openwrt-revision"
printf '%s\n' "$revision" > "$evidence/wireless-revision"
printf '%s\n' "$source_receipt" > "$evidence/wireless-integration-head"
printf '%s\n' "$release" > "$evidence/kernel-release"
check_clean_tree "$tree"
test "$(git -C "$tree" rev-parse HEAD)" = "$owrt_revision"
"$here/wave7-package-tool.sh" "$work" wave7-root-inventory \
    --verify-report "$root" "$evidence/root-replay.json"
check_prepared_source "$tree" "$work/pinned/wireless-redox-$revision" \
    "$base/wireless-redox-$revision" "$module" "$work"
check_dfs_prepared "$tree" "$work/pinned/wireless-redox-$revision" "$work"
sha256sum --quiet -c "$evidence/inputs.sha256"
sha256sum -c "$evidence/abi-inputs.sha256"
sha256sum -c "$evidence/installed-archives.sha256"
persist_package_root_receipt "$root" "$work" "$evidence" "$evidence/root-replay.json"
if (( ap )); then
    wave7_ap_receipt_manifest "$evidence" >"$evidence/ap-package.sha256"
    printf '%s\n' verified-coldboot-ap-ram > "$evidence/status"
    echo 'WAVE7 COLD-BOOT AP APK AND RAM FIT PASS (no physical radio test)'
else
    printf '%s\n' verified-diagnostic-ram > "$evidence/status"
    echo 'WAVE7 COLD-BOOT APK AND RAM FIT PASS (no physical radio test)'
fi
