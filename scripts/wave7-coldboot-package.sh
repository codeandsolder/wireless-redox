#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Separate diagnostic admission: actual signed package set and linked RAM FIT.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=wave7-production-package.sh
source "$here/wave7-production-package.sh"
fail() { printf 'Wave7 cold-boot package: %s\n' "$*" >&2; exit 1; }
[[ $# == 9 ]] || fail 'usage: OPENWRT KERNEL ROOT RAM_FIT RAM_DTB BUILT_RAM_CONFIG SOURCE_REV OPENWRT_HOST_VERIFIER_REV EVIDENCE_DIR'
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
source_receipt=$(check_diagnostic_source "$repo" "$revision" "$pin")
owrt_revision=$(git -C "$tree" rev-parse HEAD)
module=wireless_ath12k_coldboot_native
package=kmod-wireless-redox-ath12k-coldboot
base=$(dirname "$kernel")
archive="$tree/dl/wireless-redox-$revision.tar.gz"
vendor="$tree/dl/wireless-dfs-store-$(sed -n 's/^WIRELESS_REDOX_VERSION:=//p' "$pin")-vendor.tar.zst"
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
[[ "$host_revision" =~ ^[0-9a-f]{40}$ ]] || fail 'full OpenWrt host verifier revision required'
host_ref=refs/heads/main
host_remote=$(git -C "$tree" ls-remote --refs --exit-code origin "$host_ref") ||
    fail 'OpenWrt main is not published'
host_head=${host_remote%%$'\t'*}
[[ "$host_head" =~ ^[0-9a-f]{40}$ && "$host_remote" == "$host_head"$'\t'"$host_ref" ]] ||
    fail 'ambiguous remote OpenWrt main'
git -C "$tree" fetch --no-tags --no-write-fetch-head origin "$host_head"
test "$(git -C "$tree" cat-file -t "$host_revision")" = commit ||
    fail 'host verifier revision is not a commit'
git -C "$tree" merge-base --is-ancestor "$host_revision" "$host_head" ||
    fail 'host verifier is not in published OpenWrt main history'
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
check_image_dtb_replay "$tree" "$kernel" "$work" "$dtb"
cp "$work/dtb-replay.log" "$evidence/"
check_source_archive "$repo" "$tree" "$archive" "$revision" "$work" \
    "$base/wireless-redox-$revision" "$module"
"$tree/scripts/wave7/host/check-native-coldboot-kernel.sh" "$kernel/.config"
check_kernel_frame_gate "$kernel/.config"
check_kernel_crypto "$kernel/.config"
check_dynamic_providers "$kernel/.config" "$root" "$release"
"$tree/scripts/wave7/host/check-native-regdb-kernel.sh" "$kernel"
"$tree/scripts/wave7/host/verify-wave7-coldboot-fit.sh" "$fit" "$base/vmlinux-initramfs" \
    "$base/vmlinux-initramfs.debug" "$dtb" "$config" "$ram_config" "$root" "$kernel"

check_image_package_authenticity "$tree" "$root" "$work" "$release" "$abi" "$native_apk" "$dfs_apk" "$regdb_apk"
check_image_root_replay "$tree" "$root" "$work" "$evidence/root-replay.json"
check_coldboot_policy_source "$tree" "$owrt_revision" "$root" "$work"
cp "$work/boot-policy-source.tree" "$evidence/"
cp "$work/root-replay.log" "$evidence/"
cp "$work/installed-identities" "$work/selected-packages" "$work/kernel-payload.expected" "$work/installed-archives.sha256" "$evidence/"
bash "$evidence/host-verifier/regdb.sh" "$tree" "$kernel" "$regdb_apk" "$root" "$work" > "$evidence/regdb.log"
# Reject any host verifier which mutates the actual linked root, including
# empty APK cache directories; do not normalize the measured image.
uv run --offline --no-project python -B "$here/wave7-root-inventory.py" \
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
llvm-readelf -h "$binary" > "$evidence/module.elf"
rg -q 'Machine:[[:space:]]+AArch64' "$evidence/module.elf"
check_kbuild_module "$base/wireless-redox-$revision/kernel/production/ath12k" "$module" "$binary" "$work"
check_kbuild_packaging "$tree" "$base/wireless-redox-$revision/kernel/production/ath12k/$module.ko" "$binary" "$work"
cp "$work/kbuild-rstrip.log" "$evidence/"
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
for path in etc/wireless-redox-dfs overlay/persistent; do
    test ! -e "$work/dfs/$path" && test ! -L "$work/dfs/$path"
    test ! -e "$root/$path" && test ! -L "$root/$path"
done
uv run --offline --no-project python -B "$tree/scripts/wave7/host/wmi-transport-lifetime/audit-kernel-module-closure.py" \
    --candidate "$root/lib/modules" --kernel-symvers "$kernel/Module.symvers" \
    --linked-image "$base/vmlinux-initramfs.debug" "$base/vmlinux-initramfs" \
    --nm llvm-nm --kernel "$release" --vermagic "$vermagic" --require-module "$module.ko" > "$evidence/module-closure.json"
uv run --offline --no-project python -B "$here/wave7-userspace-closure.py" "$root" "$evidence/userspace-closure.json"
printf '%s\n' "$owrt_revision" > "$evidence/openwrt-revision"
printf '%s\n' "$revision" > "$evidence/wireless-revision"
printf '%s\n' "$source_receipt" > "$evidence/wireless-integration-head"
printf '%s\n' "$release" > "$evidence/kernel-release"
check_clean_tree "$tree"
test "$(git -C "$tree" rev-parse HEAD)" = "$owrt_revision"
uv run --offline --no-project python -B "$here/wave7-root-inventory.py" \
    --verify-report "$root" "$evidence/root-replay.json"
check_prepared_source "$tree" "$work/pinned/wireless-redox-$revision" \
    "$base/wireless-redox-$revision" "$module"
sha256sum -c "$evidence/inputs.sha256"
sha256sum -c "$evidence/installed-archives.sha256"
printf '%s\n' verified-diagnostic-ram > "$evidence/status"
echo 'WAVE7 COLD-BOOT APK AND RAM FIT PASS (no physical radio test)'
