#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Build a disposable RAM diagnostic replacement against an already admitted
# OpenWrt kernel. This is not a new FIT, package or physical qualification.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=wave7-production-package.sh
source "$here/wave7-production-package.sh"
[[ $# == 6 ]] || fail 'usage: OPENWRT KERNEL ABI_SHA256 ORIGINAL_MODULE SOURCE_REV NEW_EVIDENCE_DIR'
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
abi=$(realpath -e "$3")
original=$(realpath -e "$4")
revision=$5
evidence=$(realpath -m "$6")
repo=$(git -C "$here" rev-parse --show-toplevel)
module=wireless_ath12k_coldboot_native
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
test "$(modinfo -F name "$original")" = "$module"
vermagic=$(modinfo -F vermagic "$original")
[[ -n "$vermagic" && " $vermagic " != *" mod_unload "* ]] || fail 'wrong diagnostic module vermagic'
# The caller's admitted ABI receipt must cover the actual Kbuild inputs,
# not simply a set of unrelated, valid hashes.
inputs=$(sha256sum "$kernel/.config" "$kernel/Module.symvers"     "$kernel/rust/libkernel.rmeta" "$kernel/include/generated/autoconf.h")
while IFS= read -r line; do
    rg -Fxq -- "$line" "$abi" || fail 'admitted kernel ABI input differs'
done <<< "$inputs"
mkdir -m 700 -- "$evidence"
printf '%s\n' incomplete > "$evidence/status"
work=$(mktemp -d "$evidence/work.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s\n' "$inputs" > "$evidence/abi-inputs.sha256"
printf '%s\n' "$revision" > "$evidence/module-source.txt"
git -C "$tree" rev-parse HEAD > "$evidence/openwrt-revision"
sha256sum "$original" > "$evidence/original-module.sha256"
mkdir "$work/source" "$work/module"
git -C "$repo" archive "$revision" | tar -xf - -C "$work/source"
cmp "$work/source/kernel/probe/patches/0002-genl-native-dispatch.patch"     "$tree/target/linux/qualcommbe/patches-6.18/0508-netlink-native-family-dispatch-and-socket-cookie.patch"
# Use the original OpenWrt KERNEL_MAKE, including its managed compiler,
# target linker, Rust metadata and architecture selection. MO isolates all
# regenerable objects from the source checkout and admitted kernel.
cat > "$work/development.mk" <<'MAKE'
.PHONY: wave7-development-module
wave7-development-module:
	test "$(LINUX_DIR)" -ef "$(DEV_KERNEL)"
	$(KERNEL_MAKE) M="$(DEV_SOURCE)" MO="$(DEV_OUTPUT)" WIRELESS_REDOX_COLD_BOOT=1 modules
MAKE
make -C "$tree/package/kernel/wireless-redox" "TOPDIR=$tree" -f Makefile     -f "$work/development.mk" "DEV_KERNEL=$kernel"     "DEV_SOURCE=$work/source/kernel/production/ath12k"     "DEV_OUTPUT=$work/module" -j8 V=s wave7-development-module > "$evidence/build.log" 2>&1
"$work/source/kernel/probe/check-stack.sh" 2048     "$work/module/"{module,wireless_ieee80211,wireless_mac80211,wireless_cfg80211,wireless_ath12k}.o     > "$evidence/stack.log"
# Retain a smaller uncompressed ELF suitable for tmpfs insmod, preserving
# the exact linked build ID. No package or boot policy is changed.
llvm-objcopy --strip-debug "$work/module/$module.ko" "$work/$module.ko"
check_kbuild_module "$work/module" "$module" "$work/$module.ko" "$work"
test "$(modinfo -F vermagic "$work/$module.ko")" = "$vermagic"
llvm-readelf -h "$work/$module.ko" > "$evidence/module.elf"
rg -q 'Machine:[[:space:]]+AArch64' "$evidence/module.elf"
modinfo "$work/$module.ko" > "$evidence/modinfo.txt"
test -z "$(modinfo -F alias "$work/$module.ko")" || fail 'development module must not autoload'
sha256sum -c "$evidence/abi-inputs.sha256"
sha256sum -c "$evidence/original-module.sha256"
check_clean_tree "$tree"
mv "$work/$module.ko" "$evidence/"
mv "$work/kbuild.note" "$evidence/module.note"
(cd "$evidence"; sha256sum "$module.ko" module.note > module.sha256)
printf '%s\n' development-module > "$evidence/status"
printf '%s\n' 'WAVE7 DEVELOPMENT MODULE PASS (no FIT change or hardware action)'
