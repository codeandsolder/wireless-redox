#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exact stock-Wyse ABI audit and separate pinned native kernel boot preflight.
# All compilation on Asus; staged candidate installation and diagnostic load on Wyse.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
source "$here/lib.sh"
repo=$(realpath "$here/../..")
cache=/usr/local/libexec/sccache-client
stock_release=7.4.0-rc1-2-cachyos-rc
native_release=6.18.64-wireless-redox-wyse

usage() {
    cat <<'HELP'
wyse-preflight.sh capture ROOT
wyse-preflight.sh capture-native ROOT
wyse-preflight.sh boot-entry ROOT
wyse-preflight.sh toolchain ROOT
wyse-preflight.sh stock-build ROOT [JOBS]
wyse-preflight.sh native-config ROOT PINNED_KERNEL_SOURCE MANAGED_MAKE
wyse-preflight.sh native-build ROOT PINNED_KERNEL_SOURCE MANAGED_MAKE [JOBS]
wyse-preflight.sh native-vm ROOT
wyse-preflight.sh native-stage ROOT PINNED_KERNEL_SOURCE MANAGED_MAKE [JOBS]
wyse-preflight.sh install-staged ROOT
wyse-preflight.sh verify-staged ROOT
wyse-preflight.sh capture-installed-boot ROOT
wyse-preflight.sh installed-vm ROOT
wyse-preflight.sh verify-running ROOT
wyse-preflight.sh probe-running ROOT
wyse-preflight.sh link-check ROOT PINNED_KERNEL_SOURCE MANAGED_MAKE
wyse-preflight.sh verify ROOT MODULE MODE
    MODE: stock or native; ROOT contains the actual kernel build inputs.
wyse-preflight.sh self-test
ROOT is an existing, dedicated scratch directory outside the source tree.
Capture and verification are read-only; install-staged installs only the
distinct candidate, and probe-running loads the nonbinding diagnostic.
Both require a physical lease; no action selects or reboots.
HELP
}
symbol_closure() {
    # Inputs: nm POSIX undefined symbols, actual Kbuild Module.symvers,
    # output resolved owner/export rows. Weak undefined symbols need no
    # export; strong imports must resolve to exactly one actual export.
    [[ -s $2 ]] || { printf 'Missing or empty export table\n' >&2; return 1; }
    awk '
      NR==FNR {
        if (NF>=4) { count[$2]++; row[$2]=$0 }
        next
      }
      $2=="U" {
        if (count[$1]!=1) {
          print "missing or ambiguous export: " $1 > "/dev/stderr"; bad=1
        } else print row[$1]
      }
      END { exit bad }
    ' "$2" "$1" > "$3"
}
# The stable stock identity survives a reboot into the same stock image.
# A transaction separately compares its full before/after snapshot so
# a reboot during that transaction is still rejected.
stock_identity_matches() {
    local before after
    before=$(sed '/^boot_id=/d' "$1") || return 1
    after=$(sed '/^boot_id=/d' "$2") || return 1
    [[ -n $before && $before == "$after" ]]
}

# The candidate uses the actual stock root and kernel options, but a distinct
# image and initramfs. Never replace the persistent stock entry.
boot_entry() {
    local target=$1 options
    options=$(jq -er '.[] | select(.id=="wifi7-lab.conf" and .isDefault and .isSelected) |
        .options | select(type=="string" and length>0 and (explode|all(.>=32 and .!=127)))' \
        "$target/boot-entries.json")
    [[ -n $options ]] || die "Missing audited stock boot options"
    if [[ $options =~ (^|[[:space:]])(panic|oops)= ]]; then
        die "Conflicting stock panic policy in candidate boot options"
    fi
    # The one-shot entry returns to the stock default after a panic/reset.
    # This cannot recover a hang before the kernel panic mechanism runs.
    options+=" panic=15 oops=panic"
    printf 'title   Wireless Redox Wyse (%s)\nlinux   /vmlinuz-%s\ninitrd  /initramfs-%s.img\noptions %s\n' \
        "$native_release" "$native_release" "$native_release" "$options"
}

module_payloads() (
    cd "$1"
    # Includes installed compressed modules and the exact nonbinding probe.
    find . -type f \( -name '*.ko' -o -name '*.ko.gz' -o -name '*.ko.xz' -o -name '*.ko.zst' \) \
        -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
)

module_files() (
    cd "$1"
    find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
)

# Ensure the staged bytes are the ones qualified, not merely self-consistent.
stage_identity() {
    local basis=$1 stage=$2 modules="$2/lib/modules/$native_release"
    (cd "$stage"; sha256sum -c --status bundle.sha256) ||
        die "Staged bundle manifest mismatch"
    cmp -s "$basis/native-kernel/arch/x86/boot/bzImage" "$stage/boot/vmlinuz-$native_release" ||
        die "Staged kernel differs from qualified image"
    cmp -s "$basis/native-module/wireless_production_test.ko" "$modules/updates/wireless_production_test.ko" ||
        die "Staged diagnostic differs from qualified module"
    cmp -s "$basis/native-source-revision.txt" "$stage/source-revision.txt" ||
        die "Staged source revision differs from qualified revision"
    [[ -z $(find "$modules" -type l -print -quit) ]] ||
        die "Unexpected staged module symlink"
    module_files "$modules" | cmp -s - "$stage/module-files.sha256" ||
        die "Staged module inventory mismatch"
}

# These are host-side verification tools, never Kbuild module inputs.
# Their identities belong in the qualification receipts, not the module
# source comparison. All other kernel/crate files remain covered.
module_source_diff() {
    local checkout=$1
    shift
    git -C "$checkout" diff "$@" -- kernel crates \
        ':(exclude)kernel/probe/check-stack.sh' \
        ':(exclude)kernel/probe/check-objtool-rust.sh' \
        ':(exclude)kernel/probe/check-emmc-boot.sh'
}

module_sources_match() {
    module_source_diff "$1" --quiet "$2" HEAD &&
        module_source_diff "$1" --quiet HEAD
}

boot_builtin_closure() {
    local inventory=$1 module
    # Actual Kbuild-generated inventory, not merely requested Kconfig values.
    for module in \
        kernel/drivers/mmc/core/mmc_core.ko \
        kernel/drivers/mmc/core/mmc_block.ko \
        kernel/drivers/mmc/host/sdhci.ko \
        kernel/drivers/mmc/host/sdhci-pci.ko \
        kernel/drivers/mmc/host/cqhci.ko \
        kernel/drivers/misc/rpmb-core.ko \
        kernel/fs/ext4/ext4.ko \
        kernel/fs/fat/vfat.ko \
        kernel/drivers/net/ethernet/realtek/r8169.ko \
        kernel/drivers/net/phy/realtek/realtek.ko; do
        rg -Fxq "$module" "$inventory" || die "Missing built-in boot/management owner: $module"
    done
    if rg -q '/(cfg80211|mac80211|mt7925e)\.ko$' "$inventory"; then
        die "Unexpected legacy wireless built-in owner"
    fi
}

self_test() (
    # Subshell owns its scratch and exit trap.
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    cat > "$scratch/exports" <<'SYMS'
0x11111111	alpha	vmlinux	EXPORT_SYMBOL_GPL
0x22222222	beta	drivers/example	EXPORT_SYMBOL
SYMS
    printf 'alpha U\nbeta U\nweak w\n' > "$scratch/imports"
    symbol_closure "$scratch/imports" "$scratch/exports" "$scratch/resolved"
    [[ $(wc -l < "$scratch/resolved") == 2 ]]
    printf 'missing U\n' >> "$scratch/imports"
    if symbol_closure "$scratch/imports" "$scratch/exports" "$scratch/resolved" 2>/dev/null; then
        die "Accepted missing export"
    fi
    printf 'alpha U\n' > "$scratch/imports"
    printf '0x33333333\talpha\tother\tEXPORT_SYMBOL\n' >> "$scratch/exports"
    if symbol_closure "$scratch/imports" "$scratch/exports" "$scratch/resolved" 2>/dev/null; then
        die "Accepted ambiguous export"
    fi
    : > "$scratch/exports"
    if symbol_closure "$scratch/imports" "$scratch/exports" "$scratch/resolved" 2>/dev/null; then
        die "Accepted empty export table"
    fi
    printf 'release=stock\nroot_uuid=abc\nboot_id=old\n' > "$scratch/stock-before"
    printf 'release=stock\nroot_uuid=abc\nboot_id=new\n' > "$scratch/stock-after"
    stock_identity_matches "$scratch/stock-before" "$scratch/stock-after" ||
        die "Rejected stable stock identity after reboot"
    printf 'release=stock\nroot_uuid=different\nboot_id=new\n' > "$scratch/stock-after"
    if stock_identity_matches "$scratch/stock-before" "$scratch/stock-after"; then
        die "Accepted changed stock root identity"
    fi
    mkdir "$scratch/target"
    cat > "$scratch/target/boot-entries.json" <<'JSON'
[
  {"id":"wifi7-lab.conf","isDefault":true,"isSelected":true,
   "options":"root=UUID=12345678-0000-0000-0000-000000000001 rw rootwait"},
  {"id":"another.conf","isDefault":false,"isSelected":false,"options":"root=/dev/other"}
]
JSON
    cat > "$scratch/expected-entry" <<'ENTRY'
title   Wireless Redox Wyse (6.18.64-wireless-redox-wyse)
linux   /vmlinuz-6.18.64-wireless-redox-wyse
initrd  /initramfs-6.18.64-wireless-redox-wyse.img
options root=UUID=12345678-0000-0000-0000-000000000001 rw rootwait panic=15 oops=panic
ENTRY
    boot_entry "$scratch/target" > "$scratch/entry"
    cmp "$scratch/entry" "$scratch/expected-entry"
    jq 'map(if .id=="wifi7-lab.conf" then .options += " panic=0" else . end)' \
        "$scratch/target/boot-entries.json" > "$scratch/invalid.json"
    cp "$scratch/target/boot-entries.json" "$scratch/valid.json"
    mv "$scratch/invalid.json" "$scratch/target/boot-entries.json"
    if (boot_entry "$scratch/target") >/dev/null 2>&1; then
        die "Accepted conflicting stock panic policy"
    fi
    mv "$scratch/valid.json" "$scratch/target/boot-entries.json"
    jq 'map(if .id=="wifi7-lab.conf" then .options += "\nlinux /wrong" else . end)' \
        "$scratch/target/boot-entries.json" > "$scratch/invalid.json"
    mv "$scratch/invalid.json" "$scratch/target/boot-entries.json"
    if (boot_entry "$scratch/target") >/dev/null 2>&1; then
        die "Accepted a multi-line kernel option"
    fi
    jq 'map(.isSelected=false)' "$scratch/target/boot-entries.json" > "$scratch/invalid.json"
    mv "$scratch/invalid.json" "$scratch/target/boot-entries.json"
    if (boot_entry "$scratch/target") >/dev/null 2>&1; then
        die "Accepted missing selected stock boot entry"
    fi
    mkdir -p "$scratch/modules/kernel" "$scratch/modules/updates"
    printf 'first' > "$scratch/modules/kernel/z.ko.zst"
    printf 'second' > "$scratch/modules/updates/a.ko"
    printf 'not module payload' > "$scratch/modules/modules.dep"
    (cd "$scratch/modules"; sha256sum ./kernel/z.ko.zst ./updates/a.ko) > "$scratch/expected-payloads"
    module_payloads "$scratch/modules" > "$scratch/payloads"
    cmp "$scratch/payloads" "$scratch/expected-payloads"
    printf 'modified' >> "$scratch/modules/updates/a.ko"
    module_payloads "$scratch/modules" > "$scratch/payloads"
    if cmp -s "$scratch/payloads" "$scratch/expected-payloads"; then
        die "Failed to detect module payload change"
    fi
    local basis="$scratch/basis" stage="$scratch/stage" modules
    modules="$stage/lib/modules/$native_release"
    mkdir -p "$basis/native-kernel/arch/x86/boot" "$basis/native-module" "$stage/boot" "$modules/updates"
    printf 'qualified image' > "$basis/native-kernel/arch/x86/boot/bzImage"
    printf 'qualified probe' > "$basis/native-module/wireless_production_test.ko"
    printf 'qualified revision' > "$basis/native-source-revision.txt"
    cp "$basis/native-kernel/arch/x86/boot/bzImage" "$stage/boot/vmlinuz-$native_release"
    cp "$basis/native-module/wireless_production_test.ko" "$modules/updates/wireless_production_test.ko"
    cp "$basis/native-source-revision.txt" "$stage/source-revision.txt"
    (cd "$modules"; sha256sum ./updates/wireless_production_test.ko) > "$stage/module-files.sha256"
    (cd "$stage"; sha256sum "boot/vmlinuz-$native_release" source-revision.txt module-files.sha256 > bundle.sha256)
    stage_identity "$basis" "$stage"
    printf 'other image' > "$stage/boot/vmlinuz-$native_release"
    (cd "$stage"; sha256sum "boot/vmlinuz-$native_release" source-revision.txt module-files.sha256 > bundle.sha256)
    if (stage_identity "$basis" "$stage") >/dev/null 2>&1; then
        die "Accepted internally consistent unqualified image"
    fi
    cp "$basis/native-kernel/arch/x86/boot/bzImage" "$stage/boot/vmlinuz-$native_release"
    (cd "$stage"; sha256sum "boot/vmlinuz-$native_release" source-revision.txt module-files.sha256 > bundle.sha256)
    printf 'extra module' > "$modules/extra.ko"
    if (stage_identity "$basis" "$stage") >/dev/null 2>&1; then
        die "Accepted extra staged module"
    fi
    rm "$modules/extra.ko"
    stage_identity "$basis" "$stage"
    local source_fixture="$scratch/source-fixture" source_revision
    mkdir -p "$source_fixture/kernel/probe" "$source_fixture/crates/example"
    git -C "$source_fixture" init -q
    printf 'module source' > "$source_fixture/kernel/probe/module.rs"
    printf 'crate source' > "$source_fixture/crates/example/lib.rs"
    printf 'host test' > "$source_fixture/kernel/probe/check-emmc-boot.sh"
    git -C "$source_fixture" add .
    git -C "$source_fixture" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm initial
    source_revision=$(git -C "$source_fixture" rev-parse HEAD)
    printf 'revised host test' > "$source_fixture/kernel/probe/check-emmc-boot.sh"
    git -C "$source_fixture" add .
    git -C "$source_fixture" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm host-test
    module_sources_match "$source_fixture" "$source_revision" ||
        die "Rejected host-only verification change"
    printf 'different module source' > "$source_fixture/kernel/probe/module.rs"
    if module_sources_match "$source_fixture" "$source_revision"; then
        die "Accepted changed module source"
    fi
    git -C "$source_fixture" restore kernel/probe/module.rs
    printf 'different crate source' > "$source_fixture/crates/example/lib.rs"
    git -C "$source_fixture" add .
    git -C "$source_fixture" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm source
    if module_sources_match "$source_fixture" "$source_revision"; then
        die "Accepted changed crate source"
    fi
    cat > "$scratch/boot-builtins" <<'BUILTINS'
kernel/drivers/mmc/core/mmc_core.ko
kernel/drivers/mmc/core/mmc_block.ko
kernel/drivers/mmc/host/sdhci.ko
kernel/drivers/mmc/host/sdhci-pci.ko
kernel/drivers/mmc/host/cqhci.ko
kernel/drivers/misc/rpmb-core.ko
kernel/fs/ext4/ext4.ko
kernel/fs/fat/vfat.ko
kernel/drivers/net/ethernet/realtek/r8169.ko
kernel/drivers/net/phy/realtek/realtek.ko
BUILTINS
    boot_builtin_closure "$scratch/boot-builtins"
    sed '/\/r8169\.ko$/d' "$scratch/boot-builtins" > "$scratch/missing-wired"
    if (boot_builtin_closure "$scratch/missing-wired") >/dev/null 2>&1; then
        die "Accepted missing built-in wired management owner"
    fi
    printf 'kernel/net/wireless/cfg80211.ko\n' >> "$scratch/boot-builtins"
    if (boot_builtin_closure "$scratch/boot-builtins") >/dev/null 2>&1; then
        die "Accepted legacy wireless built-in ownership"
    fi
    printf 'WYSE PREFLIGHT SELF-TEST PASS\n'
)
if [[ ${1:-} == self-test ]]; then
    [[ $# == 1 ]] || die "Unexpected self-test arguments"
    self_test
    exit
fi
[[ $# -ge 2 ]] || { usage; exit 2; }
action=$1
root=$(realpath -e -- "$2")
shift 2
[[ -d $root && $root != "$repo" && $root != "$repo/"* && $root != / ]] ||
    die "Use a dedicated scratch directory outside the source tree"
# Make command-line compiler paths must remain a single shell word.
[[ $root =~ ^/[a-zA-Z0-9_./-]+$ && $repo =~ ^/[a-zA-Z0-9_./-]+$ ]] ||
    die "Unsupported Kbuild path"
exec 9>"$root/.preflight.lock"
flock -n 9 || die "Another Wyse preflight owns this directory"

target_snapshot() {
    wyse "$stock_release" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
test "$(uname -m)" = x86_64
test -d /sys/firmware/efi/efivars
test "$(findmnt -no FSTYPE /)" = ext4
test "$(findmnt -no FSTYPE /boot)" = vfat
root_device=$(findmnt -no SOURCE /)
boot_device=$(findmnt -no SOURCE /boot)
root_uuid=$(lsblk -dnro UUID "$root_device")
boot_partuuid=$(lsblk -dnro PARTUUID "$boot_device")
test -n "$root_uuid"
test -n "$boot_partuuid"
printf 'release=%s\nroot_device=%s\nroot_uuid=%s\nboot_device=%s\nboot_partuuid=%s\nboot_id=%s\n' \
    "$1" "$root_device" "$root_uuid" "$boot_device" "$boot_partuuid" \
    "$(cat /proc/sys/kernel/random/boot_id)"
sha256sum "/usr/lib/modules/$1/build/.config" /boot/loader/loader.conf \
    /boot/loader/entries/wifi7-lab.conf /boot/vmlinuz-linux-cachyos-rc \
    /boot/initramfs-linux-cachyos-rc.img
REMOTE
}

# Native qualification needs the real target config and boot identity, not
# a second copy of the large incompatible stock build tree.
capture_native() {
    local target="$root/target" config_hash entry_hash uuid
    [[ ! -e $target ]] || die "Capture requires a fresh target input directory"
    mkdir "$target"
    target_snapshot > "$target/snapshot-before.txt"
    wyse "$stock_release" > "$target/.config" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
cat "/usr/lib/modules/$1/build/.config"
REMOTE
    wyse "$stock_release" > "$target/lsmod" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
lsmod
REMOTE
    wyse "$stock_release" > "$target/boot-entries.json" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
bootctl list --json=short
REMOTE
    wyse "$stock_release" > "$target/stock-entry.conf" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
cat /boot/loader/entries/wifi7-lab.conf
REMOTE
    target_snapshot > "$target/snapshot-after.txt"
    cmp "$target/snapshot-before.txt" "$target/snapshot-after.txt"
    config_hash=$(awk -v path="/usr/lib/modules/$stock_release/build/.config" '$2==path {print $1}' "$target/snapshot-before.txt")
    entry_hash=$(awk '$2=="/boot/loader/entries/wifi7-lab.conf" {print $1}' "$target/snapshot-before.txt")
    printf '%s  %s\n' "$config_hash" "$target/.config" "$entry_hash" "$target/stock-entry.conf" | sha256sum -c -
    # Observe the actual selected/default entry, not only loader.conf.
    jq -e 'map(select(.isDefault or .isSelected)) | length == 1 and
        .[0].id == "wifi7-lab.conf" and .[0].isDefault and .[0].isSelected and
        .[0].linux == "/vmlinuz-linux-cachyos-rc" and
        .[0].initrd == ["/initramfs-linux-cachyos-rc.img"]' "$target/boot-entries.json" >/dev/null ||
        die "Stock entry is not the selected persistent default"
    uuid=$(sed -n 's/^root_uuid=//p' "$target/snapshot-before.txt")
    [[ $uuid =~ ^[0-9a-fA-F-]+$ ]] || die "Invalid root UUID"
    jq -e --arg root "root=UUID=$uuid" 'map(select(.id=="wifi7-lab.conf"))[0].options |
        split(" ") | map(select(startswith("root="))) == [$root]' "$target/boot-entries.json" >/dev/null ||
        die "Boot entry root does not match the mounted filesystem"
    (cd "$target"; sha256sum .config lsmod boot-entries.json stock-entry.conf snapshot-before.txt snapshot-after.txt > inputs.sha256)
    printf 'NATIVE TARGET INPUT CAPTURE PASS\n'
}

capture() {
    [[ ! -e $root/headers ]] || die "Capture requires a fresh scratch directory"
    capture_native
    mkdir "$root/headers"
    # Preserve the exact prepared metadata, not just headers or release text.
    wyse "$stock_release" > "$root/inventory.txt" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
test "$(uname -m)" = x86_64
k="/usr/lib/modules/$1/build"
uname -a
cat /proc/version /proc/cmdline
pacman -Qi linux-cachyos-rc linux-cachyos-rc-headers
findmnt -no SOURCE,FSTYPE,OPTIONS /
findmnt -no SOURCE,FSTYPE,OPTIONS /boot
lsblk -o NAME,TYPE,FSTYPE,PARTUUID,UUID,TRAN
lspci -nnk
ip -br link
iw dev
lsmod
cat /proc/sys/kernel/modules_disabled
cat /sys/module/module/parameters/sig_enforce
cat /sys/kernel/security/lockdown 2>/dev/null || true
for f in /boot/loader/entries/*.conf; do cat "$f"; done
sha256sum /boot/vmlinuz-linux-cachyos-rc /boot/initramfs-linux-cachyos-rc.img /boot/loader/entries/*.conf
test -s "$k/Module.symvers"
REMOTE
    wyse "$stock_release" > "$root/stock-vermagic.txt" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
modinfo -F vermagic mt7925e
REMOTE
    wyse "$stock_release" > "$root/lsmod" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
lsmod
REMOTE
    wyse "$stock_release" > "$root/stock-inputs.sha256" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
cd "/usr/lib/modules/$1/build"
sha256sum .config Module.symvers vmlinux rust/*.rmeta rust/*.so
REMOTE
    wyse "$stock_release" > "$root/boot-id" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
cat /proc/sys/kernel/random/boot_id
REMOTE
    ssh -o BatchMode=yes -o ConnectTimeout=5 acer "ssh -o BatchMode=yes -o ConnectTimeout=5 wyse-eth 'tar -C /usr/lib/modules/$stock_release/build -cf - .'" |
        tar -xf - -C "$root/headers"
    (cd "$root/headers"; sha256sum -c "$root/stock-inputs.sha256")
    cmp "$root/target/.config" "$root/headers/.config"
    wyse "$stock_release" > "$root/stock-inputs-after.sha256" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
cd "/usr/lib/modules/$1/build"
sha256sum .config Module.symvers vmlinux rust/*.rmeta rust/*.so
REMOTE
    wyse "$stock_release" > "$root/boot-id-after" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
cat /proc/sys/kernel/random/boot_id
REMOTE
    cmp "$root/boot-id" "$root/boot-id-after"
    cmp "$root/stock-inputs.sha256" "$root/stock-inputs-after.sha256"
    printf 'STOCK INPUT CAPTURE PASS\n'
}

toolchain() {
    [[ -s $root/headers/.config ]] || die "Capture target inputs first"
    [[ ! -e $root/toolchain && ! -e $root/packages ]] || die "Use a fresh compiler prefix"
    mkdir "$root/toolchain" "$root/packages"
    # Archive package versions are explicit for this exact running kernel.
    local pkg ver hash url file
    while read -r pkg ver hash; do
        file="$pkg-$ver-x86_64.pkg.tar.zst"
        url="https://archive.archlinux.org/packages/${pkg:0:1}/$pkg/$file"
        curl -fLsS --retry 2 -o "$root/packages/$pkg.pkg.tar.zst" "$url"
        curl -fLsS --retry 2 -o "$root/packages/$pkg.pkg.tar.zst.sig" "$url.sig"
        printf '%s  %s\n' "$hash" "$root/packages/$pkg.pkg.tar.zst" | sha256sum -c -
        pacman-key --verify "$root/packages/$pkg.pkg.tar.zst.sig" "$root/packages/$pkg.pkg.tar.zst"
        bsdtar -xpf "$root/packages/$pkg.pkg.tar.zst" -C "$root/toolchain" --exclude .BUILDINFO --exclude .MTREE --exclude .PKGINFO
    done <<'PACKAGES'
rust 1%3A1.99.1-1 d81d9152170af841156c114fed543dc2e3d71f681bb786737cd8c0c015a93672
llvm 23.1.4-1 b5f894952b907a50dfc5000fb41f220ede3119703fce3e02f12214a20be31f7b
llvm-libs 23.1.4-1 033a4c9b70686f2dca142087961add7db81ae816d85eb060bee91d05461ec5bd
lld 23.1.4-1 ee0d30ba61239e72c07176f936e16d77f65857d22d2b9d9a7c03c58e9d8a5a40
clang 23.1.4-1 382e6b98109a2f4f4a5a8e35a86ea90375bb8ecca3f44b9a83091e4fe61afed0
clang-libs 23.1.4-1 1e93ad8dddbb4e89fd6a3ae6cb57266be3969d7b7d3d5a39d65c0e99337a98ee
rust-bindgen 0.73.2-1 baefc812b8f757671e7d53775573094cb0ea368e6f6a35d2c09235fb2e2672a4
PACKAGES
    check_toolchain
    printf 'EXACT STOCK COMPILER IDENTITY PASS\n'
}
check_toolchain() {
    local bin="$root/toolchain/usr/bin" cfg="$root/headers/.config"
    local rust clang bindgen
    # The uninstalled signed distro compiler needs its own shared libraries.
    export LD_LIBRARY_PATH="$root/toolchain/usr/lib"
    rust=$("$bin/rustc" --version)
    clang=$("$bin/clang" --version | sed -n '1p')
    bindgen=$("$bin/bindgen" --version)
    rg -Fxq "CONFIG_RUSTC_VERSION_TEXT=\"$rust\"" "$cfg" || die "Rust compiler identity mismatch"
    rg -Fxq "CONFIG_CC_VERSION_TEXT=\"$clang\"" "$cfg" || die "Clang compiler identity mismatch"
    rg -Fxq "CONFIG_BINDGEN_VERSION_TEXT=\"$bindgen\"" "$cfg" || die "Bindgen identity mismatch"
    [[ $("$bin/ld.lld" --version) == 'LLD 23.1.4 (compatible with GNU linkers)' ]] || die "LLD identity mismatch"
    [[ -x $root/toolchain/usr/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-objcopy ]] ||
        die "Incomplete real Rust toolchain dependency closure"
    { "$bin/rustc" -vV; "$bin/clang" --version; "$bin/ld.lld" --version; "$bin/bindgen" --version; } > "$root/compiler.txt"
}
verify_module() {
    local module mode kernel name vermagic out
    module=$(realpath -e -- "$1")
    mode=$2
    case "$mode" in
      stock) kernel="$root/headers"; name=wireless_mt7925_probe
             vermagic=$(cat "$root/stock-vermagic.txt");;
      native) kernel="$root/native-kernel"; name=wireless_production_test
              # Same actual kernel .mod.c flags, not guessed from a release.
              vermagic=$(cat "$root/native-vermagic.txt");;
      *) die "Unknown module mode";;
    esac
    out="$root/verify-$mode"
    mkdir -p "$out"
    [[ $(modinfo -F name "$module") == "$name" ]] || die "Unexpected module identity"
    [[ $(modinfo -F vermagic "$module") == "$vermagic" ]] || die "Exact vermagic mismatch"
    [[ -z $(modinfo -F alias "$module") ]] || die "Unexpected device autoload aliases"
    [[ $(modinfo -F license "$module") == GPL ]] || die "Unexpected module license"
    llvm-readelf -h "$module" > "$out/elf.txt"
    if ! rg -q 'Class:.*ELF64' "$out/elf.txt" || ! rg -q 'Type:.*REL' "$out/elf.txt" ||
       ! rg -q 'Machine:.*(X86-64|x86-64)' "$out/elf.txt"; then
        die "Wrong kernel ELF"
    fi
    llvm-nm --undefined-only --format=posix "$module" > "$out/imports.txt"
    symbol_closure "$out/imports.txt" "$kernel/Module.symvers" "$out/resolved.tsv"
    if rg -q '__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4' "$out/imports.txt"; then
        die "Unsupported arithmetic runtime dependency"
    fi
    modinfo "$module" > "$out/modinfo.txt"
    if [[ $mode == native ]]; then
        if rg -q '(^|[[:space:]/])(cfg80211|mac80211)([[:space:]/]|$)' "$out/resolved.tsv" ||
           rg -q '^(cfg80211_|ieee80211_|wiphy_(new|register|unregister))' "$out/imports.txt"; then
            die "Legacy wireless dependency in native diagnostic"
        fi
        [[ -z $(modinfo -F depends "$module") ]] || die "Native diagnostic requires module dependencies"
    fi
    sha256sum "$module" "$kernel/.config" "$kernel/Module.symvers" > "$out/identity.sha256"
    printf '%s MODULE STATIC VERIFICATION PASS (%s resolved strong imports)\n' "$mode" "$(wc -l < "$out/resolved.tsv")"
}
check_jobs() { if [[ ! $1 =~ ^[1-9][0-9]?$ ]] || (( $1 > 32 )); then die "JOBS must be 1..32"; fi; }
stock_build() {
    local jobs=${1:-8} bin="$root/toolchain/usr/bin" output="$root/stock-module"
    check_jobs "$jobs"
    (cd "$root/headers"; sha256sum -c "$root/stock-inputs.sha256")
    check_toolchain
    # Fresh output prevents stale objects and suppressed objtool diagnostics.
    mkdir "$output" || die "Remove previous stock-module scratch before retrying"
    git -C "$repo" rev-parse HEAD > "$root/stock-source-revision.txt"
    git -C "$repo" diff --exit-code HEAD -- kernel crates > "$root/stock-source.diff"
    make -C "$root/headers" M="$repo/kernel/probe" MO="$output" LLVM="$bin/" \
        CC="$cache $bin/clang" RUSTC="$cache $bin/rustc" BINDGEN="$bin/bindgen" HOSTRUSTC="$cache $bin/rustc" \
        HOSTCC="$cache $bin/clang" HOSTCXX="$cache $bin/clang++" \
        -j"$jobs" wireless_mt7925_probe.ko 2>&1 | tee "$root/stock-build.log"
    # An objtool failure is a real blocker for physical loading, even when
    # modpost/link succeeds. Do not waive it by passing SKIP_STACK_VALIDATION.
    if rg -q 'warning: objtool:.*(falls through|!ENDBR|unreachable instruction|stack state mismatch)' "$root/stock-build.log"; then
        die "Unresolved objtool validation"
    fi
    verify_module "$output/wireless_mt7925_probe.ko" stock
}
native_make() {
    "$managed_make" O="$root/native-kernel" KERNELRELEASE="$native_release" HOSTRUSTC="$kernel_rustc" "$@"
}
native_config_check() {
    local cfg="$root/native-kernel/.config" opt
    for opt in X86_64 RUST RUST_FW_LOADER_ABSTRACTIONS CFG80211_HEADERS MMC MMC_BLOCK MMC_SDHCI MMC_SDHCI_PCI MMC_CQHCI RPMB \
        EXT4_FS VFAT_FS R8169 REALTEK_PHY EFI_STUB MODULES MODULE_UNLOAD CGROUPS \
        NAMESPACES CRYPTO_CCM CRYPTO_GCM CRYPTO_CMAC DEVTMPFS DEVTMPFS_MOUNT \
        BLK_DEV_INITRD RD_ZSTD RD_GZIP SERIAL_8250_CONSOLE IKCONFIG_PROC EFIVAR_FS FHANDLE PROC_FS SYSFS TMPFS INOTIFY_USER \
        EFI EFI_PARTITION FW_LOADER FW_LOADER_COMPRESS_ZSTD NLS_CODEPAGE_437 NLS_ISO8859_1 PCI INET; do
        rg -qx "CONFIG_${opt}=y" "$cfg" || die "Missing built-in prerequisite: $opt"
    done
    ! rg -q '^CONFIG_(CFG80211|MAC80211)=[ym]' "$cfg" || die "Legacy wireless stack enabled"
    rg -Fxq '# CONFIG_MTD is not set' "$cfg" || die "MTD enabled in eMMC qualification kernel"
    rg -Fxq 'CONFIG_LOCALVERSION="-wireless-redox-wyse"' "$cfg" || die "Unexpected configured release suffix"
    [[ $(native_make -s kernelversion) == 6.18.64 ]] || die "Wrong native kernel version"
    [[ $(native_make -s kernelrelease) == "$native_release" ]] || die "Wrong native release"
}
native_config() {
    [[ ! -e $root/native-kernel ]] || die "Use a fresh native kernel output"
    (cd "$root/target"; sha256sum -c inputs.sha256)
    mkdir "$root/native-kernel"
    cp "$root/target/.config" "$root/native-kernel/.config"
    native_make olddefconfig
    native_make LSMOD="$root/target/lsmod" localmodconfig < <(yes "")
    local config="$kernel_source/scripts/config" cfg="$root/native-kernel/.config"
    "$config" --file "$cfg" --set-str LOCALVERSION -wireless-redox-wyse --disable LOCALVERSION_AUTO \
        --disable CFG80211 --disable MAC80211 --enable WIRELESS --enable CFG80211_HEADERS --disable WLAN \
        --enable RUST --enable RUST_FW_LOADER_ABSTRACTIONS --enable FW_LOADER --enable FW_LOADER_COMPRESS \
        --enable FW_LOADER_COMPRESS_ZSTD --enable MODULES --enable MODULE_UNLOAD --enable EFI \
        --enable BLK_DEV_INITRD --enable RD_ZSTD --enable EFIVAR_FS --enable FHANDLE --enable INOTIFY_USER \
        --enable EFI_STUB --enable EFI_PARTITION --enable MMC --enable MMC_BLOCK --enable RPMB --enable MMC_SDHCI \
        --enable MMC_SDHCI_PCI --disable MTD --enable EXT4_FS --enable FAT_FS --enable VFAT_FS --enable NLS \
        --enable NLS_CODEPAGE_437 --enable NLS_ISO8859_1 --enable PCI --enable PCI_MSI --enable NETDEVICES \
        --enable ETHERNET --enable NET_VENDOR_REALTEK --enable R8169 --enable REALTEK_PHY --enable PHYLIB \
        --enable INET --enable IPV6 --enable PACKET --enable UNIX --enable DEVTMPFS --enable DEVTMPFS_MOUNT \
        --enable TMPFS --enable TMPFS_POSIX_ACL --enable CGROUPS --enable NAMESPACES --enable BPF_SYSCALL \
        --enable SECCOMP --enable SYSVIPC --enable IPC_NS --enable CRYPTO --enable CRYPTO_AES --enable CRYPTO_CCM \
        --enable CRYPTO_GCM --enable CRYPTO_CMAC --enable CRYPTO_SHA256 --enable CRYPTO_SHA512 --enable CRYPTO_HMAC \
        --disable DEBUG_INFO_BTF --disable DEBUG_INFO_BTF_MODULES --enable LTO_NONE --disable LTO_CLANG_THIN \
        --disable LTO_CLANG_FULL --enable DEBUG_INFO_REDUCED --set-str SYSTEM_TRUSTED_KEYS "" \
        --set-str SYSTEM_REVOCATION_KEYS "" --enable IKCONFIG --enable IKCONFIG_PROC
    native_make olddefconfig
    native_config_check
    sha256sum "$cfg" "$kernel_source/net/netlink/af_netlink.c" "$kernel_source/net/netlink/genetlink.c" \
        "$kernel_source/net/wireless/Kconfig" "$managed_make" "$kernel_rustc" > "$root/native-inputs.sha256"
}
link_check() (
    # Mirror the pinned Kbuild HOSTRUSTC rule. Both invocations must materialize
    # a runnable executable and depfile; the second exercises output replay.
    local scratch attempt
    scratch=$(mktemp -d "$root/host-link.XXXXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT
    cd "$scratch"
    printf 'fn main() { println!("wireless host link"); }\n' > probe.rs
    for attempt in 1 2; do
        printf 'Managed host link attempt %s\n' "$attempt"
        "$kernel_rustc" --out-dir "$scratch" --emit=dep-info="$scratch/probe.d" \
            --emit=link="$scratch/probe" -Clinker-flavor=gcc \
            -Clinker=/usr/local/libexec/sccache-strict-wrappers/clang probe.rs
        [[ -s probe.d && -x probe && $(./probe) == 'wireless host link' ]]
        rg -Fq "probe.rs" probe.d || die "Host link omitted source dependency"
        rm -- probe.d probe
    done
    printf 'MANAGED KBUILD HOSTRUSTC LINK PASS\n'
)

native_objtool_source_check() {
    local patch="$repo/kernel/probe/patches/0003-objtool-rust-noreturn-stack-metadata.patch"
    git -C "$kernel_source" apply --reverse --check "$patch" ||
        die "Apply the pinned Rust objtool patch to the prepared kernel source before qualification"
}

check_objtool_log() {
    if rg -q '(warning|error): objtool:' "$1"; then
        die "Unresolved objtool diagnostics in $1"
    fi
}

native_objtool_check() {
    local kernel="$root/native-kernel" patch="$repo/kernel/probe/patches/0003-objtool-rust-noreturn-stack-metadata.patch"
    native_objtool_source_check
    "$repo/kernel/probe/check-objtool-rust.sh" "$kernel/tools/objtool/objtool" "$root" | tee "$root/native-objtool.log"
    sha256sum "$patch" "$kernel_source/tools/objtool/check.c" "$kernel/tools/objtool/objtool" \
        "$repo/kernel/probe/check-objtool-rust.sh" "$root/native-objtool.log" > "$root/native-objtool.sha256"
}

native_build() {
    local jobs=${1:-8} kernel="$root/native-kernel" output="$root/native-module"
    check_jobs "$jobs"
    native_config_check
    native_objtool_source_check
    sha256sum -c "$root/native-inputs.sha256"
    link_check
    native_make -j"$jobs" bzImage modules 2>&1 | tee "$root/native-build.log"
    check_objtool_log "$root/native-build.log"
    sha256sum -c "$root/native-inputs.sha256"
    native_objtool_check
    [[ -s $kernel/arch/x86/boot/bzImage && -s $kernel/Module.symvers ]] || die "Incomplete kernel build"
    for symbol in netlink_unicast_cookie genl_sender_cookie genl_register_family genl_unregister_family; do
        awk -v sym="$symbol" '$2==sym {found++} END{exit found!=1}' "$kernel/Module.symvers" ||
            die "Missing native dispatch export: $symbol"
    done
    # Native module exact vermagic derived from a real in-tree module.
    local reference
    reference=$(find "$kernel" -name '*.ko' -print -quit)
    [[ -n $reference ]] || die "No in-tree module available for exact vermagic"
    modinfo -F vermagic "$reference" > "$root/native-vermagic.txt"
    mkdir "$output" || die "Remove previous native-module scratch before retrying"
    git -C "$repo" rev-parse HEAD > "$root/native-source-revision.txt"
    git -C "$repo" diff --exit-code HEAD -- kernel crates > "$root/native-source.diff"
    native_make -j"$jobs" M="$repo/kernel/probe" MO="$output" WIRELESS_REDOX_PRODUCTION_TEST=1 \
        wireless_production_test.ko 2>&1 | tee "$root/native-probe.log"
    check_objtool_log "$root/native-probe.log"
    verify_module "$output/wireless_production_test.ko" native
    sha256sum "$kernel/arch/x86/boot/bzImage" "$kernel/.config" "$kernel/Module.symvers" \
        "$kernel/System.map" "$kernel/include/config/kernel.release" "$output/wireless_production_test.ko" > "$root/native-image.sha256"
    printf 'PINNED NATIVE KERNEL + NONBINDING PROBE STATIC PREFLIGHT PASS\n'
}
# Relative paths make the prepared ABI receipt independently verifiable
# by downstream module workers without a duplicate kernel build.
native_abi_receipt() (
    cd "$root/native-kernel"
    sha256sum .config include/config/auto.conf include/config/kernel.release \
        include/generated/autoconf.h include/generated/rustc_cfg include/generated/utsrelease.h \
        scripts/target.json scripts/basic/fixdep scripts/mod/modpost tools/objtool/objtool \
        Module.symvers System.map rust/*.rmeta rust/*.so
)

native_vm() {
    local kernel="$root/native-kernel" module="$root/native-module/wireless_production_test.ko"
    local frame_limit
    frame_limit=$(sed -n 's/^CONFIG_FRAME_WARN=//p' "$kernel/.config")
    [[ $frame_limit =~ ^[1-9][0-9]*$ ]] || die "Missing actual target stack limit"
    sha256sum -c "$root/native-image.sha256"
    sha256sum -c "$root/native-objtool.sha256"
    native_abi_receipt > "$root/native-abi.sha256"
    "$kernel/source/scripts/extract-ikconfig" "$kernel/arch/x86/boot/bzImage" > "$root/native-embedded-config.txt"
    cmp "$kernel/.config" "$root/native-embedded-config.txt"
    [[ -x $kernel/usr/gen_init_cpio ]] || die "Missing actual target initramfs generator"
    "$repo/kernel/probe/check-stack.sh" "$frame_limit" \
        "$root/native-module/production_core_test.o" "$root/native-module/wireless_mac80211.o" \
        | tee "$root/native-stack.log"
    # The existing actual-client harness uses an isolated simulated radio;
    # neither the Wyse radio nor Asus radio is passed through to this guest.
    "$repo/scripts/production-core-client.sh" "$kernel/arch/x86/boot/bzImage" \
        "$module" "$kernel/usr/gen_init_cpio" "$root" "$(command -v iw)" "$cache" cc \
        > "$root/native-vm.log" 2>&1 || { tail -100 "$root/native-vm.log" >&2; return 1; }
    rg -Fq 'PRODUCTION CORE PASS' "$root/native-vm.log"
    rg -Fq 'wireless-redox production test drained' "$root/native-vm.log"
    if rg -q 'Kernel panic|BUG:|Oops:|WARNING: CPU:' "$root/native-vm.log"; then
        die "Kernel diagnostic failure during exact-image production lifecycle"
    fi
    "$repo/kernel/probe/check-emmc-boot.sh" direct-emmc-ro "$kernel/arch/x86/boot/bzImage" "$root" > "$root/native-emmc.log" 2>&1 ||
        { tail -100 "$root/native-emmc.log" >&2; return 1; }
    sha256sum "$kernel/arch/x86/boot/bzImage" "$module" "$root/native-vm.log" "$root/native-stack.log" \
        "$root/native-emmc.log" "$root/native-abi.sha256" "$root/native-embedded-config.txt" \
        "$repo/kernel/probe/check-emmc-boot.sh" "$repo/kernel/probe/check-stack.sh" \
        "$repo/scripts/production-core-client.sh" "$repo/scripts/reference/iw-guest.sh" \
        "$repo/scripts/reference/production_core_init.c" "$repo/scripts/reference/build-fixture.sh" \
        > "$root/native-vm.sha256"
    printf 'EXACT WYSE IMAGE KVM PRODUCTION LIFECYCLE PASS\n'
}

native_stage() (
    local jobs=${1:-8} kernel="$root/native-kernel" probe="$root/native-module/wireless_production_test.ko"
    local staging modules
    check_jobs "$jobs"
    native_config_check
    native_objtool_source_check
    (cd "$root/target"; sha256sum -c inputs.sha256)
    sha256sum -c "$root/native-inputs.sha256"
    sha256sum -c "$root/native-image.sha256"
    sha256sum -c "$root/native-objtool.sha256"
    sha256sum -c "$root/native-vm.sha256"
    (cd "$kernel"; sha256sum -c "$root/native-abi.sha256")
    [[ $(cat "$kernel/include/config/kernel.release") == "$native_release" ]] || die "Generated kernel release mismatch"
    local revision
    revision=$(cat "$root/native-source-revision.txt")
    module_sources_match "$repo" "$revision" ||
        die "Probe and current module compilation sources differ"
    verify_module "$probe" native
    [[ ! -e $root/stage ]] || die "Remove previous staging bundle before retrying"
    staging=$(mktemp -d "$root/stage.XXXXXXXX")
    trap 'rm -rf -- "$staging"' EXIT
    native_make -j"$jobs" INSTALL_MOD_PATH="$staging" INSTALL_MOD_STRIP=1 modules_install
    modules="$staging/lib/modules/$native_release"
    [[ -d $modules && -s $modules/modules.order && -f $modules/modules.builtin && -f $modules/modules.builtin.modinfo ]] ||
        die "Incomplete installed module tree"
    boot_builtin_closure "$modules/modules.builtin"
    # Kbuild's build symlink refers to Asus, not a deployable Wyse input.
    [[ -L $modules/build ]] || die "Missing expected Kbuild build link"
    rm -- "$modules/build"
    [[ -z $(find "$modules" -type l -print -quit) ]] || die "Unexpected installed module symlink"
    mkdir "$modules/updates"
    install -m 0644 "$probe" "$modules/updates/wireless_production_test.ko"
    depmod -b "$staging" -e -F "$kernel/System.map" "$native_release" 2> "$staging/depmod.log"
    if rg -qi 'needs unknown symbol|disagrees about version' "$staging/depmod.log"; then
        die "Installed module dependency closure failed"
    fi
    [[ -s $modules/modules.dep && -s $modules/modules.dep.bin ]] ||
        die "Missing installed module dependency index"
    module_payloads "$modules" > "$staging/modules.sha256"
    module_files "$modules" > "$staging/module-files.sha256"
    [[ -s $staging/modules.sha256 ]] || die "No installed module payloads"
    mkdir "$staging/boot"
    install -m 0644 "$kernel/arch/x86/boot/bzImage" "$staging/boot/vmlinuz-$native_release"
    # Do not place the candidate inside loader/entries before its initramfs exists.
    boot_entry "$root/target" > "$staging/wireless-redox-wyse.conf"
    cp "$root/target/snapshot-before.txt" "$staging/stock-snapshot.txt"
    cp "$root/native-source-revision.txt" "$staging/source-revision.txt"
    (cd "$staging"; sha256sum "boot/vmlinuz-$native_release" wireless-redox-wyse.conf \
        stock-snapshot.txt source-revision.txt modules.sha256 module-files.sha256 > bundle.sha256)
    mv -- "$staging" "$root/stage"
    printf 'WYSE NATIVE OFFLINE STAGING PASS (no target changes)\n'
)

# The stage directory is produced on Asus only after exact-image VM
# qualification. Transfer it into an owned temporary directory on Wyse,
# verify it again there, and install ONLY the separate release. The caller
# must hold the Wyse hardware lease. This action never selects or reboots.
install_staged() (
    local stage="$root/stage" remote_root=/home/jan/build/wireless-redox/wyse-preflight
    local token_name module_hash boot_entries_hash boot_id
    [[ -s $root/native-vm.sha256 && -s $stage/bundle.sha256 ]] || die "No qualified stage bundle"
    sha256sum -c "$root/native-image.sha256"
    sha256sum -c "$root/native-objtool.sha256"
    sha256sum -c "$root/native-vm.sha256"
    stage_identity "$root" "$stage"
    target_snapshot > "$root/install-before.txt"
    stock_identity_matches "$stage/stock-snapshot.txt" "$root/install-before.txt" ||
        die "Stock identity changed before installation"
    boot_id=$(sed -n 's/^boot_id=//p' "$root/install-before.txt")
    [[ $boot_id =~ ^[0-9a-f-]{36}$ ]] || die "Missing actual stock boot ID"
    # JSON interpretation belongs to the controller, not the physical target.
    # Bind the privileged transaction to these exact observed boot entries.
    wyse > "$root/install-boot-entries.json" <<'REMOTE'
set -eu
bootctl list --json=short
REMOTE
    jq -e 'map(select(.isDefault or .isSelected)) |
        length == 1 and .[0].id=="wifi7-lab.conf" and .[0].isDefault and .[0].isSelected' \
        "$root/install-boot-entries.json" >/dev/null
    boot_entries_hash=$(sha256sum "$root/install-boot-entries.json" | cut -d ' ' -f1)
    token_name=$(wyse <<'REMOTE'
set -eu
root=/home/jan/build/wireless-redox/wyse-preflight
mkdir -p "$root"
cd "$root"
mktemp -d install.XXXXXXXX
REMOTE
)
    [[ $token_name =~ ^install\.[a-zA-Z0-9]{8}$ ]] || die "Unexpected remote staging directory"
    # All temporary paths derive from the validated mktemp basename.
    cleanup_transfer() {
        wyse "$token_name" <<'REMOTE' >/dev/null
set -eu
rm -rf -- "/home/jan/build/wireless-redox/wyse-preflight/$1"
REMOTE
    }
    trap cleanup_transfer EXIT
    tar -C "$stage" -cf - . |
        ssh -o BatchMode=yes -o ConnectTimeout=5 acer \
            "ssh -o BatchMode=yes -o ConnectTimeout=5 wyse-eth 'tar -xf - -C $remote_root/$token_name'"
    module_hash=$(sha256sum "$stage/lib/modules/$native_release/updates/wireless_production_test.ko" | cut -d ' ' -f1)
    wyse "$token_name" "$stock_release" "$native_release" "$module_hash" "$boot_entries_hash" "$boot_id" <<'REMOTE' 2>&1 | tee "$root/install.log"
set -euo pipefail
stage="/home/jan/build/wireless-redox/wyse-preflight/$1"
stock=$2
release=$3
expected_module=$4
(cd "$stage"; sha256sum -c bundle.sha256)
(cd "$stage/lib/modules/$release"; sha256sum -c --status "$stage/module-files.sha256")
test "$(sha256sum "$stage/lib/modules/$release/updates/wireless_production_test.ko" | cut -d ' ' -f1)" = "$expected_module"
# Privileged changes are confined to the exact candidate release. Stock
# input hashes and boot identity must match immediately before installation.
sudo -n bash -s -- "$stage" "$stock" "$release" "$5" "$6" <<'ROOT'
set -euo pipefail
export LC_ALL=C
stage=$1
stock=$2
release=$3
test "$release" = 6.18.64-wireless-redox-wyse
test "$(uname -r)" = "$stock"
test "$(cat /proc/sys/kernel/random/boot_id)" = "$5"
test "$(lsblk -dnro UUID "$(findmnt -no SOURCE /)")" = "$(sed -n 's/^root_uuid=//p' "$stage/stock-snapshot.txt")"
test "$(lsblk -dnro PARTUUID "$(findmnt -no SOURCE /boot)")" = "$(sed -n 's/^boot_partuuid=//p' "$stage/stock-snapshot.txt")"
stock_hashes() { rg '^[0-9a-f]{64}  /' "$stage/stock-snapshot.txt" | sha256sum -c -; }
stock_hashes
test "$(bootctl list --json=short | sha256sum | cut -d ' ' -f1)" = "$4"
# Neither the persistent choice nor any one-shot/selected/failure choice
# may change during installation. Capture both presence and contents.
loader_choices() {
    local name path
    for name in LoaderEntryDefault LoaderEntryOneShot LoaderEntrySelected LoaderEntrySysFail; do
        path="/sys/firmware/efi/efivars/$name-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
        if test -e "$path"; then
            sha256sum "$path"
        else
            printf 'absent %s\n' "$name"
        fi
    done
}
choices_before=$(loader_choices)
modules="/usr/lib/modules/$release"
image="/boot/vmlinuz-$release"
initrd="/boot/initramfs-$release.img"
entry=/boot/loader/entries/wireless-redox-wyse.conf
for path in "$modules" "$image" "$initrd" "$entry"; do
    test ! -e "$path" && test ! -L "$path"
done
# No candidate existed at entry; cleanup is restricted to our own names.
# The stock release, EFI default and other boot files are never modified.
committed=false
cleanup() {
    rc=$?
    trap - EXIT
    if ! "$committed"; then
        rm -f -- "$entry" "$initrd" "$image"
        rm -rf -- "$modules"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$modules"
cp -a --no-preserve=ownership "$stage/lib/modules/$release/." "$modules/"
depmod -a "$release"
(cd "$modules"; sha256sum -c --status "$stage/modules.sha256")
# Autodetect uses the now-installed candidate module tree and actual target
# hardware. Disable global post hooks; do not generate or update other entries.
mkinitcpio --nopost --nocolor -k "$stage/boot/vmlinuz-$release" -g "$stage/candidate-initramfs.img"
lsinitcpio -n -a "$stage/candidate-initramfs.img" | tee "$stage/candidate-initramfs.txt"
test "$(awk '$1=="==>" && $2=="Kernel:" {print $3}' "$stage/candidate-initramfs.txt")" = "$release"
lsinitcpio -n -l "$stage/candidate-initramfs.img" > "$stage/candidate-initramfs-files.txt"
rg -q '^usr/lib/systemd/systemd$' "$stage/candidate-initramfs-files.txt"
rg -q '^kernel/x86/microcode/GenuineIntel.bin$' "$stage/candidate-initramfs-files.txt"
# Refuse legacy wireless or diagnostic autoload in early userspace.
if rg -q '/(cfg80211|mac80211|mt7925e|wireless_production_test)\.ko(\.|$)' "$stage/candidate-initramfs-files.txt"; then
    printf 'Unexpected wireless module in candidate initramfs\n' >&2
    exit 1
fi
# The entry is installed last, only once both images have been verified.
install -m 0644 "$stage/boot/vmlinuz-$release" "$image"
install -m 0644 "$stage/candidate-initramfs.img" "$initrd"
cmp "$image" "$stage/boot/vmlinuz-$release"
cmp "$initrd" "$stage/candidate-initramfs.img"
install -m 0644 "$stage/wireless-redox-wyse.conf" "$entry"
cmp "$entry" "$stage/wireless-redox-wyse.conf"
stock_hashes
test "$(loader_choices)" = "$choices_before"
test "$(cat /proc/sys/kernel/random/boot_id)" = "$5"
# The controller independently validates the resulting structured entry
# list before permitting any future boot. No selector is written here.
sync
committed=true
printf 'WYSE DISTINCT CANDIDATE INSTALL PASS (stock remains selected/default)\n'
ROOT
REMOTE
    rg -Fq 'WYSE DISTINCT CANDIDATE INSTALL PASS' "$root/install.log"
    verify_staged
    cleanup_transfer
    trap - EXIT
)

verify_staged() {
    local stage="$root/stage" image_hash entry_hash
    [[ -d $stage ]] || die "No qualified staging bundle"
    stage_identity "$root" "$stage"
    target_snapshot > "$root/staged-snapshot-before.txt"
    stock_identity_matches "$stage/stock-snapshot.txt" "$root/staged-snapshot-before.txt" ||
        die "Stock identity changed before staged verification"
    image_hash=$(sha256sum "$stage/boot/vmlinuz-$native_release" | cut -d ' ' -f1)
    entry_hash=$(sha256sum "$stage/wireless-redox-wyse.conf" | cut -d ' ' -f1)
    wyse "$stock_release" "$native_release" "$image_hash" "$entry_hash" > "$root/staged-initramfs.txt" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
test "$(sha256sum "/boot/vmlinuz-$2" | cut -d ' ' -f1)" = "$3"
test "$(sha256sum /boot/loader/entries/wireless-redox-wyse.conf | cut -d ' ' -f1)" = "$4"
test -s "/boot/initramfs-$2.img"
printf 'initramfs_sha256=%s\n' "$(sha256sum "/boot/initramfs-$2.img" | cut -d ' ' -f1)"
test -s "/usr/lib/modules/$2/modules.dep.bin"
lsinitcpio -n -a "/boot/initramfs-$2.img"
REMOTE
    [[ $(awk '$1=="==>" && $2=="Kernel:" {print $3}' "$root/staged-initramfs.txt") == "$native_release" ]] ||
        die "Initramfs kernel release mismatch"
    wyse "$native_release" > "$root/staged-module-payloads.sha256" <<'REMOTE'
set -euo pipefail
cd "/usr/lib/modules/$1"
find . -type f \( -name '*.ko' -o -name '*.ko.gz' -o -name '*.ko.xz' -o -name '*.ko.zst' \) \
    -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
REMOTE
    cmp "$stage/modules.sha256" "$root/staged-module-payloads.sha256"
    wyse > "$root/staged-boot-entries.json" <<'REMOTE'
set -eu
bootctl list --json=short
REMOTE
    jq -e --arg linux "/vmlinuz-$native_release" --arg initrd "/initramfs-$native_release.img" '
        (map(select(.isDefault or .isSelected)) | length == 1 and
            .[0].id=="wifi7-lab.conf" and .[0].isDefault and .[0].isSelected) and
        (map(select(.id=="wireless-redox-wyse.conf")) | length == 1 and
            .[0].linux==$linux and .[0].initrd==[$initrd] and
            (.[0].isDefault|not) and (.[0].isSelected|not))' "$root/staged-boot-entries.json" >/dev/null ||
        die "Candidate or stock default boot entry mismatch"
    target_snapshot > "$root/staged-snapshot-after.txt"
    cmp "$root/staged-snapshot-before.txt" "$root/staged-snapshot-after.txt"
    printf 'WYSE STAGED BOOT VERIFICATION PASS (stock still selected/default)\n'
}

# Capture the actual installed initramfs and firmware-loaded EFI binary,
# not a second local reconstruction of the physical boot chain.
capture_installed_boot() (
    local capture path
    verify_staged
    [[ ! -e $root/installed-boot ]] || die "Remove previous installed boot capture before retrying"
    capture=$(mktemp -d "$root/installed-boot.XXXXXXXX")
    trap 'rm -rf -- "$capture"' EXIT
    wyse "$native_release" > "$capture/physical.sha256" <<'REMOTE'
set -eu
cd /boot
test "$(realpath "$(sudo -n bootctl --print-loader-path)")" -ef EFI/BOOT/BOOTX64.EFI
sha256sum "initramfs-$1.img" EFI/BOOT/BOOTX64.EFI loader/entries/wireless-redox-wyse.conf
REMOTE
    wyse "$native_release" <<'REMOTE' | tar -xf - -C "$capture"
set -eu
tar -C /boot -cf - "initramfs-$1.img" EFI/BOOT/BOOTX64.EFI loader/entries/wireless-redox-wyse.conf
REMOTE
    (cd "$capture"; sha256sum -c physical.sha256)
    path="$capture/initramfs-$native_release.img"
    [[ $(sha256sum "$path" | cut -d ' ' -f1) == "$(sed -n 's/^initramfs_sha256=//p' "$root/staged-initramfs.txt")" ]] ||
        die "Captured initramfs differs from verified installed initramfs"
    cmp "$capture/loader/entries/wireless-redox-wyse.conf" "$root/stage/wireless-redox-wyse.conf"
    target_snapshot > "$root/installed-boot-snapshot.txt"
    cmp "$root/staged-snapshot-after.txt" "$root/installed-boot-snapshot.txt"
    mv "$capture" "$root/installed-boot"
    printf 'WYSE INSTALLED BOOT CAPTURE PASS\n'
)

installed_vm() (
    local capture="$root/installed-boot" storage
    [[ -s $capture/physical.sha256 ]] || die "Missing audited physical boot capture"
    (cd "$capture"; sha256sum -c physical.sha256)
    sha256sum -c "$root/native-vm.sha256"
    stage_identity "$root" "$root/stage"
    [[ $(sha256sum "$capture/initramfs-$native_release.img" | cut -d ' ' -f1) == "$(sed -n 's/^initramfs_sha256=//p' "$root/staged-initramfs.txt")" ]] ||
        die "Installed initramfs identity changed"
    cmp "$capture/loader/entries/wireless-redox-wyse.conf" "$root/stage/wireless-redox-wyse.conf"
    # QEMU 11.1.3 eMMC rw fails for both the candidate and running stock
    # kernel. Keep the independent native-vm direct-emmc-ro test, and
    # separately prove the exact EFI/initramfs chain with real rw storage.
    for storage in sata virtio; do
        "$repo/kernel/probe/check-emmc-boot.sh" "efi-$storage" "$root/stage/boot/vmlinuz-$native_release" "$root" \
            "$capture/initramfs-$native_release.img" "$capture/EFI/BOOT/BOOTX64.EFI" \
            "$capture/loader/entries/wireless-redox-wyse.conf" > "$root/installed-efi-$storage.log" 2>&1 ||
            { tail -60 "$root/installed-efi-$storage.log" >&2; die "Installed EFI $storage boot failed"; }
        tail -4 "$root/installed-efi-$storage.log"
    done
    sha256sum "$root/native-vm.sha256" "$capture/physical.sha256" "$capture/initramfs-$native_release.img" \
        "$capture/EFI/BOOT/BOOTX64.EFI" "$capture/loader/entries/wireless-redox-wyse.conf" \
        "$root/installed-efi-sata.log" "$root/installed-efi-virtio.log" \
        "$repo/kernel/probe/check-emmc-boot.sh" > "$root/installed-vm.sha256"
    printf 'WYSE INSTALLED EFI INITRAMFS VM QUALIFICATION PASS\n'
)

# The candidate must be the actually selected one-shot entry while the
# permanent default remains stock. Verify both disk and running identities.
verify_running() {
    local stage="$root/stage" uuid esp cfg_hash image_hash module_hash initramfs_hash
    [[ -s $root/staged-snapshot-after.txt ]] || die "No pre-reboot verification receipt"
    sha256sum -c "$root/installed-vm.sha256"
    initramfs_hash=$(sed -n 's/^initramfs_sha256=//p' "$root/staged-initramfs.txt")
    [[ $initramfs_hash =~ ^[0-9a-f]{64}$ ]] || die "Missing exact staged initramfs digest"
    (cd "$stage"; sha256sum -c bundle.sha256)
    uuid=$(sed -n 's/^root_uuid=//p' "$stage/stock-snapshot.txt")
    esp=$(sed -n 's/^boot_partuuid=//p' "$stage/stock-snapshot.txt")
    cfg_hash=$(sha256sum "$root/native-kernel/.config" | cut -d ' ' -f1)
    image_hash=$(sha256sum "$stage/boot/vmlinuz-$native_release" | cut -d ' ' -f1)
    module_hash=$(sha256sum "$stage/lib/modules/$native_release/updates/wireless_production_test.ko" | cut -d ' ' -f1)
    wyse "$native_release" "$uuid" "$esp" "$cfg_hash" "$image_hash" "$module_hash" "$initramfs_hash" > "$root/running.txt" <<'REMOTE'
set -euo pipefail
test "$(uname -r)" = "$1"
test "$(uname -m)" = x86_64
test "$(lsblk -dnro UUID "$(findmnt -no SOURCE /)")" = "$2"
test "$(lsblk -dnro PARTUUID "$(findmnt -no SOURCE /boot)")" = "$3"
test "$(zcat /proc/config.gz | sha256sum | cut -d ' ' -f1)" = "$4"
test "$(sha256sum "/boot/vmlinuz-$1" | cut -d ' ' -f1)" = "$5"
test "$(sha256sum "/usr/lib/modules/$1/updates/wireless_production_test.ko" | cut -d ' ' -f1)" = "$6"
test "$(sha256sum "/boot/initramfs-$1.img" | cut -d ' ' -f1)" = "$7"
test "$(cat /sys/class/net/eno1/carrier)" = 1
test "$(basename "$(readlink /sys/class/net/eno1/device/driver)")" = r8169
read -r peer _ local_ip _ <<< "$SSH_CONNECTION"
route=$(ip route get "$peer" from "$local_ip")
printf '%s\n' "$route"
rg -q ' dev eno1( |$)' <<< "$route"
pci=/sys/bus/pci/devices/0000:02:00.0
test "$(cat "$pci/vendor")" = 0x14c3
test "$(cat "$pci/device")" = 0x7925
test ! -e "$pci/driver"
for mod in cfg80211 mac80211 mt7925e wireless_mt7925_native wireless_production_test; do
    test ! -d "/sys/module/$mod"
done
if test -d /sys/class/ieee80211; then
    test -z "$(find /sys/class/ieee80211 -mindepth 1 -maxdepth 1 -print -quit)"
fi
uname -a
cat /proc/cmdline
printf 'boot_id=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
findmnt -no SOURCE,FSTYPE,OPTIONS /
findmnt -no SOURCE,FSTYPE,OPTIONS /boot
ip -br addr
lsmod
lspci -nnk -s 02:00.0
REMOTE
    [[ $(sed -n 's/^boot_id=//p' "$root/running.txt") != "$(sed -n 's/^boot_id=//p' "$root/staged-snapshot-after.txt")" ]] ||
        die "No new boot observed"
    wyse > "$root/running-boot-entries.json" <<'REMOTE'
set -eu
bootctl list --json=short
REMOTE
    jq -e 'map(select(.isDefault)) | length == 1 and .[0].id=="wifi7-lab.conf"' "$root/running-boot-entries.json" >/dev/null ||
        die "Stock entry is no longer the persistent default"
    jq -e 'map(select(.isSelected)) | length == 1 and .[0].id=="wireless-redox-wyse.conf"' "$root/running-boot-entries.json" >/dev/null ||
        die "Native candidate is not the selected entry"
    wyse "$stock_release" > "$root/running-stock-hashes.txt" <<'REMOTE'
set -eu
sha256sum "/usr/lib/modules/$1/build/.config" /boot/loader/loader.conf \
    /boot/loader/entries/wifi7-lab.conf /boot/vmlinuz-linux-cachyos-rc \
    /boot/initramfs-linux-cachyos-rc.img
REMOTE
    rg '^[0-9a-f]{64}  /' "$stage/stock-snapshot.txt" > "$root/expected-stock-hashes.txt"
    cmp "$root/expected-stock-hashes.txt" "$root/running-stock-hashes.txt"
    printf 'WYSE EXACT NATIVE BOOT VERIFICATION PASS\n'
}

probe_running() {
    local hash
    verify_running
    hash=$(sha256sum "$root/stage/lib/modules/$native_release/updates/wireless_production_test.ko" | cut -d ' ' -f1)
    # This intentionally loads ONLY the simulated registration module, never
    # a device driver. On any failure unload our own module before returning.
    wyse "$native_release" "$hash" 2>&1 <<'REMOTE' | tee "$root/running-probe.log"
set -euo pipefail
export LC_ALL=C
test "$(uname -r)" = "$1"
module="/usr/lib/modules/$1/updates/wireless_production_test.ko"
test "$(sha256sum "$module" | cut -d ' ' -f1)" = "$2"
test ! -d /sys/module/wireless_production_test
test ! -e /sys/bus/pci/devices/0000:02:00.0/driver
no_family() {
    local output
    if output=$(sudo -n iw phy 2>&1); then
        printf 'Unexpected active nl80211 family: %s\n' "$output" >&2
        return 1
    fi
    printf '%s\n' "$output" | rg -Fx 'nl80211 not found.'
}
no_family
cursor=$(sudo -n journalctl -k -b -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p')
test -n "$cursor"
cleanup() {
    local rc=$?
    trap - EXIT
    if test -d /sys/module/wireless_production_test; then
        sudo -n rmmod wireless_production_test || rc=1
    fi
    sudo -n journalctl -k -b --after-cursor="$cursor" --no-pager -o cat || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
sudo -n insmod "$module"
test -d /sys/class/ieee80211/redox-prod0
phy=$(sudo -n iw phy redox-prod0 info)
printf '%s\n' "$phy"
rg -Fxq 'Wiphy redox-prod0' <<< "$phy"
interfaces=$(sudo -n iw dev)
printf '%s\n' "$interfaces"
rg -q 'Interface lo' <<< "$interfaces"
reg=$(sudo -n iw reg get)
printf '%s\n' "$reg"
rg -q '^country PL:' <<< "$reg"
sudo -n rmmod wireless_production_test
test ! -d /sys/module/wireless_production_test
test ! -e /sys/class/ieee80211/redox-prod0
test ! -e /sys/bus/pci/devices/0000:02:00.0/driver
no_family
test "$(cat /sys/class/net/eno1/carrier)" = 1
REMOTE
    rg -Fq 'wireless-redox production test registered and notified' "$root/running-probe.log" ||
        die "Missing actual registration receipt"
    rg -Fq 'wireless-redox production test drained' "$root/running-probe.log" ||
        die "Missing actual drain receipt"
    if rg -q 'wireless-redox production test failed to drain|BUG:|WARNING: CPU:|Oops:|Kernel panic' "$root/running-probe.log"; then
        die "Kernel diagnostic failure during qualification"
    fi
    printf 'WYSE NONBINDING PRODUCTION LOAD/UNLOAD PASS\n'
}

case "$action" in
    capture) [[ $# == 0 ]] || die "Unexpected capture arguments"; capture;;
    capture-native) [[ $# == 0 ]] || die "Unexpected capture arguments"; capture_native;;
    boot-entry) [[ $# == 0 ]] || die "Unexpected boot-entry arguments"; (cd "$root/target"; sha256sum -c --status inputs.sha256); boot_entry "$root/target";;
    toolchain) [[ $# == 0 ]] || die "Unexpected compiler arguments"; toolchain;;
    stock-build) [[ $# -le 1 ]] || die "Unexpected build arguments"; stock_build "$@";;
    native-config|native-build|native-stage|link-check)
        [[ $# -ge 2 && $# -le 3 ]] || die "Expected source and exact managed make command"
        kernel_source=$(realpath -e -- "$1")
        managed_make=$(realpath -e -- "$2")
        kernel_rustc=$(realpath -e -- "$(dirname "$managed_make")/tools/rustc")
        shift 2
        [[ -x $managed_make && -x $kernel_source/scripts/config ]] || die "Missing managed kernel build input"
        if ! rg -q 'EXPORT_SYMBOL_GPL\(netlink_unicast_cookie\)' "$kernel_source/net/netlink/af_netlink.c" ||
           ! rg -q 'EXPORT_SYMBOL_GPL\(genl_sender_cookie\)' "$kernel_source/net/netlink/genetlink.c"; then
            die "Missing pinned native netlink patch"
        fi
        [[ $(realpath -e -- "$(dirname "$managed_make")/source") == "$kernel_source" ]] ||
            die "Managed build source does not match audited source"
        if [[ $action == native-config ]]; then [[ $# == 0 ]] || die "Unexpected config argument"; native_config
        elif [[ $action == link-check ]]; then [[ $# == 0 ]] || die "Unexpected link-check argument"; link_check
        elif [[ $action == native-stage ]]; then native_stage "$@"
        else native_build "$@"; fi;;
    native-vm) [[ $# == 0 ]] || die "Unexpected native-vm arguments"; native_vm;;
    install-staged) [[ $# == 0 ]] || die "Unexpected install-staged arguments"; install_staged;;
    verify-staged) [[ $# == 0 ]] || die "Unexpected verify-staged arguments"; verify_staged;;
    capture-installed-boot) [[ $# == 0 ]] || die "Unexpected capture-installed-boot arguments"; capture_installed_boot;;
    installed-vm) [[ $# == 0 ]] || die "Unexpected installed-vm arguments"; installed_vm;;
    verify-running) [[ $# == 0 ]] || die "Unexpected verify-running arguments"; verify_running;;
    probe-running) [[ $# == 0 ]] || die "Unexpected probe-running arguments"; probe_running;;
    verify) [[ $# == 2 ]] || die "Expected MODULE MODE"; verify_module "$1" "$2";;
    *) usage; exit 2;;
esac
