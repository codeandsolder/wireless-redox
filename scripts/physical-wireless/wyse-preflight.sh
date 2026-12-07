#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exact stock-Wyse ABI audit and separate pinned native kernel boot preflight.
# Read-only on Wyse; all compilation on Asus with the managed compiler.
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
wyse-preflight.sh toolchain ROOT
wyse-preflight.sh stock-build ROOT [JOBS]
wyse-preflight.sh native-config ROOT PINNED_KERNEL_SOURCE MANAGED_MAKE
wyse-preflight.sh native-build ROOT PINNED_KERNEL_SOURCE MANAGED_MAKE [JOBS]
wyse-preflight.sh verify ROOT MODULE MODE
    MODE: stock or native; ROOT contains the actual kernel build inputs.
wyse-preflight.sh self-test
ROOT is an existing, dedicated scratch directory outside the source tree.
capture is read-only on Wyse; no command here installs modules or reboots it.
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

capture() {
    [[ ! -e $root/headers ]] || die "Capture requires a fresh scratch directory"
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
    for opt in X86_64 RUST CFG80211_HEADERS MMC MMC_BLOCK MMC_SDHCI MMC_SDHCI_PCI \
        EXT4_FS VFAT_FS R8169 REALTEK_PHY EFI_STUB MODULES MODULE_UNLOAD CGROUPS \
        NAMESPACES CRYPTO_CCM CRYPTO_GCM CRYPTO_CMAC DEVTMPFS DEVTMPFS_MOUNT; do
        rg -qx "CONFIG_${opt}=y" "$cfg" || die "Missing built-in prerequisite: $opt"
    done
    ! rg -q '^CONFIG_(CFG80211|MAC80211)=[ym]' "$cfg" || die "Legacy wireless stack enabled"
    [[ $(native_make -s kernelversion) == 6.18.64 ]] || die "Wrong native kernel version"
    [[ $(native_make -s kernelrelease) == "$native_release" ]] || die "Wrong native release"
}
native_config() {
    [[ ! -e $root/native-kernel ]] || die "Use a fresh native kernel output"
    mkdir "$root/native-kernel"
    cp "$root/headers/.config" "$root/native-kernel/.config"
    native_make olddefconfig
    native_make LSMOD="$root/lsmod" localmodconfig
    local config="$kernel_source/scripts/config" cfg="$root/native-kernel/.config"
    "$config" --file "$cfg" --set-str LOCALVERSION -wireless-redox-wyse --disable LOCALVERSION_AUTO \
        --disable CFG80211 --disable MAC80211 --enable WIRELESS --enable CFG80211_HEADERS --disable WLAN \
        --enable RUST --enable RUST_FW_LOADER_ABSTRACTIONS --enable FW_LOADER --enable FW_LOADER_COMPRESS \
        --enable FW_LOADER_COMPRESS_ZSTD --enable MODULES --enable MODULE_UNLOAD --enable EFI \
        --enable EFI_STUB --enable EFI_PARTITION --enable MMC --enable MMC_BLOCK --enable RPMB --enable MMC_SDHCI \
        --enable MMC_SDHCI_PCI --enable EXT4_FS --enable FAT_FS --enable VFAT_FS --enable NLS \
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
native_build() {
    local jobs=${1:-8} kernel="$root/native-kernel" output="$root/native-module"
    check_jobs "$jobs"
    native_config_check
    sha256sum -c "$root/native-inputs.sha256"
    native_make -j"$jobs" bzImage modules 2>&1 | tee "$root/native-build.log"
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
    if rg -q 'warning: objtool:.*(falls through|!ENDBR|unreachable instruction|stack state mismatch)' "$root/native-probe.log"; then
        die "Unresolved native objtool validation"
    fi
    verify_module "$output/wireless_production_test.ko" native
    sha256sum "$kernel/arch/x86/boot/bzImage" "$kernel/.config" "$kernel/Module.symvers" > "$root/native-image.sha256"
    printf 'PINNED NATIVE KERNEL + NONBINDING PROBE STATIC PREFLIGHT PASS\n'
}
case "$action" in
    capture) [[ $# == 0 ]] || die "Unexpected capture arguments"; capture;;
    toolchain) [[ $# == 0 ]] || die "Unexpected compiler arguments"; toolchain;;
    stock-build) [[ $# -le 1 ]] || die "Unexpected build arguments"; stock_build "$@";;
    native-config|native-build)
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
        else native_build "$@"; fi;;
    verify) [[ $# == 2 ]] || die "Expected MODULE MODE"; verify_module "$1" "$2";;
    *) usage; exit 2;;
esac
