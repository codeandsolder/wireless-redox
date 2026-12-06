#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Real client ABI qualification, using only disposable guest modules.
# Usage: client-abi-parity.sh MODE IMAGE MODULE_LIST GEN_INIT_CPIO SCRATCH
#        IW SUPPLICANT HOSTAPD STRACE EXTRA_LIB_DIR CACHE_WRAPPER CC [args...]
# MODULE_LIST contains absolute module filenames in dependency order, one
# per line. Use the same image, client binaries and libraries for both modes.
# EXTRA_LIB_DIR may be "-" if all dependencies are installed on the host.
set -eu
mode=${1:?native or reference mode}
case "$mode" in native|reference) ;; *) exit 2 ;; esac
image=$(realpath "${2:?kernel image}")
modules=$(realpath "${3:?module list}")
gen_cpio=$(realpath "${4:?gen_init_cpio}")
scratch=$(realpath "${5:?scratch directory}")
iw=$(realpath "${6:?iw}")
supplicant=$(realpath "${7:?wpa_supplicant}")
hostapd=$(realpath "${8:?hostapd}")
strace=$(realpath "${9:?strace}")
shift 9
extra=${1:?extra library directory or -}
shift
: "${1:?managed compiler required}"
if [ "$extra" = "-" ]; then extra=; else extra=$(realpath "$extra"); fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/native-client-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
. "$here/reference/build-oracle.sh"
compile_oracle "$work" "$here/reference/client_abi_init.c" init "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
# Link static PID 1; the actual clients are dynamically linked, unmodified.
(cd "$work"; "$@" -static init.o -o init)
printf '%s\n' "$mode" > "$work/mode"
printf 'ap_scan=1\n' > "$work/supplicant.conf"
printf 'interface=lo\ndriver=nl80211\nssid=redox-fixture\nhw_mode=g\nchannel=1\n' > "$work/hostapd.conf"
# gen_init_cpio input is whitespace-delimited. Reject unsupported paths.
check_path() {
    case "$1" in *[[:space:]]*) printf 'unsupported whitespace in path: %s\n' "$1" >&2; exit 2;; esac
}
for p in "$work" "$image" "$modules" "$gen_cpio" "$iw" "$supplicant" "$hostapd" "$strace" "$extra"; do check_path "$p"; done
cat > "$work/list" <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
nod /dev/urandom 0666 0 0 c 1 9
dir /proc 0555 0 0
dir /sys 0555 0 0
dir /tmp 0700 0 0
dir /etc 0755 0 0
dir /modules 0755 0 0
dir /usr 0755 0 0
dir /usr/bin 0755 0 0
dir /usr/lib 0755 0 0
slink /lib64 /usr/lib 0777 0 0
slink /lib /usr/lib 0777 0 0
file /init $work/init 0755 0 0
file /mode $work/mode 0644 0 0
file /etc/supplicant.conf $work/supplicant.conf 0644 0 0
file /etc/hostapd.conf $work/hostapd.conf 0644 0 0
file /usr/bin/iw $iw 0755 0 0
file /usr/bin/wpa_supplicant $supplicant 0755 0 0
file /usr/bin/hostapd $hostapd 0755 0 0
file /usr/bin/strace $strace 0755 0 0
file /modules/list $work/module-paths 0644 0 0
LIST
: > "$work/module-paths"
index=0
while IFS= read -r module || [ -n "$module" ]; do
    [ -n "$module" ] || continue
    case "$module" in /*) ;; *) printf 'module path must be absolute\n' >&2; exit 2;; esac
    check_path "$module"
    test -f "$module"
    printf '/modules/%s.ko\n' "$index" >> "$work/module-paths"
    printf 'file /modules/%s.ko %s 0644 0 0\n' "$index" "$module" >> "$work/list"
    index=$((index+1))
done < "$modules"
test "$index" -gt 0
# Explicitly resolve the entire dependency closure of each trusted client.
# Extra libraries are local verified packages, not installed or substituted
# on the host. Conflicting SONAME paths must not be silently selected.
: > "$work/libs"
for binary in "$iw" "$supplicant" "$hostapd" "$strace"; do
    LD_LIBRARY_PATH="$extra" ldd "$binary" > "$work/ldd"
    if rg -q 'not found' "$work/ldd"; then cat "$work/ldd" >&2; exit 1; fi
    awk '/=> \/|^[[:space:]]*\// {for(i=1;i<=NF;i++) if($i~/^\//) print $i}' "$work/ldd" >> "$work/libs"
done
sort -u "$work/libs" | while IFS= read -r lib; do
    check_path "$lib"
    resolved=$(realpath "$lib")
    check_path "$resolved"
    printf 'file /usr/lib/%s %s 0755 0 0\n' "${lib##*/}" "$resolved"
done | sort -u > "$work/lib-list"
awk '{ if (seen[$2]++) { print "conflicting library: " $2 > "/dev/stderr"; exit 1 } }' "$work/lib-list"
cat "$work/lib-list" >> "$work/list"
"$gen_cpio" "$work/list" > "$work/initramfs.cpio"
gzip -n "$work/initramfs.cpio"
# No disks, NICs, physical passthrough or host module load.
if ! timeout 180 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 384M \
    -nodefaults -nographic -serial stdio -no-reboot -kernel "$image" \
    -initrd "$work/initramfs.cpio.gz" -append "console=ttyS0 rdinit=/init panic=-1" \
    > "$work/console.log" 2>&1; then
    cat "$work/console.log"
    exit 1
fi
cat "$work/console.log"
rg -q 'CLIENT PROBE PASS' "$work/console.log"
"$here/reference/check-client-abi.sh" "$mode" "$work/console.log" >&2
