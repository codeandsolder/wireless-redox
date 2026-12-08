#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Shared actual-client initramfs harness; caller selects the guest init.
set -eu
init_source=$(realpath "${1:?guest init source}")
pass_marker=${2:?pass marker}
drain_marker=${3:?drain marker}
ip_arg=${4:?ip path or none}
shift 4
image=$(realpath "${1:?kernel image}")
module=$(realpath "${2:?production test module}")
gen_cpio=$(realpath "${3:?gen_init_cpio}")
scratch=$(realpath "${4:?scratch directory}")
iw=$(realpath "${5:?iw executable}")
shift 5
: "${1:?managed compiler required}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/iw-client-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
. "$here/build-fixture.sh"
compile_fixture "$work" "$init_source" init "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
(cd "$work"; "$@" -static init.o -o init)
for p in "$work" "$image" "$module" "$gen_cpio" "$iw"; do
    case "$p" in *[[:space:]]*) exit 2;; esac
done
cat > "$work/list" <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
dir /proc 0555 0 0
dir /sys 0555 0 0
dir /usr 0755 0 0
dir /usr/bin 0755 0 0
dir /usr/lib 0755 0 0
slink /lib64 /usr/lib 0777 0 0
slink /lib /usr/lib 0777 0 0
file /init $work/init 0755 0 0
file /production.ko $module 0644 0 0
file /usr/bin/iw $iw 0755 0 0
LIST
ldd "$iw" > "$work/ldd"
if [ "$ip_arg" != none ]; then
    ip=$(realpath "$ip_arg")
    case "$ip" in *[[:space:]]*) exit 2;; esac
    printf 'file /usr/bin/ip %s 0755 0 0\n' "$ip" >> "$work/list"
    ldd "$ip" >> "$work/ldd"
fi
if rg -q 'not found' "$work/ldd"; then cat "$work/ldd" >&2; exit 1; fi
awk '/=> \/|^[[:space:]]*\// {for(i=1;i<=NF;i++) if($i~/^\//) print $i}' "$work/ldd" | sort -u |
while IFS= read -r lib; do
    resolved=$(realpath "$lib")
    case "$lib$resolved" in *[[:space:]]*) exit 2;; esac
    printf 'file /usr/lib/%s %s 0755 0 0\n' "${lib##*/}" "$resolved"
done >> "$work/list"
"$gen_cpio" "$work/list" > "$work/initramfs.cpio"
gzip -n "$work/initramfs.cpio"
if ! timeout 120 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 384M \
    -nodefaults -nographic -serial stdio -no-reboot -kernel "$image" \
    -initrd "$work/initramfs.cpio.gz" -append "console=ttyS0 loglevel=7 rdinit=/init panic=-1" \
    > "$work/console.log" 2>&1; then
    cat "$work/console.log"
    exit 1
fi
cat "$work/console.log"
rg -qF "$pass_marker" "$work/console.log"
rg -qF "$drain_marker" "$work/console.log"
