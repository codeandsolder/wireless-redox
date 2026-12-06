#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Isolated actual iw frontend lifecycle exercise. No physical devices or host load.
# Usage: IMAGE MODULE GEN_INIT_CPIO SCRATCH IW CACHE_WRAPPER CC [args...]
set -eu
image=$(realpath "${1:?kernel image}")
module=$(realpath "${2:?production test module}")
gen_cpio=$(realpath "${3:?gen_init_cpio}")
scratch=$(realpath "${4:?scratch directory}")
iw=$(realpath "${5:?iw executable}")
shift 5
: "${1:?managed compiler required}"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/production-core-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
. "$here/reference/build-oracle.sh"
compile_oracle "$work" "$here/reference/production_core_init.c" init "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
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
    -initrd "$work/initramfs.cpio.gz" -append "console=ttyS0 rdinit=/init panic=-1" \
    > "$work/console.log" 2>&1; then
    cat "$work/console.log"
    exit 1
fi
cat "$work/console.log"
rg -q 'PRODUCTION CORE PASS' "$work/console.log"
rg -q 'wireless-redox production test drained' "$work/console.log"
