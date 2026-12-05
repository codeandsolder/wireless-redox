#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Isolated live native generic-netlink qualification; never loads host modules.
# Usage: genl-userspace.sh KERNEL_IMAGE MODULE GEN_INIT_CPIO SCRATCH CACHE_WRAPPER CC [args...]
set -eu
image=$(realpath "${1:?kernel image required}")
module=$(realpath "${2:?qualification module required}")
gen_cpio=$(realpath "${3:?kernel gen_init_cpio required}")
scratch=$(realpath "${4:?scratch required}")
shift 4
: "${1:?managed compiler required}"
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/native-genl-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
"$@" -std=gnu17 -O2 -Wall -Wextra -Werror -c "$here/genl-userspace.c" -o "$work/test.o"
"$@" -static "$work/test.o" -o "$work/init"
cat > "$work/initramfs.list" <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
dir /proc 0555 0 0
file /init $work/init 0755 0 0
file /wireless_genl_probe.ko $module 0644 0 0
LIST
"$gen_cpio" "$work/initramfs.list" > "$work/initramfs.cpio"
gzip -n "$work/initramfs.cpio"
# QEMU is intentionally isolated: no disks, network adapters, or device passthrough.
if ! timeout 120 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 384M \
    -nodefaults -nographic -serial stdio -no-reboot -kernel "$image" \
    -initrd "$work/initramfs.cpio.gz" -append "console=ttyS0 rdinit=/init panic=-1" \
    > "$work/console.log" 2>&1; then
    cat "$work/console.log"
    exit 1
fi
cat "$work/console.log"
rg -q 'GENL PROBE PASS' "$work/console.log"
