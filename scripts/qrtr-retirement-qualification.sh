#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Actual isolated Linux QRTR socket/wakeup/retirement lifetime qualification.
# Usage: IMAGE QRTR_MODULE TEST_MODULE GEN_INIT_CPIO SCRATCH CACHE_WRAPPER CC [args...]
set -eu
image=$(realpath "${1:?kernel image}")
qrtr=$(realpath "${2:?actual QRTR kernel module}")
module=$(realpath "${3:?test module}")
gen_cpio=$(realpath "${4:?gen_init_cpio}")
scratch=$(realpath "${5:?scratch directory}")
shift 5
: "${1:?managed compiler required}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/qrtr-retirement-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
. "$here/reference/build-fixture.sh"
compile_fixture "$work" "$here/reference/qrtr_retirement_init.c" init "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
(cd "$work"; "$@" -static init.o -o init)
cat > "$work/list" <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
file /init $work/init 0755 0 0
file /qrtr.ko $qrtr 0644 0 0
file /test.ko $module 0644 0 0
LIST
"$gen_cpio" "$work/list" > "$work/initramfs.cpio"
gzip -n "$work/initramfs.cpio"
if ! timeout 60 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 384M     -nodefaults -nographic -serial stdio -no-reboot -kernel "$image"     -initrd "$work/initramfs.cpio.gz"     -append 'console=ttyS0 loglevel=7 rdinit=/init panic=-1' >"$work/guest.log" 2>&1; then
    cat "$work/guest.log"
    exit 1
fi
cat "$work/guest.log"
for marker in RESCHEDULE 'HARDIRQ ATTACHED' 'HARDIRQ DETACHED' QUEUED WAKE DEADLINE 'ORIGINAL SOCKET' UNLOAD GUEST; do
    rg -qF "QRTR RETIREMENT $marker PASS" "$work/guest.log"
done

# The original physical failure was a hard IRQ callback invoking BH unlock.
if rg -q '__local_bh_enable_ip|BUG:|WARNING:.*wireless_redox_qrtr_wake' "$work/guest.log"; then
    exit 1
fi
