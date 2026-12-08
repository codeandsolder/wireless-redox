#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Actual isolated DFS kernel/daemon transport, two module/daemon lifecycles.
# Usage: IMAGE MODULE GEN_INIT_CPIO SCRATCH DAEMON CACHE_WRAPPER CC [args...]
set -eu
image=$(realpath "${1:?kernel image}")
module=$(realpath "${2:?test module}")
gen_cpio=$(realpath "${3:?gen_init_cpio}")
scratch=$(realpath "${4:?scratch directory}")
daemon=$(realpath "${5:?daemon}")
shift 5
: "${1:?managed compiler required}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/dfs-store-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
. "$here/reference/build-fixture.sh"
compile_fixture "$work" "$here/reference/dfs_store_init.c" init "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
(cd "$work"; "$@" -static init.o -o init)
cat > "$work/list" <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
dir /etc 0755 0 0
dir /usr 0755 0 0
dir /usr/lib 0755 0 0
slink /lib64 /usr/lib 0777 0 0
slink /lib /usr/lib 0777 0 0
file /init $work/init 0755 0 0
file /dfs.ko $module 0644 0 0
file /dfs-store $daemon 0755 0 0
LIST
# Dynamically linked host qualification and statically linked target builds
# both use the same actual daemon protocol.
if ldd "$daemon" > "$work/ldd" 2>&1; then
    if rg -q 'not found' "$work/ldd"; then cat "$work/ldd" >&2; exit 1; fi
    awk '/=> \/|^[[:space:]]*\// {for(i=1;i<=NF;i++) if($i~/^\//) print $i}' "$work/ldd" | sort -u |
    while IFS= read -r lib; do
        printf 'file /usr/lib/%s %s 0755 0 0\n' "${lib##*/}" "$(realpath "$lib")"
    done >> "$work/list"
fi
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
rg -qF 'DFS STORE INITIAL MISSING' "$work/console.log"
rg -qF 'DFS STORE RETAINED JOURNAL' "$work/console.log"
test "$(rg -c 'DFS STORE PASS clock=' "$work/console.log")" -eq 2
test "$(rg -c 'DFS STORE EXCLUSIVE JOURNAL PASS' "$work/console.log")" -eq 2
test "$(rg -c 'DFS STORE CONCURRENT RECOVERY PASS' "$work/console.log")" -eq 4
test "$(rg -c 'DFS STORE SERIALIZED RECOVERY PASS' "$work/console.log")" -eq 2
rg -qF 'DFS STORE KERNEL RELOAD PASS' "$work/console.log"
