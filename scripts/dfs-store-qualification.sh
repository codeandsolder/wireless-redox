#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Actual isolated DFS kernel/daemon transport across independent persistent boots.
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
dir /persistent 0755 0 0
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
# Two fresh kernel/daemon boots, one real durable filesystem. No host mounts
# or privileges, and all disk artifacts are removed by the scratch trap.
truncate -s 32M "$work/journal.ext4"
mkfs.ext4 -q -F "$work/journal.ext4"
for boot in first second; do
    log="$work/$boot.log"
    if ! timeout 120 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 384M \
        -nodefaults -nographic -serial stdio -no-reboot -kernel "$image" \
        -drive "file=$work/journal.ext4,format=raw,if=virtio,cache=none" \
        -initrd "$work/initramfs.cpio.gz" -append "console=ttyS0 loglevel=7 rdinit=/init panic=-1" \
        > "$log" 2>&1; then
        cat "$log"
        exit 1
    fi
    printf '\n=== DFS persistent boot %s ===\n' "$boot"
    cat "$log"
    test "$(rg -c 'DFS STORE PASS clock=' "$log")" -eq 2
    test "$(rg -c 'DFS STORE EXCLUSIVE JOURNAL PASS' "$log")" -eq 2
    test "$(rg -c 'DFS STORE CONCURRENT RECOVERY PASS' "$log")" -eq 4
    test "$(rg -c 'DFS STORE SERIALIZED RECOVERY PASS' "$log")" -eq 2
    rg -qF 'DFS STORE KERNEL RELOAD PASS' "$log"
    rg -qF 'DFS STORE PERSISTENT BOOT PASS' "$log"
    if test "$boot" = first; then
        test "$(rg -c 'DFS STORE INITIAL MISSING' "$log")" -eq 1
        test "$(rg -c 'DFS STORE RETAINED JOURNAL' "$log")" -eq 1
        test "$(rg -c 'DFS STORE REBOOT FIXTURE COMMITTED' "$log")" -eq 1
        test "$(rg -c 'DFS STORE REBOOT HISTORY RETAINED' "$log")" -eq 1
    else
        ! rg -qF 'DFS STORE INITIAL MISSING' "$log"
        ! rg -qF 'DFS STORE REBOOT FIXTURE COMMITTED' "$log"
        test "$(rg -c 'DFS STORE RETAINED JOURNAL' "$log")" -eq 2
        test "$(rg -c 'DFS STORE REBOOT HISTORY RETAINED' "$log")" -eq 2
    fi
done
printf 'DFS STORE INDEPENDENT BOOTS PASS\n'
