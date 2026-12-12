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
vm_pid=
cleanup() {
    if test -n "$vm_pid"; then
        kill -KILL "$vm_pid" 2>/dev/null || :
        wait "$vm_pid" 2>/dev/null || :
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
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
run_guest() {
    exec qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 384M \
        -nodefaults -nographic -serial stdio -no-reboot -kernel "$image" \
        -drive "file=$work/journal.ext4,format=raw,if=virtio,cache=none" \
        -initrd "$work/initramfs.cpio.gz" -append "console=ttyS0 loglevel=7 rdinit=/init panic=-1 -- $1"
}
clean_boot() {
    log=$1
    (run_guest "$2") > "$log" 2>&1 &
    vm_pid=$!
    elapsed=0
    while kill -0 "$vm_pid" 2>/dev/null; do
        if test "$elapsed" -ge 1200; then cat "$log"; exit 1; fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done
    if ! wait "$vm_pid"; then cat "$log"; exit 1; fi
    vm_pid=
}
verify_deferred() {
    for marker in NON-DFS\ ADMISSION MISSING\ RETAINED RECOVERY; do
        test "$(rg -c "DFS STORE DEFERRED $marker PASS" "$1")" -eq "$2"
    done
    test "$(rg -c 'DFS STORE WAVE7 PHYSICAL SWITCH PASS' "$1")" -eq "$2"
    test "$(rg -c 'DFS STORE WAVE7 PERSISTENT PREBOOT PASS' "$1")" -eq "$2"
    test "$(rg -c 'DFS STORE WAVE7 RF TRANSFER PASS' "$1")" -eq "$2"
    test "$(rg -c 'DFS STORE WAVE7 LATE JOURNAL MISSING PASS' "$1")" -eq "$2"
    test "$(rg -c 'DFS STORE WAVE7 LATE JOURNAL RECOVERY PASS' "$1")" -eq "$2"
}

for boot in first second; do
    log="$work/$boot.log"
    clean_boot "$log" clean
    printf '\n=== DFS persistent boot %s ===\n' "$boot"
    cat "$log"
    verify_deferred "$log" 2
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
        if rg -qF 'DFS STORE INITIAL MISSING' "$log"; then exit 1; fi
        if rg -qF 'DFS STORE REBOOT FIXTURE COMMITTED' "$log"; then exit 1; fi
        test "$(rg -c 'DFS STORE RETAINED JOURNAL' "$log")" -eq 2
        test "$(rg -c 'DFS STORE REBOOT HISTORY RETAINED' "$log")" -eq 2
    fi
done
printf 'DFS STORE INDEPENDENT BOOTS PASS\n'

# Make an abrupt power cut only after the actual durable exposure ACK and
# modeled unsaved radar report. The guest is intentionally left mounted.
log="$work/crash.log"
(run_guest crash) > "$log" 2>&1 &
vm_pid=$!
elapsed=0
until rg -qF 'DFS STORE POWER CUT READY' "$log"; do
    if ! kill -0 "$vm_pid" 2>/dev/null || test "$elapsed" -ge 1200; then
        cat "$log"
        exit 1
    fi
    sleep 0.1
    elapsed=$((elapsed + 1))
done
kill -KILL "$vm_pid"
if wait "$vm_pid" 2>/dev/null; then
    echo "VM did not terminate abruptly" >&2
    exit 1
fi
vm_pid=
cat "$log"
verify_deferred "$log" 1
rg -qF 'DFS STORE CRASH EXPOSURE COMMITTED RADAR NOT SAVED' "$log"
if rg -qF 'DFS STORE PERSISTENT BOOT PASS' "$log"; then exit 1; fi

log="$work/recover.log"
clean_boot "$log" verify-crash
cat "$log"
verify_deferred "$log" 2
test "$(rg -c 'DFS STORE CRASH HISTORY RETAINED' "$log")" -eq 2
test "$(rg -c 'DFS STORE REBOOT HISTORY RETAINED' "$log")" -eq 2
test "$(rg -c 'DFS STORE PASS clock=None' "$log")" -eq 2
rg -qF 'DFS STORE PERSISTENT BOOT PASS' "$log"
if rg -qF 'DFS STORE CRASH EXPOSURE COMMITTED RADAR NOT SAVED' "$log"; then exit 1; fi
printf 'DFS STORE ABRUPT POWER LOSS PASS\n'

# Real Linux adjtimex evidence across a controlled 600 s offline interval.
# All time changes are confined to the guest, and the original no-clock
# fixture remains independently checked by the ordinary module open.
for mode in clock-seed clock-verify; do
    log="$work/$mode.log"
    clean_boot "$log" "$mode"
    cat "$log"
    verify_deferred "$log" 2
    test "$(rg -c 'DFS CLOCK UNSYNCHRONIZED REJECTED' "$log")" -eq 1
    test "$(rg -c 'DFS CLOCK GUEST PASS' "$log")" -eq 1
    test "$(rg -c 'DFS STORE PASS clock=None' "$log")" -eq 2
    rg -qF 'DFS STORE PERSISTENT BOOT PASS' "$log"
    if test "$mode" = clock-seed; then
        rg -qF 'DFS CLOCK QUALIFIED CHECKPOINT PASS' "$log"
    else
        rg -qF 'DFS CLOCK DELAYED SYNCHRONIZATION PASS' "$log"
        rg -qF 'DFS CLOCK QUALIFIED RECOVERY PASS' "$log"
        rg -qF 'DFS CLOCK BACKWARD STEP PASS' "$log"
    fi
done
printf 'DFS STORE QUALIFIED CLOCK PASS\n'
