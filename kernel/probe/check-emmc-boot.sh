#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Boot the exact candidate from a GPT-partitioned, emulated eMMC.
# No initramfs, physical devices, loop mounts or privileged host operations.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 KERNEL_IMAGE SCRATCH_ROOT" >&2; exit 2; }
image=$(realpath -e -- "$1")
root=$(realpath -e -- "$2")
[[ -s $image && -d $root ]]
scratch=$(mktemp -d "$root/emmc-boot.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mkdir -p root/{sbin,proc,sys,dev}
cat > init.c <<'C'
#include <errno.h>
#include <linux/magic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <unistd.h>

static int check(void)
{
    struct stat root;
    struct statfs fs;
    unsigned int dev_major, dev_minor;
    char type[32];
    FILE *f;

    if (mount("proc", "/proc", "proc", 0, NULL) ||
        mount("sysfs", "/sys", "sysfs", 0, NULL) ||
        stat("/", &root) || statfs("/", &fs))
        return 1;
    if (fs.f_type != EXT4_SUPER_MAGIC)
        return 2;

    f = fopen("/sys/class/block/mmcblk0p2/dev", "r");
    if (!f)
        return 3;
    int read = fscanf(f, "%u:%u", &dev_major, &dev_minor);
    fclose(f);
    if (read != 2 || major(root.st_dev) != dev_major ||
        minor(root.st_dev) != dev_minor)
        return 4;

    f = fopen("/sys/class/block/mmcblk0/device/type", "r");
    if (!f)
        return 5;
    char *result = fgets(type, sizeof(type), f);
    fclose(f);
    if (!result || strcmp(type, "MMC\n") != 0)
        return 6;

    printf("WYSE EMMC EXT4 BOOT PASS: root=%u:%u type=MMC\n",
           dev_major, dev_minor);
    fflush(stdout);
    return 0;
}

int main(void)
{
    int result = check();
    if (result) {
        fprintf(stderr, "eMMC root verification failed: %d (%s)\n",
                result, strerror(errno));
        fflush(stderr);
    }
    sync();
    if (reboot(RB_POWER_OFF) != 0)
        perror("poweroff");
    return result ? result : 1;
}
C
/usr/local/libexec/sccache-client cc -std=gnu17 -O2 -Wall -Wextra -Werror -static init.c -o root/sbin/init

# Layout matches the physical boot topology: GPT, ESP first, ext4 root
# second. Only the root partition is populated; the kernel is passed by
# QEMU, so this is not a test of the physical firmware or systemd-boot.
partuuid=4e97797b-503a-423b-a738-129765d22762
truncate -s 128M disk.raw
sfdisk --no-reread disk.raw > partition.log <<GPT
label: gpt
unit: sectors
start=2048, size=32768, type=U
start=34816, size=131072, type=L, uuid=$partuuid
GPT
[[ $(sfdisk --part-uuid disk.raw 2 | tr A-F a-f) == "$partuuid" ]]
truncate -s 64M root.ext4
mkfs.ext4 -q -F -b 4096 -d root root.ext4
dd if=root.ext4 of=disk.raw bs=1M seek=17 conv=notrunc,sparse status=none
rm root.ext4
sfdisk --verify disk.raw
if ! timeout 120 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 512M \
    -nodefaults -nographic -serial stdio -no-reboot -kernel "$image" \
    -device sdhci-pci,id=mmc,sd-spec-version=3 \
    -drive if=none,id=emmc-drive,file=disk.raw,format=raw \
    -device emmc,drive=emmc-drive \
    -append "console=ttyS0 loglevel=7 root=PARTUUID=$partuuid rootwait ro init=/sbin/init panic=-1" \
    > console.log 2>&1; then
    cat console.log >&2
    exit 1
fi
cat console.log
rg -q 'WYSE EMMC EXT4 BOOT PASS: root=[0-9]+:[0-9]+ type=MMC' console.log
if rg -q 'Kernel panic|BUG:|Oops:' console.log; then
    echo "Kernel failure during eMMC root boot" >&2
    exit 1
fi
