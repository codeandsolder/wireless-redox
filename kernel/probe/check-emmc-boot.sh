#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Direct eMMC boot tests built-in storage/root closure. EFI modes test
# the installed loader, initramfs and entry with an isolated root fixture.
# Neither mode uses physical devices, loop mounts or privileged operations.
set -euo pipefail
mode=${1:-}
case "$mode" in
    direct-emmc-ro|direct-emmc-rw)
        [[ $# == 3 ]] || exit 2
        efi=false
        storage=emmc
        ;;
    efi-emmc|efi-sata|efi-virtio)
        [[ $# == 6 ]] || exit 2
        efi=true
        storage=${mode#efi-}
        ;;
    *)
        echo "usage: $0 direct-emmc-ro|direct-emmc-rw KERNEL_IMAGE SCRATCH_ROOT" >&2
        echo "       $0 efi-emmc|efi-sata|efi-virtio KERNEL_IMAGE SCRATCH_ROOT INITRAMFS EFI_LOADER BOOT_ENTRY" >&2
        exit 2
        ;;
esac
image=$(realpath -e -- "$2")
root=$(realpath -e -- "$3")
[[ -s $image && -d $root ]]
if "$efi"; then
    initramfs=$(realpath -e -- "$4")
    loader=$(realpath -e -- "$5")
    entry=$(realpath -e -- "$6")
    [[ -s $initramfs && -s $loader && -s $entry ]]
    options=$(sed -n 's/^options[[:space:]]\+//p' "$entry")
    [[ $options =~ (^|[[:space:]])root=UUID=([0-9a-fA-F-]{36})([[:space:]]|$) ]]
    root_uuid=${BASH_REMATCH[2]}
    linux_path=$(awk '$1=="linux" && NF==2 {print $2}' "$entry")
    initrd_path=$(awk '$1=="initrd" && NF==2 {print $2}' "$entry")
    [[ $linux_path =~ ^/vmlinuz-[a-zA-Z0-9._-]+$ &&
       $initrd_path =~ ^/initramfs-[a-zA-Z0-9._-]+\.img$ ]]
fi
rw=1
if [[ $mode == direct-emmc-ro ]]; then
    rw=0
fi
case "$storage" in
    emmc)
        root_device=mmcblk0p2
        device_args=(-device 'sdhci-pci,id=mmc,sd-spec-version=3'
            -drive 'if=none,id=root-drive,file=disk.raw,format=raw'
            -device 'emmc,drive=root-drive')
        ;;
    sata)
        root_device=sda2
        device_args=(-drive 'if=none,id=root-drive,file=disk.raw,format=raw'
            -device 'ide-hd,drive=root-drive,bus=ide.0,bootindex=1')
        ;;
    virtio)
        root_device=vda2
        device_args=(-drive 'if=none,id=root-drive,file=disk.raw,format=raw'
            -device 'virtio-blk-pci,drive=root-drive,bootindex=1')
        ;;
esac
scratch=$(mktemp -d "$root/emmc-boot.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mkdir -p root/{sbin,proc,sys,dev,etc,usr/lib,run}
printf 'ID=wireless-redox-test\nNAME="Wireless Redox root fixture"\n' > root/usr/lib/os-release
ln -s ../usr/lib/os-release root/etc/os-release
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
    FILE *f;

    if ((mount("proc", "/proc", "proc", 0, NULL) && errno != EBUSY) ||
        (mount("sysfs", "/sys", "sysfs", 0, NULL) && errno != EBUSY) ||
        stat("/", &root) || statfs("/", &fs))
        return 1;
    if (fs.f_type != EXT4_SUPER_MAGIC)
        return 2;

    f = fopen("/sys/class/block/" ROOT_DEVICE "/dev", "r");
    if (!f)
        return 3;
    int read = fscanf(f, "%u:%u", &dev_major, &dev_minor);
    fclose(f);
    if (read != 2 || major(root.st_dev) != dev_major ||
        minor(root.st_dev) != dev_minor)
        return 4;

    if (strcmp(STORAGE, "emmc") == 0) {
        char type[32];
        f = fopen("/sys/class/block/mmcblk0/device/type", "r");
        if (!f)
            return 5;
        char *result = fgets(type, sizeof(type), f);
        fclose(f);
        if (!result || strcmp(type, "MMC\n") != 0)
            return 6;
    }
    if (VERIFY_RW) {
        f = fopen("/write-test", "w");
        if (!f || fputs("verified\n", f) == EOF || fflush(f) ||
            fsync(fileno(f)) || fclose(f))
            return 7;
        char value[32];
        f = fopen("/write-test", "r");
        if (!f)
            return 8;
        char *result = fgets(value, sizeof(value), f);
        fclose(f);
        if (!result || strcmp(value, "verified\n") != 0)
            return 9;
    }
    printf("WYSE ROOT BOOT PASS: root=%u:%u storage=%s rw=%d\n",
           dev_major, dev_minor, STORAGE, VERIFY_RW);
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
/usr/local/libexec/sccache-client cc -std=gnu17 -O2 -Wall -Wextra -Werror -static \
    "-DROOT_DEVICE=\"$root_device\"" "-DSTORAGE=\"$storage\"" "-DVERIFY_RW=$rw" init.c -o root/sbin/init

# GPT with ESP and ext4 partition 2, matching Wyse.
partuuid=4e97797b-503a-423b-a738-129765d22762
esp_mib=16
disk_mib=128
if "$efi"; then
    esp_mib=128
    disk_mib=256
fi
root_start=$((1 + esp_mib))
truncate -s "${disk_mib}M" disk.raw
sfdisk --no-reread disk.raw > partition.log <<GPT
label: gpt
unit: sectors
start=2048, size=$((esp_mib * 2048)), type=U
start=$((root_start * 2048)), size=131072, type=L, uuid=$partuuid
GPT
[[ $(sfdisk --part-uuid disk.raw 2 | tr A-F a-f) == "$partuuid" ]]
truncate -s 64M root.ext4
fs_args=()
if "$efi"; then
    fs_args+=(-U "$root_uuid")
fi
mkfs.ext4 -q -F -b 4096 "${fs_args[@]}" -d root root.ext4
dd if=root.ext4 of=disk.raw bs=1M seek="$root_start" conv=notrunc,sparse status=none
rm root.ext4
sfdisk --verify disk.raw
mount_mode=ro
if (( rw )); then
    mount_mode=rw
fi
boot_args=(-kernel "$image"
    -append "console=ttyS0 loglevel=7 root=PARTUUID=$partuuid rootwait $mount_mode init=/sbin/init panic=-1")
if "$efi"; then
    # Fresh OVMF NVRAM and ESP; no host EFI variable changes. Preserve
    # the installed entry, adding serial diagnostics only in the fixture.
    truncate -s 128M esp.fat
    mkfs.fat -F 32 esp.fat >/dev/null
    mmd -i esp.fat ::/EFI ::/EFI/BOOT ::/loader ::/loader/entries
    mcopy -i esp.fat "$loader" ::/EFI/BOOT/BOOTX64.EFI
    mcopy -i esp.fat "$image" "::$linux_path"
    mcopy -i esp.fat "$initramfs" "::$initrd_path"
    sed '/^options[[:space:]]/s/$/ console=ttyS0 loglevel=7/' "$entry" > candidate.conf
    mcopy -i esp.fat candidate.conf ::/loader/entries/wireless-redox-wyse.conf
    printf 'default wireless-redox-wyse.conf\ntimeout 0\neditor no\n' > loader.conf
    mcopy -i esp.fat loader.conf ::/loader/loader.conf
    dd if=esp.fat of=disk.raw bs=1M seek=1 conv=notrunc,sparse status=none
    rm esp.fat
    cp /usr/share/edk2/x64/OVMF_VARS.4m.fd OVMF_VARS.fd
    boot_args=(-drive 'if=pflash,unit=0,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd'
        -drive 'if=pflash,unit=1,format=raw,file=OVMF_VARS.fd')
fi
if ! timeout 120 qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 2 -m 1024M \
    -nodefaults -nographic -serial stdio -no-reboot "${boot_args[@]}" \
    "${device_args[@]}" \
    > console.log 2>&1; then
    cat console.log >&2
    exit 1
fi
cat console.log
rg -q "WYSE ROOT BOOT PASS: root=[0-9]+:[0-9]+ storage=$storage rw=$rw" console.log
if rg -q 'Kernel panic|BUG:|Oops:|I/O error, dev|Card stuck being busy' console.log; then
    echo "Kernel or storage failure during root boot" >&2
    exit 1
fi
if "$efi"; then
    rg -q 'efi: EFI v' console.log
    rg -q 'initrd-switch-root|Switching root|Switch Root' console.log
    printf 'WYSE INSTALLED EFI INITRAMFS BOOT PASS (%s)\n' "$storage"
fi
