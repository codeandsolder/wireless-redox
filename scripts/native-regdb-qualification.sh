#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Isolated actual-kernel verification of the released signed v20 fixture.
# Usage: native-regdb-qualification.sh KERNEL_OUTPUT MODULE SCRATCH CACHE_WRAPPER CC
set -eu
output=$(realpath "${1:?prepared signed x86 kernel output}")
module=$(realpath "${2:?wireless_regdb_test.ko}")
scratch=$(realpath "${3:?private build scratch}")
shift 3
: "${1:?managed compiler required}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
fixture="$here/../crates/cfg80211/tests/regdb-fixtures/regulatory-2026.09.03.db"
signature="$fixture.p7s"
image="$output/arch/x86/boot/bzImage"
gen_cpio="$output/usr/gen_init_cpio"
sha="$output/crypto/sha256.ko"
fw="$output/drivers/base/firmware_loader/firmware_class.ko"
for f in "$fixture" "$signature" "$module" "$image" "$gen_cpio" "$sha" "$fw"; do
    test -s "$f"
done
test "$(modinfo -F name "$module")" = wireless_regdb_test
rg -qx 'CONFIG_SYSTEM_DATA_VERIFICATION=y' "$output/.config"
test "$(modinfo -F vermagic "$module")" = "$(modinfo -F vermagic "$fw")"
work=$(mktemp -d "$scratch/native-regdb-vm.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
. "$here/reference/build-fixture.sh"
compile_fixture "$work" "$here/reference/regdb_init.c" init "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
(cd "$work"; "$@" -static init.o -o init)

cp "$fixture" "$work/tampered.db"
# Change only the low EIRP byte of the original PL 2.4 GHz rule.
printf '\321' | dd of="$work/tampered.db" bs=1 seek=903 conv=notrunc status=none
cp "$signature" "$work/tampered.p7s"
truncate -s 100 "$work/tampered.p7s"
# A real detached signature over the exact database from an unrelated
# ephemeral test key. The module must reject this independent signer.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=untrusted-regdb-test \
    -keyout "$work/untrusted.key" -out "$work/untrusted.pem" > "$work/openssl.log" 2>&1
openssl cms -sign -binary -in "$fixture" -signer "$work/untrusted.pem" \
    -inkey "$work/untrusted.key" -md sha256 -outform DER -out "$work/untrusted.p7s" \
    -noattr
rm -- "$work/untrusted.key" "$work/untrusted.pem"

cat > "$work/list" <<LIST
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
nod /dev/null 0666 0 0 c 1 3
dir /lib 0755 0 0
dir /lib/firmware 0755 0 0
file /init $work/init 0755 0 0
file /regdb.ko $module 0644 0 0
file /sha256.ko $sha 0644 0 0
file /firmware_class.ko $fw 0644 0 0
file /lib/firmware/regulatory.db $fixture 0644 0 0
file /lib/firmware/regulatory.db.p7s $signature 0644 0 0
file /lib/firmware/tampered.db $work/tampered.db 0644 0 0
file /lib/firmware/tampered.p7s $work/tampered.p7s 0644 0 0
file /lib/firmware/untrusted.p7s $work/untrusted.p7s 0644 0 0
LIST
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
rg -q '^NATIVE SIGNED REGDB PASS' "$work/console.log"
test "$(rg -c 'verified regulatory.db and exact PL/world projections' "$work/console.log")" = 2
sha256sum "$output/.config" "$output/Module.symvers" "$image" "$module" "$fixture" "$signature"
