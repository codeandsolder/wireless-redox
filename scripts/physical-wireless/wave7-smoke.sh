#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Artifact-bound Wave7 smoke observations. Physical commands run only
# through the campaign's hardware-run, never directly from prepare/tests.
set -euo pipefail
umask 077
export LC_ALL=C
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=scripts/physical-wireless/lib.sh
source "$here/lib.sh"
remote="$here/wave7-smoke-remote.sh"
driver=wireless_ath12k_native

usage() {
    cat >&2 <<'EOF'
usage:
  wave7-smoke.sh prepare nand|ram OPENWRT KERNEL NAND_IMAGE RAM_FIT_OR_none NEW_RECEIPT
  wave7-smoke.sh stock-snapshot CAMPAIGN WORKER LEASE NEW_RECEIPT
  wave7-smoke.sh verify-native CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT NEW_RECEIPT
  wave7-smoke.sh cycle CAMPAIGN WORKER LEASE PINS_RECEIPT NATIVE_RECEIPT NEW_RECEIPT
  wave7-smoke.sh verify-restored CAMPAIGN WORKER LEASE STOCK_RECEIPT NEW_RECEIPT
  wave7-smoke.sh self-test [SCRATCH]
  wave7-smoke.sh kernel-note-test KBUILD_ELF SCRATCH
EOF
    exit 2
}

digest() { local value; value=$(sha256sum "$1") || return 1; printf '%s\n' "${value%% *}"; }
stream_digest() { local value; value=$(sha256sum) || return 1; printf '%s\n' "${value%% *}"; }
hash_value() { [[ $1 =~ ^[0-9a-f]{64}$ && $1 != "$(printf '%064d' 0)" ]]; }
boot_value() { [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }

field() {
    local file=$1 key=$2
    awk -v key="$key=" '
        index($0,key)==1 {n++; value=substr($0,length(key)+1)}
        END {if(n!=1 || value=="") exit 1; print value}
    ' "$file"
}

begin_receipt() {
    local dest=$1
    receipt=$(realpath -m "$dest")
    [[ ! -e $receipt && ! -L $receipt ]] || die 'receipt already exists'
    mkdir -- "$receipt"
    printf '%s\n' incomplete > "$receipt/status"
}

# OpenWrt's ordinary flat image transformation historically removed
# allocatable .notes, producing a zero-filled runtime note. Reproduce
# the actual binary from the linked ELF, preserving .notes, and require
# the real kernel's GNU build-ID. This binds the ELF to the FIT payload,
# rather than accepting a note copied from an unrelated kernel.
kernel_note() (
    local debug=$1 binary=$2 work=$3
    llvm-readelf -n "$debug" > "$work/kernel-notes.txt"
    check_build_id "$work/kernel-notes.txt" || die 'kernel GNU build ID absent'
    llvm-objcopy -O binary -R .reginfo -R .note -R .comment -R .mdebug \
        -R .note.gnu.build-id -S "$debug" "$work/reproduced-kernel"
    cmp -s "$work/reproduced-kernel" "$binary" ||
        die 'kernel binary differs from linked ELF with allocated notes retained'
    llvm-objcopy --dump-section ".notes=$work/kernel.note" "$debug" "$work/kernel-copy.elf"
    rm -f -- "$work/kernel-copy.elf" "$work/reproduced-kernel"
    [[ -s $work/kernel.note ]] || die 'kernel note section absent'
    # Verify the exact live sysfs notes span and its position in the flat
    # Image, including any alignment bytes, not just the printed ID.
    llvm-nm -n "$debug" > "$work/kernel-symbols.txt"
    symbol() {
        awk -v name="$1" '$3==name {n++; value=$1}
            END {if(n!=1 || value !~ /^[0-9a-f]+$/) exit 1; print value}' "$work/kernel-symbols.txt"
    }
    local text first last offset count
    text=$(symbol _text) || die 'kernel text symbol missing'
    first=$(symbol __start_notes) || die 'kernel notes start missing'
    last=$(symbol __stop_notes) || die 'kernel notes end missing'
    offset=$((16#$first - 16#$text))
    count=$((16#$last - 16#$first))
    ((offset >= 0 && count > 0 && offset + count <= $(stat -c %s "$binary"))) ||
        die 'kernel note span outside flat image'
    [[ $count == "$(stat -c %s "$work/kernel.note")" ]] || die 'kernel note span mismatch'
    dd if="$binary" iflag=skip_bytes,count_bytes skip="$offset" count="$count" status=none |
        cmp -s - "$work/kernel.note" || die 'allocated kernel note absent from boot bytes'
    digest "$work/kernel.note"
)

check_build_id() {
    awk '
        /Build ID:/ {
            n++; id=$NF
            if (length(id)!=40 || id !~ /^[0-9a-f]+$/ || id ~ /^0+$/) bad=1
        }
        END {exit (n!=1 || bad)}' "$1"
}

module_note() (
    local module=$1 work=$2
    llvm-readelf -n "$module" > "$work/module-notes.txt"
    check_build_id "$work/module-notes.txt" || die 'production module GNU build ID absent'
    llvm-objcopy --dump-section ".note.gnu.build-id=$work/module.note" "$module" "$work/module-copy.elf"
    rm -f -- "$work/module-copy.elf"
    [[ -s $work/module.note ]] || die 'production module note section absent'
    digest "$work/module.note"
)

# Only read immutable published sources. The actual #272 package gate
# must already have qualified these exact artifacts; this is the
# additional boot-identity binding, not a second package resolver.
published_tree() {
    local tree=$1 revision
    revision=$(git -C "$tree" rev-parse HEAD)
    [[ -z $(git -C "$tree" status --porcelain --untracked-files=all) ]] ||
        die 'OpenWrt source tree is not clean'
    git -C "$tree" merge-base --is-ancestor "$revision" origin/main ||
        die 'OpenWrt production source not published'
    printf '%s\n' "$revision"
}

prepare() {
    [[ $# == 6 ]] || usage
    local mode=$1 tree kernel nand ram=$5 work root band release base
    local binary debug dtb ram_dtb owrt source_rev knote mnote module payload
    local kernel_size kernel_hash root_size root_hash
    [[ $mode == nand || $mode == ram ]] || usage
    tree=$(realpath -e "$2")
    kernel=$(realpath -e "$3")
    nand=$(realpath -e "$4")
    if [[ $mode == ram ]]; then ram=$(realpath -e "$ram"); else [[ $ram == none ]] || usage; fi
    begin_receipt "$6"
    work=$(mktemp -d "$receipt/work.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    owrt=$(published_tree "$tree")
    source_rev=$(sed -n 's/^WIRELESS_REDOX_SOURCE_VERSION:=//p' "$tree/package/kernel/wireless-redox/source.mk")
    [[ $source_rev =~ ^[0-9a-f]{40}$ ]] || die 'invalid wireless source pin'
    git -C "$here" merge-base --is-ancestor "$source_rev" origin/main ||
        die 'wireless-redox production source not published'
    release=$(cat "$kernel/include/config/kernel.release")
    [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'invalid kernel release'
    band=$("$tree/scripts/wave7/stage-firmware.sh" selected-band "$tree/.config")
    [[ $band == 5g || $band == 6g ]] || die 'unknown native RF profile'
    base=$(dirname "$kernel")
    binary="$base/vmlinux"
    debug="$base/vmlinux.debug"
    dtb="$base/image-ipq5332-acer-wave7-native-$band.dtb"
    ram_dtb="$base/image-ipq5332-acer-wave7-native-$band-initramfs.dtb"
    sha256sum "$nand" "$binary" "$debug" "$dtb" "$tree/.config" > "$receipt/inputs.sha256"
    "$tree/scripts/wave7/host/extract-wave7-sysupgrade.sh" "$nand" \
        "$tree/staging_dir/host/bin" "$binary" "$dtb" "$work/nand" > "$receipt/nand-attestation.log"
    root="$work/nand/root"
    "$tree/scripts/wave7/verify-native-radio-image.sh" "$root" > "$receipt/root-policy.log"
    # This is the actual SquashFS and static kernel FIT payload in the
    # attested sysupgrade archive, not a re-packed staging directory.
    kernel_size=$(tar xOf "$nand" sysupgrade-acer_wave7/kernel | wc -c)
    kernel_hash=$(tar xOf "$nand" sysupgrade-acer_wave7/kernel | stream_digest)
    root_size=$(tar xOf "$nand" sysupgrade-acer_wave7/root | wc -c)
    root_hash=$(tar xOf "$nand" sysupgrade-acer_wave7/root | stream_digest)
    if [[ $mode == ram ]]; then
        binary="$base/vmlinux-initramfs"
        debug="$base/vmlinux-initramfs.debug"
        sha256sum "$ram" "$binary" "$debug" "$ram_dtb" >> "$receipt/inputs.sha256"
        "$tree/scripts/wave7/host/verify-wave7-ram-fit.sh" "$ram" "$binary" "$debug" \
            "$ram_dtb" "$root" "$work" > "$receipt/ram-attestation.log"
    fi
    knote=$(kernel_note "$debug" "$binary" "$work")
    module="$root/lib/modules/$release/$driver.ko"
    [[ $(modinfo -F name "$module") == "$driver" ]] || die 'wrong production module'
    mnote=$(module_note "$module" "$work")
    bash "$remote" payload "$root" "$release" > "$receipt/payload.sha256"
    payload=$(digest "$receipt/payload.sha256")
    cp "$work/kernel.note" "$work/module.note" "$receipt/"
    cp "$work/kernel-notes.txt" "$work/module-notes.txt" "$receipt/"
    sha256sum -c --status "$receipt/inputs.sha256"
    [[ $(published_tree "$tree") == "$owrt" ]] || die 'OpenWrt source changed during attestation'
    cat > "$receipt/pins.txt" <<EOF
mode=$mode
release=$release
band=$band
kernel_note_sha256=$knote
module_note_sha256=$mnote
payload_sha256=$payload
nand_kernel_size=$kernel_size
nand_kernel_sha256=$kernel_hash
nand_root_size=$root_size
nand_root_sha256=$root_hash
openwrt_revision=$owrt
wireless_revision=$source_rev
EOF
    read_pins "$receipt"
    printf '%s\n' prepared > "$receipt/status"
    printf 'WAVE7 SMOKE ARTIFACT IDENTITY PREPARED: %s\n' "$receipt"
}

read_pins() {
    local root=$1 file="$1/pins.txt" key
    [[ -f $file && ! -L $file ]] || die 'missing artifact pins'
    mode=$(field "$file" mode)
    release=$(field "$file" release)
    band=$(field "$file" band)
    knote=$(field "$file" kernel_note_sha256)
    mnote=$(field "$file" module_note_sha256)
    payload=$(field "$file" payload_sha256)
    ksize=$(field "$file" nand_kernel_size)
    khash=$(field "$file" nand_kernel_sha256)
    rsize=$(field "$file" nand_root_size)
    rhash=$(field "$file" nand_root_sha256)
    [[ $mode == nand || $mode == ram ]] || die 'invalid mode pin'
    [[ $band == 5g || $band == 6g ]] || die 'invalid RF pin'
    [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'invalid release pin'
    [[ $ksize =~ ^[1-9][0-9]{0,7}$ && $rsize =~ ^[1-9][0-9]{0,7}$ ]] || die 'invalid image lengths'
    ((ksize < 71434240 && rsize <= 29204480)) || die 'image lengths outside board capacity'
    for key in "$knote" "$mnote" "$payload" "$khash" "$rhash"; do
        hash_value "$key" || die 'invalid artifact digest'
    done
    [[ $(digest "$root/kernel.note") == "$knote" &&
       $(digest "$root/module.note") == "$mnote" &&
       $(digest "$root/payload.sha256") == "$payload" ]] || die 'artifact pin evidence differs'
    check_build_id "$root/kernel-notes.txt" || die 'missing kernel build-ID evidence'
    check_build_id "$root/module-notes.txt" || die 'missing module build-ID evidence'
}

lease_remote() {
    local campaign=$1 worker=$2 lease=$3 action=$4
    shift 4
    [[ -x $campaign && -f $lease && ! -L $lease ]] || die 'campaign and canonical lease required'
    [[ $(field "$lease" owner) == "$worker" ]] || die 'lease owner mismatch'
    local devices
    devices=$(field "$lease" devices)
    [[ ,$devices, == *,Wave7,* ]] || die 'lease does not reserve Wave7'
    if [[ $action == verify || $action == cycle ]]; then
        [[ $(field "$lease" issue) == 362 ]] || die 'native physical smoke requires the #362 claim'
    fi
    if [[ $action == cycle ]]; then
        local expires
        expires=$(date -d "$(field "$lease" expiry)" +%s)
        ((expires - $(date +%s) >= 300)) || die 'renew Wave7 lease before group lifecycle test'
    fi
    safe_args "$action" "$@"
    cp "$lease" "$receipt/lease.txt"
    "$campaign" hardware-run "$worker" "$lease" ssh -o BatchMode=yes -o ConnectTimeout=5 \
        wave7-openwrt "sh -s -- $action $*" < "$remote"
}

stock_observation() {
    local campaign=$1 worker=$2 lease=$3
    lease_remote "$campaign" "$worker" "$lease" stock > "$receipt/stock.txt" 2>"$receipt/stock.stderr"
    grep -Fxq STOCK_SNAPSHOT_PASS "$receipt/stock.txt" || die 'stock snapshot incomplete'
    local id
    id=$(field "$receipt/stock.txt" boot_id)
    boot_value "$id" || die 'invalid stock boot ID'
    # Require the original snapshot's complete immutable and live
    # identities rather than accepting an empty or malformed comparison.
    local key value
    for key in stock_kernel_slot_sha256 stock_root_sha256 stock_rom_release_sha256 \
        stock_wireless_config_sha256 stock_modules_sha256 stock_firmware_sha256; do
        value=$(field "$receipt/stock.txt" "$key") || die "missing $key"
        hash_value "$value" || die "invalid $key"
    done
    [[ $(grep -c '^stock_platform=' "$receipt/stock.txt") == 2 &&
       $(grep -c '^stock_remoteproc=' "$receipt/stock.txt") == 3 ]] ||
        die 'incomplete stock physical identity'
    grep '^stock_' "$receipt/stock.txt" > "$receipt/stock-identity.txt"
}

native_observation() {
    local action=$1 campaign=$2 worker=$3 lease=$4 pins=$5 previous=$6
    [[ $(cat "$pins/status") == prepared ]] || die 'unprepared artifact identity'
    read_pins "$pins"
    local prior id
    if [[ $action == verify ]]; then
        [[ $(cat "$previous/status") == stock-snapshot ]] || die 'original stock snapshot required'
        prior="$previous/stock.txt"
    else
        [[ $(cat "$previous/status") == native-verified ]] || die 'initial native verification required'
        prior="$previous/native.txt"
        cmp -s "$pins/pins.txt" "$previous/pins.txt" || die 'previous boot used different pins'
    fi
    id=$(field "$prior" boot_id)
    boot_value "$id" || die 'invalid prior boot ID'
    cp "$pins/pins.txt" "$receipt/pins.txt"
    if ! lease_remote "$campaign" "$worker" "$lease" "$action" "$id" "$mode" "$release" "$band" \
        "$knote" "$mnote" "$payload" "$ksize" "$khash" "$rsize" "$rhash" \
        > "$receipt/native.txt" 2>"$receipt/native.stderr"; then
        die "native observation failed; preserve state and recover using the qualified path: $receipt"
    fi
    grep -Fxq NATIVE_INITIAL_RUNNING_PASS "$receipt/native.txt" || die 'missing initial native readiness'
    if [[ $action == cycle ]]; then
        grep -Fxq NATIVE_PAIRED_RETIREMENT_PASS "$receipt/native.txt" || die 'missing paired retirement receipt'
        grep -Fxq NATIVE_GROUP_OFFLINE_PASS "$receipt/native.txt" || die 'missing group retirement receipt'
        grep -Fxq NATIVE_GROUP_REBIND_PASS "$receipt/native.txt" || die 'missing group rebind receipt'
        printf '%s\n' native-cycle-verified > "$receipt/status"
    else
        printf '%s\n' native-verified > "$receipt/status"
    fi
    printf 'WAVE7 NATIVE SMOKE %s PASS: %s\n' "$action" "$receipt"
}

self_test() (
    local scratch=$1 work root path
    work=$(mktemp -d "$scratch/wave7-smoke-test.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    root="$work/root"
    mkdir -p "$root"
    for path in etc/openwrt_release etc/openwrt_version \
        etc/wave7/native-radio-policy etc/wave7/native-radio-firmware-5g.sha256 \
        etc/wave7/native-radio-firmware-6g.sha256 lib/functions/wave7-native-radio.sh \
        lib/preinit/05_wave7_firstboot_watchdog lib/preinit/81_wave7_native_payload \
        etc/init.d/wave7-firstboot-failsafe lib/firmware/regulatory.db \
        lib/firmware/regulatory.db.p7s lib/modules/6.18.64/driver.ko \
        lib/modules/6.18.64/sub/transport.ko; do
        mkdir -p "$root/$(dirname "$path")"
        printf '%s\n' "$path" > "$root/$path"
    done
    bash "$remote" payload "$root" 6.18.64 > "$work/expected"
    cp -a "$root" "$work/copy"
    bash "$remote" payload "$work/copy" 6.18.64 | cmp - "$work/expected"
    printf '%s\n' modified >> "$work/copy/lib/modules/6.18.64/sub/transport.ko"
    bash "$remote" payload "$work/copy" 6.18.64 > "$work/modified"
    ! cmp -s "$work/modified" "$work/expected" || die 'changed module accepted'
    cp "$root/lib/modules/6.18.64/sub/transport.ko" "$work/copy/lib/modules/6.18.64/sub/transport.ko"
    cp "$root/lib/modules/6.18.64/driver.ko" "$work/copy/lib/modules/6.18.64/extra.ko"
    bash "$remote" payload "$work/copy" 6.18.64 > "$work/modified"
    ! cmp -s "$work/modified" "$work/expected" || die 'additional module accepted'
    rm "$work/copy/lib/modules/6.18.64/extra.ko"
    rm "$work/copy/lib/modules/6.18.64/driver.ko"
    ln -s "$root/lib/modules/6.18.64/driver.ko" "$work/copy/lib/modules/6.18.64/driver.ko"
    if bash "$remote" payload "$work/copy" 6.18.64 >/dev/null; then die 'symlinked module accepted'; fi
    rm "$work/copy/lib/modules/6.18.64/driver.ko"
    cp "$root/lib/modules/6.18.64/driver.ko" "$work/copy/lib/modules/6.18.64/driver.ko"
    rm "$work/copy/lib/firmware/regulatory.db.p7s"
    if bash "$remote" payload "$work/copy" 6.18.64 >/dev/null; then die 'missing signature accepted'; fi
    printf 'boot_id=old\nboot_id=new\n' > "$work/duplicate"
    if field "$work/duplicate" boot_id >/dev/null; then die 'ambiguous boot receipt accepted'; fi
    printf 'Build ID: %040d\n' 0 > "$work/zero-note"
    if check_build_id "$work/zero-note"; then die 'zero build ID accepted'; fi
    printf 'WAVE7 SMOKE HARNESS SELF-TEST PASS\n'
)

kernel_note_test() (
    local debug=$1 scratch=$2 work expected
    work=$(mktemp -d "$scratch/wave7-note-test.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    llvm-objcopy -O binary -R .reginfo -R .note -R .comment -R .mdebug \
        -R .note.gnu.build-id -S "$debug" "$work/preserved"
    expected=$(kernel_note "$debug" "$work/preserved" "$work")
    hash_value "$expected"
    llvm-objcopy -O binary -R .reginfo -R .notes -R .note -R .comment -R .mdebug \
        -R .note.gnu.build-id -S "$debug" "$work/stripped"
    if kernel_note "$debug" "$work/stripped" "$work" >/dev/null 2>"$work/stripped.stderr"; then
        die 'legacy zero-filled kernel note accepted'
    fi
    printf 'WAVE7 REAL KBUILD ELF NOTE PRESERVATION PASS %s\n' "$expected"
)

case "${1:-}" in
    prepare) shift; prepare "$@" ;;
    stock-snapshot)
        [[ $# == 5 ]] || usage
        begin_receipt "$5"
        stock_observation "$2" "$3" "$4"
        printf '%s\n' stock-snapshot > "$receipt/status"
        printf 'WAVE7 STOCK SNAPSHOT PASS: %s\n' "$receipt"
        ;;
    verify-restored)
        [[ $# == 6 ]] || usage
        [[ $(cat "$5/status") == stock-snapshot ]] || die 'original stock snapshot required'
        begin_receipt "$6"
        stock_observation "$2" "$3" "$4"
        [[ $(field "$5/stock.txt" boot_id) != "$(field "$receipt/stock.txt" boot_id)" ]] ||
            die 'stock boot did not change'
        cmp -s "$5/stock-identity.txt" "$receipt/stock-identity.txt" || die 'restored stock identity differs'
        printf '%s\n' stock-restored > "$receipt/status"
        printf 'WAVE7 EXACT STOCK RESTORATION PASS: %s\n' "$receipt"
        ;;
    verify-native|cycle)
        [[ $# == 7 ]] || usage
        begin_receipt "$7"
        action=verify
        [[ $1 == cycle ]] && action=cycle
        native_observation "$action" "$2" "$3" "$4" "$5" "$6"
        ;;
    self-test)
        [[ $# -le 2 ]] || usage
        self_test "${2:-${TMPDIR:-/tmp}}"
        ;;
    kernel-note-test)
        [[ $# == 3 ]] || usage
        kernel_note_test "$2" "$3"
        ;;
    *) usage ;;
esac
