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
  wave7-smoke.sh note-test KBUILD_ELF KBUILD_MODULE SCRATCH
  wave7-smoke.sh artifact-notes KBUILD_ELF FLAT_IMAGE KBUILD_MODULE NEW_RECEIPT
  wave7-smoke.sh measurement-pins PINS_RECEIPT NATIVE_RECEIPT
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
    [[ ! -e $dest && ! -L $dest ]] || die 'receipt already exists'
    receipt=$(realpath -m "$dest")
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

prepare() (
    [[ $# == 6 ]] || usage
    local mode=$1 tree kernel nand ram=$5 work root band release base
    local binary debug dtb ram_dtb owrt source_rev knote mnote module payload
    local kernel_size kernel_hash root_size root_hash nand_hash boot_hash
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
    nand_hash=$(digest "$nand")
    boot_hash=$nand_hash
    kernel_size=$(tar xOf "$nand" sysupgrade-acer_wave7/kernel | wc -c)
    kernel_hash=$(tar xOf "$nand" sysupgrade-acer_wave7/kernel | stream_digest)
    root_size=$(tar xOf "$nand" sysupgrade-acer_wave7/root | wc -c)
    root_hash=$(tar xOf "$nand" sysupgrade-acer_wave7/root | stream_digest)
    if [[ $mode == ram ]]; then
        boot_hash=$(digest "$ram")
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
nand_image_sha256=$nand_hash
boot_image_sha256=$boot_hash
openwrt_revision=$owrt
wireless_revision=$source_rev
EOF
    pin_evidence "$receipt" "$mode" > "$receipt/pins.sha256"
    read_pins "$receipt"
    printf '%s\n' prepared > "$receipt/status"
    printf 'WAVE7 SMOKE ARTIFACT IDENTITY PREPARED: %s\n' "$receipt"
)

# Recompute the fixed evidence set instead of letting an input checksum
# file choose arbitrary paths. Receipts detect accidental changes; they
# are not a replacement for the scheduler's publication attestation.
pin_evidence() (
    local root=$1 mode=$2
    cd "$root" || return 1
    sha256sum pins.txt kernel.note module.note payload.sha256 kernel-notes.txt \
        module-notes.txt inputs.sha256 nand-attestation.log root-policy.log || return 1
    if [[ $mode == ram ]]; then sha256sum ram-attestation.log || return 1; fi
)

read_pins() {
    local root=$1 file="$1/pins.txt" key nand_image boot_image owrt source_rev evidence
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
    nand_image=$(field "$file" nand_image_sha256)
    boot_image=$(field "$file" boot_image_sha256)
    owrt=$(field "$file" openwrt_revision)
    source_rev=$(field "$file" wireless_revision)
    [[ $mode == nand || $mode == ram ]] || die 'invalid mode pin'
    [[ $band == 5g || $band == 6g ]] || die 'invalid RF pin'
    [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'invalid release pin'
    [[ $ksize =~ ^[1-9][0-9]{0,7}$ && $rsize =~ ^[1-9][0-9]{0,7}$ ]] || die 'invalid image lengths'
    ((ksize < 71434240 && rsize <= 29204480)) || die 'image lengths outside board capacity'
    [[ $owrt =~ ^[0-9a-f]{40}$ && $source_rev =~ ^[0-9a-f]{40}$ ]] ||
        die 'invalid source revision pin'
    [[ $mode != nand || $nand_image == "$boot_image" ]] || die 'NAND boot image identity differs'
    for key in "$knote" "$mnote" "$payload" "$khash" "$rhash" "$nand_image" "$boot_image"; do
        hash_value "$key" || die 'invalid artifact digest'
    done
    [[ $(digest "$root/kernel.note") == "$knote" &&
       $(digest "$root/module.note") == "$mnote" &&
       $(digest "$root/payload.sha256") == "$payload" ]] || die 'artifact pin evidence differs'
    check_build_id "$root/kernel-notes.txt" || die 'missing kernel build-ID evidence'
    check_build_id "$root/module-notes.txt" || die 'missing module build-ID evidence'
    evidence=$(pin_evidence "$root" "$mode") || die 'incomplete artifact evidence'
    printf '%s\n' "$evidence" | cmp -s - "$root/pins.sha256" || die 'artifact receipt seal mismatch'
}

# Consume the sealed artifact and completed native boot receipt, rather
# than allowing traffic tests to assert arbitrary note digests or boot IDs.
measurement_pins() (
    local pins=$1 native=$2 status id count file="$2/native.txt"
    [[ $(cat "$pins/status") == prepared ]] || die 'unprepared artifact identity'
    read_pins "$pins"
    cmp -s "$pins/pins.txt" "$native/pins.txt" || die 'native receipt used different artifact pins'
    status=$(cat "$native/status")
    case "$status" in
        native-verified) count=1 ;;
        native-cycle-verified)
            count=2
            [[ $(grep -Fxc NATIVE_PAIRED_RETIREMENT_PASS "$file") == 1 &&
               $(grep -Fxc NATIVE_GROUP_OFFLINE_PASS "$file") == 1 &&
               $(grep -Fxc NATIVE_GROUP_REBIND_PASS "$file") == 1 ]] || die 'incomplete native cycle'
            ;;
        *) die 'completed native boot verification required' ;;
    esac
    id=$(field "$file" boot_id)
    boot_value "$id" || die 'invalid native boot ID'
    [[ $(field "$file" kernel_note_sha256) == "$knote" &&
       $(field "$file" payload_sha256) == "$payload" &&
       $(grep -Fxc NATIVE_INITIAL_RUNNING_PASS "$file") == 1 ]] ||
        die 'native receipt does not attest original artifact'
    awk -F= -v note="$mnote" -v count="$count" '
        $1=="loaded_module_note_sha256" {n++; if (NF!=2 || $2!=note) bad=1}
        END {exit (n!=count || bad)}' "$file" || die 'native receipt does not attest loaded module'
    printf '%s\n' "$id $mode $release $band $knote $mnote $payload $ksize $khash $rsize $rhash"
)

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
    cp "$lease" "$receipt/lease.txt" || die 'cannot record canonical lease'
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
    value=$(field "$receipt/stock.txt" stock_root_bytes) || die 'missing stock root size'
    [[ $value =~ ^[1-9][0-9]{0,7}$ ]] || die 'invalid stock root size'
    (( value >= 96 && value <= 29204480 )) || die 'stock root size outside board capacity'
    [[ $(grep -c '^stock_platform=' "$receipt/stock.txt") == 2 &&
       $(grep -c '^stock_remoteproc=' "$receipt/stock.txt") == 3 ]] ||
        die 'incomplete stock physical identity'
    grep '^stock_' "$receipt/stock.txt" > "$receipt/stock-identity.txt"
}

native_observation() {
    local action=$1 campaign=$2 worker=$3 lease=$4 pins=$5 previous=$6
    [[ $(cat "$pins/status") == prepared ]] || die 'unprepared artifact identity'
    read_pins "$pins"
    local prior id actual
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
    actual=$(field "$receipt/native.txt" boot_id)
    boot_value "$actual" || die 'invalid observed native boot ID'
    if [[ $action == verify ]]; then
        [[ $actual != "$id" ]] || die 'native boot unchanged'
    else
        [[ $actual == "$id" ]] || die 'cycle changed boot'
    fi
    [[ $(field "$receipt/native.txt" kernel_note_sha256) == "$knote" &&
       $(field "$receipt/native.txt" payload_sha256) == "$payload" ]] ||
        die 'observed artifact identity differs'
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

measurement_pin_self_test() (
    local work=$1 pins="$1/pins-fixture" native="$1/native-fixture" note_hash module_hash payload_hash
    local kernel_hash root_hash image_hash id expected
    mkdir "$pins" "$native"
    printf 'fixture kernel note\n' >"$pins/kernel.note"
    printf 'fixture module note\n' >"$pins/module.note"
    printf 'fixture payload manifest\n' >"$pins/payload.sha256"
    printf 'Build ID: %040d\n' 1 >"$pins/kernel-notes.txt"
    printf 'Build ID: %040d\n' 2 >"$pins/module-notes.txt"
    printf 'fixture inputs\n' >"$pins/inputs.sha256"
    printf 'fixture attestation\n' >"$pins/nand-attestation.log"
    printf 'fixture root policy\n' >"$pins/root-policy.log"
    note_hash=$(digest "$pins/kernel.note")
    module_hash=$(digest "$pins/module.note")
    payload_hash=$(digest "$pins/payload.sha256")
    kernel_hash=$(printf 'fixture kernel' | stream_digest)
    root_hash=$(printf 'fixture root' | stream_digest)
    image_hash=$(printf 'fixture image' | stream_digest)
    id=8b9bfe5f-9f06-4b54-b66c-9b410d5986c1
    cat >"$pins/pins.txt" <<EOF
mode=nand
release=6.18.64
band=6g
kernel_note_sha256=$note_hash
module_note_sha256=$module_hash
payload_sha256=$payload_hash
nand_kernel_size=4096
nand_kernel_sha256=$kernel_hash
nand_root_size=8192
nand_root_sha256=$root_hash
nand_image_sha256=$image_hash
boot_image_sha256=$image_hash
openwrt_revision=1111111111111111111111111111111111111111
wireless_revision=2222222222222222222222222222222222222222
EOF
    pin_evidence "$pins" nand >"$pins/pins.sha256"
    printf 'prepared\n' >"$pins/status"
    cp "$pins/pins.txt" "$native/pins.txt"
    printf 'native-verified\n' >"$native/status"
    cat >"$native/native.txt" <<EOF
boot_id=$id
kernel_note_sha256=$note_hash
payload_sha256=$payload_hash
loaded_module_note_sha256=$module_hash
NATIVE_INITIAL_RUNNING_PASS
EOF
    cp "$native/native.txt" "$work/native-positive"
    expected="$id nand 6.18.64 6g $note_hash $module_hash $payload_hash 4096 $kernel_hash 8192 $root_hash"
    [[ $(measurement_pins "$pins" "$native") == "$expected" ]] || die 'valid measurement pins rejected'
    reject_pins() {
        if (measurement_pins "$pins" "$native") >"$work/rejected-pins" 2>&1; then
            die "accepted invalid measurement pins: $1"
        fi
    }
    printf 'incomplete\n' >"$native/status"
    reject_pins 'incomplete native receipt'
    printf 'native-verified\n' >"$native/status"
    sed -i "s/loaded_module_note_sha256=.*/loaded_module_note_sha256=$note_hash/" "$native/native.txt"
    reject_pins 'wrong loaded module'
    cp "$work/native-positive" "$native/native.txt"
    printf 'boot_id=%s\n' "$id" >>"$native/native.txt"
    reject_pins 'duplicate boot ID'
    cp "$work/native-positive" "$native/native.txt"
    sed -i "s/kernel_note_sha256=.*/kernel_note_sha256=$module_hash/" "$native/native.txt"
    reject_pins 'wrong kernel note'
    cp "$work/native-positive" "$native/native.txt"
    sed -i "s/payload_sha256=.*/payload_sha256=$module_hash/" "$native/native.txt"
    reject_pins 'wrong payload'
    cp "$work/native-positive" "$native/native.txt"
    sed -i 's/band=6g/band=5g/' "$native/pins.txt"
    reject_pins 'different pinned artifacts'
    cp "$pins/pins.txt" "$native/pins.txt"
    printf 'tampered\n' >>"$pins/module.note"
    reject_pins 'changed module note file'
    printf 'fixture module note\n' >"$pins/module.note"
    printf 'native-cycle-verified\n' >"$native/status"
    reject_pins 'cycle without paired retirement'
    printf 'NATIVE_PAIRED_RETIREMENT_PASS\nNATIVE_GROUP_OFFLINE_PASS\nNATIVE_GROUP_REBIND_PASS\n' >>"$native/native.txt"
    reject_pins 'cycle without second loaded module identity'
    printf 'loaded_module_note_sha256=%s\n' "$module_hash" >>"$native/native.txt"
    [[ $(measurement_pins "$pins" "$native") == "$expected" ]] || die 'completed cycle rejected'
    printf 'loaded_module_note_sha256=%s\n' "$module_hash" >>"$native/native.txt"
    reject_pins 'ambiguous loaded module identity'
)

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
    # Real binary Linux bridge UAPI records, not a textual bridge mock.
    printf '\000\340\114\150\000\155\002\000\000\000\000\000\001\000\000\000' > "$work/fdb"
    [[ $(bash "$remote" fdb-port 00e04c68006d "$work/fdb") == 258 ]] ||
        die 'lost bridge high port byte'
    printf '\000\340\114\150\000\155\005\001\000\000\000\000\000\000\000\000' >> "$work/fdb"
    [[ $(bash "$remote" fdb-port 00e04c68006d "$work/fdb") == 258 ]] ||
        die 'local FDB entry mistaken for learned peer'
    cat "$work/fdb" "$work/fdb" > "$work/duplicate-fdb"
    [[ $(bash "$remote" fdb-port 00e04c68006d "$work/duplicate-fdb") == 258 ]] ||
        die 'duplicate same-port observation rejected'
    printf '\000\340\114\150\000\155\005\000\000\000\000\000\000\000\000\000' >> "$work/fdb"
    if bash "$remote" fdb-port 00e04c68006d "$work/fdb" >/dev/null; then
        die 'ambiguous learned management port accepted'
    fi
    if bash "$remote" fdb-port 001122334455 "$work/fdb" >/dev/null; then
        die 'absent learned management port accepted'
    fi
    # SquashFS little-endian bytes_used, independent of UBI padding.
    printf 'hsqs' > "$work/squashfs"
    dd if=/dev/zero bs=1 count=36 status=none >> "$work/squashfs"
    printf '\000\000\020\000\000\000\000\000' >> "$work/squashfs"
    [[ $(bash "$remote" squashfs-bytes "$work/squashfs") == 1048576 ]] ||
        die 'wrong SquashFS bytes_used'
    printf '\377\377\377\377\377\377\377\377' |
        dd of="$work/squashfs" bs=1 seek=40 conv=notrunc status=none
    if bash "$remote" squashfs-bytes "$work/squashfs" >/dev/null; then die 'oversized SquashFS accepted'; fi
    printf 'bad!' | dd of="$work/squashfs" bs=1 conv=notrunc status=none
    if bash "$remote" squashfs-bytes "$work/squashfs" >/dev/null; then die 'wrong root magic accepted'; fi

    measurement_pin_self_test "$work"
    printf 'WAVE7 SMOKE HARNESS SELF-TEST PASS\n'
)

note_test() (
    local debug=$1 module=$2 scratch=$3 work expected module_expected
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
    module_expected=$(module_note "$module" "$work")
    hash_value "$module_expected"
    llvm-objcopy -R .note.gnu.build-id "$module" "$work/module-stripped.ko"
    if module_note "$work/module-stripped.ko" "$work" >/dev/null 2>"$work/module-stripped.stderr"; then
        die 'stripped module note accepted'
    fi
    printf 'WAVE7 REAL KBUILD ELF NOTE PRESERVATION PASS %s %s\n' "$expected" "$module_expected"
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
    measurement-pins)
        [[ $# == 3 ]] || usage
        measurement_pins "$2" "$3"
        ;;
    self-test)
        [[ $# -le 2 ]] || usage
        self_test "${2:-${TMPDIR:-/tmp}}"
        ;;
    note-test)
        [[ $# == 4 ]] || usage
        note_test "$2" "$3" "$4"
        ;;
    artifact-notes)
        [[ $# == 5 ]] || usage
        begin_receipt "$5"
        kernel_note "$2" "$3" "$receipt"
        module_note "$4" "$receipt"
        printf '%s\n' notes-extracted >"$receipt/status"
        ;;
    *) usage ;;
esac
