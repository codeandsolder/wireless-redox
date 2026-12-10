#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Read-only native identity envelope for the shared physical measurement.
set -euo pipefail
umask 077

die() { printf '%s\n' "$*" >&2; exit 1; }

# Only the small observe mode is sent verbatim to Wyse over wired SSH.
# Do not assume the native netdev has a legacy phy80211 symlink.
driver=wireless_mt7925_native
bdf=0000:02:00.0
note_digest() {
    local note=$1 reader=$2 result
    case "$reader" in
        direct) result=$(sha256sum "$note") || return 1 ;;
        privileged) result=$(sudo -n sha256sum "$note") || return 1 ;;
        *) return 1 ;;
    esac
    printf '%s\n' "${result%% *}"
}

# Canonical, stable observation of the original physical owner. Every
# external read and comparison is explicitly checked, including when
# exercised in a conditional by the negative-control tests.
snapshot() {
    local sys=$1 boot=$2 running_release=$3 expected_release=$4 sta=$5
    local expected_note=$6 iw_info=$7 reader=$8
    local pci module bound digest legacy interface
    native_iface_valid "$sta" || die "Invalid station interface"
    [[ $boot =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
        die "Missing boot identity"
    [[ -n $expected_release && $running_release == "$expected_release" ]] ||
        die "Unexpected running kernel release"
    [[ $expected_note =~ ^[0-9a-f]{64}$ ]] || die "Invalid expected module note digest"
    pci=$(realpath -e "$sys/bus/pci/devices/$bdf") || die "PCI device absent"
    [[ $(cat "$pci/vendor") == 0x14c3 && $(cat "$pci/device") == 0x7925 &&
        $(cat "$pci/subsystem_vendor") == 0x103c && $(cat "$pci/subsystem_device") == 0x8c38 ]] ||
        die "Wrong physical PCI/subsystem identity"
    module=$(realpath -e "$sys/module/$driver") || die "Native module absent"
    bound=$(realpath -e "$sys/bus/pci/drivers/$driver") || die "Native PCI driver absent"
    [[ -L $pci/driver && $(realpath -e "$pci/driver") == "$bound" &&
        -L $bound/module && $(realpath -e "$bound/module") == "$module" ]] ||
        die "Physical PCI function not bound to native module"
    # This qualified native-only kernel must not have a second legacy
    # wireless stack/family representing the device.
    for legacy in "$sys/module"/{cfg80211,mac80211,mt76*,mt792*}; do
        [[ ! -e $legacy ]] || die "Unexpected legacy wireless module: ${legacy##*/}"
    done
    digest=$(note_digest "$module/notes/.note.gnu.build-id" "$reader") ||
        die "Live module build-ID note unavailable"
    [[ $digest == "$expected_note" ]] || die "Live module build-ID does not match candidate artifact"

    interface=$(native_interface_snapshot "$sys" "$sta" managed "$iw_info" "$pci") ||
        die "Station physical interface identity rejected"
    printf 'boot_id=%s\nkernel_release=%s\npci=%s\nmodule=%s\nmodule_note_sha256=%s\n' \
        "$boot" "$running_release" "$bdf" "$driver" "$digest"
    printf '%s\n' "$interface"
}

observe() {
    [[ $# == 3 ]] || die "Invalid observation arguments"
    local sta=$1 expected_release=$2 expected_note=$3 peer port local_ip local_port route info
    native_iface_valid "$sta" || die "Invalid station interface"
    [[ $(cat /sys/class/net/eno1/carrier) == 1 ]] || die "Wired carrier unavailable"
    read -r peer port local_ip local_port <<<"${SSH_CONNECTION:-}"
    [[ -n $peer && -n $port && -n $local_ip && -n $local_port ]] || die "Missing SSH management endpoints"
    route=$(ip route get "$peer" from "$local_ip") || die "Management route unavailable"
    awk '
        { for(i=1;i<NF;i++) if($i=="dev") {n++; if($(i+1)!="eno1") bad=1} }
        END {exit !(n==1 && !bad)}
    ' <<<"$route" || die "SSH management route is not wired eno1"
    info=$(sudo -n iw dev "$sta" info) || die "Cannot observe station with iw"
    snapshot /sys "$(cat /proc/sys/kernel/random/boot_id)" "$(uname -r)" \
        "$expected_release" "$sta" "$expected_note" "$info" privileged
}

artifact_identity() {
    local module=$1 out=$2 vermagic release
    [[ $(modinfo -F name "$module") == "$driver" ]] || die "Not the native MT7925 production module"
    vermagic=$(modinfo -F vermagic "$module") || die "Missing module vermagic"
    release=${vermagic%% *}
    [[ $release =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || die "Invalid module release"
    llvm-readelf -h "$module" >"$out/module-elf.txt"
    rg -q 'Machine:.*X86-64' "$out/module-elf.txt" || die "Wrong module architecture"
    llvm-readelf -n "$module" >"$out/module-notes.txt"
    [[ $(rg -c 'Build ID: [0-9a-fA-F]+$' "$out/module-notes.txt") == 1 ]] ||
        die "Candidate has no unique GNU build ID"
    llvm-objcopy --dump-section ".note.gnu.build-id=$out/module-build-id.note" "$module" /dev/null
    [[ -s $out/module-build-id.note ]] || die "Candidate has no GNU build-ID note"
    sha256sum "$module" >"$out/module.sha256"
    printf '%s\n' "$release" >"$out/module-release"
    note_digest "$out/module-build-id.note" direct >"$out/module-note-sha256"
}

self_test() {
    local tmp sys pci bound module net phy note info boot expected release
    tmp=$(mktemp -d)
    self_test_tmp=$tmp
    trap 'rm -rf -- "$self_test_tmp"' EXIT
    sys="$tmp/sys"
    pci="$sys/devices/pci0000:00/$bdf"
    bound="$sys/bus/pci/drivers/$driver"
    module="$sys/module/$driver"
    net="$pci/net/wlan0"
    phy="$pci/ieee80211/phy7"
    note="$module/notes/.note.gnu.build-id"
    mkdir -p "$bound" "$module/notes" "$net" "$phy" "$sys/bus/pci/devices" \
        "$sys/class/net" "$sys/class/ieee80211" "$sys/devices/other"
    ln -s "$pci" "$sys/bus/pci/devices/$bdf"
    ln -s "$bound" "$pci/driver"
    ln -s "$module" "$bound/module"
    ln -s "$net" "$sys/class/net/wlan0"
    ln -s "$phy" "$sys/class/ieee80211/phy7"
    ln -s "$pci" "$net/device"
    ln -s "$pci" "$phy/device"
    printf '0x14c3\n' >"$pci/vendor"
    printf '0x7925\n' >"$pci/device"
    printf '0x103c\n' >"$pci/subsystem_vendor"
    printf '0x8c38\n' >"$pci/subsystem_device"
    printf '23\n' >"$net/ifindex"
    printf '02:12:34:56:78:9a\n' >"$net/address"
    printf '7\n' >"$phy/index"
    printf 'phy7\n' >"$phy/name"
    printf 'original module note' >"$note"
    expected=$(note_digest "$note" direct)
    boot=8b9bfe5f-9f06-4b54-b66c-9b410d5986c1
    release=6.18.64-wireless-redox-wyse
    info=$'Interface wlan0\n\tifindex 23\n\twdev 0x700000001\n\taddr 02:12:34:56:78:9a\n\ttype managed\n\twiphy 7'
    positive() { snapshot "$sys" "$boot" "$release" "$release" wlan0 "$expected" "$info" direct; }
    reject() {
        local label=$1
        if (positive) >"$tmp/rejected" 2>&1; then die "Accepted invalid $label"; fi
    }
    positive >"$tmp/positive"
    rg -Fxq 'ifindex=23' "$tmp/positive"
    rg -Fxq 'wiphy_index=7' "$tmp/positive"
    rg -Fxq "module_note_sha256=$expected" "$tmp/positive"

    printf 'different module' >"$note"
    reject 'module build-ID'
    printf 'original module note' >"$note"
    mv "$note" "$note.missing"
    reject 'missing live module note'
    mv "$note.missing" "$note"
    ln -sfn "$sys/devices/other" "$bound/module"
    reject 'driver module owner'
    ln -sfn "$module" "$bound/module"
    mkdir "$sys/bus/pci/drivers/mt7925e"
    ln -sfn "$sys/bus/pci/drivers/mt7925e" "$pci/driver"
    reject 'stock PCI binding'
    ln -sfn "$bound" "$pci/driver"
    mkdir "$sys/module/mt7925e"
    reject 'legacy stack coexistence'
    rmdir "$sys/module/mt7925e"
    printf '0x0000\n' >"$pci/subsystem_device"
    reject 'PCI subsystem'
    printf '0x8c38\n' >"$pci/subsystem_device"
    ln -sfn "$sys/devices/other" "$net/device"
    reject 'unrelated netdev'
    ln -sfn "$pci" "$net/device"
    printf '24\n' >"$net/ifindex"
    reject 'stale ifindex'
    printf '23\n' >"$net/ifindex"
    printf '02:12:34:56:78:9b\n' >"$net/address"
    reject 'wrong MAC'
    printf '02:12:34:56:78:9a\n' >"$net/address"
    ln -sfn "$sys/devices/other" "$phy/device"
    reject 'unrelated wiphy'
    ln -sfn "$pci" "$phy/device"
    ln -s "$phy" "$sys/class/ieee80211/duplicate"
    reject 'duplicate wiphy index'
    rm "$sys/class/ieee80211/duplicate"
    info+=$'\n\tifindex 23'
    reject 'ambiguous iw identity'
    info=${info%$'\n\tifindex 23'}
    if (snapshot "$sys" "$boot" stock "$release" wlan0 "$expected" "$info" direct) >/dev/null 2>&1; then
        die "Accepted wrong kernel release"
    fi
    positive >"$tmp/again"
    cmp -s "$tmp/positive" "$tmp/again" || die "Stable identity changed"
    boot=9b9bfe5f-9f06-4b54-b66c-9b410d5986c1
    positive >"$tmp/reboot"
    if cmp -s "$tmp/positive" "$tmp/reboot"; then die "Reboot not detected"; fi

    # Measure receipts must name the same incarnation, not just the same
    # interface name or address. Check every direction and repetition.
    local receipt="$tmp/receipt" rep direction phase
    mkdir -p "$receipt/observation"
    printf 'checked\n' >"$receipt/status"
    printf '%s\n' "$info" >"$receipt/observation/sta-info"
    native_measurement_identity "$receipt" check wlan0 managed "$tmp/positive" 0
    printf '%s\n' "${info/0x700000001/0x700000002}" >"$receipt/observation/sta-info"
    if (native_measurement_identity "$receipt" check wlan0 managed "$tmp/positive" 0) >/dev/null 2>&1; then
        die "Accepted check for a replaced WDEV"
    fi
    printf 'measured\n' >"$receipt/status"
    for rep in 1 2; do
        for direction in upload download; do
            for phase in before after; do
                mkdir -p "$receipt/$rep-$direction/$phase"
                printf '%s\n' "$info" >"$receipt/$rep-$direction/$phase/sta-info"
            done
        done
    done
    native_measurement_identity "$receipt" run wlan0 managed "$tmp/positive" 2
    printf '%s\n' "${info/ifindex 23/ifindex 24}" >"$receipt/2-download/after/sta-info"
    if (native_measurement_identity "$receipt" run wlan0 managed "$tmp/positive" 2) >/dev/null 2>&1; then
        die "Accepted a changed station in the final transfer"
    fi
    rm "$receipt/2-download/after/sta-info"
    if (native_measurement_identity "$receipt" run wlan0 managed "$tmp/positive" 2) >/dev/null 2>&1; then
        die "Accepted missing after-observation"
    fi
    printf '%s\n' "$info" >"$receipt/2-download/after/sta-info"
    printf 'incomplete\n' >"$receipt/status"
    if (native_measurement_identity "$receipt" run wlan0 managed "$tmp/positive" 2) >/dev/null 2>&1; then
        die "Accepted incomplete measurement"
    fi

    if [[ $# == 1 ]]; then
        mkdir "$tmp/artifact"
        artifact_identity "$(realpath -e "$1")" "$tmp/artifact"
        cat "$tmp/artifact/module.sha256" "$tmp/artifact/module-release" "$tmp/artifact/module-note-sha256"
    fi
    echo "WYSE NATIVE IDENTITY SELF-TEST PASS"
}

# Remote entry does not source repository-local files.
if [[ ${1:-} == observe ]]; then
    shift
    observe "$@"
    exit
fi
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./native-proof-common.sh
source "$here/native-proof-common.sh"
if [[ ${1:-} == self-test ]]; then
    shift
    [[ $# -le 1 ]] || die "Usage: $0 self-test [MODULE]"
    self_test "$@"
    exit
fi

# shellcheck source=./lib.sh
source "$here/lib.sh"
usage() {
    printf '%s\n' \
        "Usage: $0 check|run OUTPUT_ROOT LEASE_RECEIPT MODULE AP_IF STA_IF BSSID FREQ_MHZ WIDTH_MHZ AKM PAIRWISE GROUP PMF [STA_IP SERVER_IF SERVER_IP SECONDS STREAMS REPEATS PORT]" >&2
    exit 2
}
[[ ( $# == 13 && $1 == check ) || ( $# == 20 && $1 == run ) ]] || usage
mode=$1 root=$2 lease=$3 module=$(realpath -e "$4")
shift 4
sta=$2
[[ -s $lease && -f $lease ]] || die "Exclusive Wave7 and Wyse lease receipt required"
lease=$(realpath -e "$lease")
native_iface_valid "$sta" || die "Invalid station interface"
mkdir -p "$root"
root=$(realpath -e "$root")
out=$(mktemp -d "$root/wyse-native-$mode-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
printf 'Evidence: %s\n' "$out"
printf 'incomplete\n' >"$out/status"
cp "$lease" "$out/lease-receipt.txt"
git -C "$here" rev-parse HEAD >"$out/harness-revision"
sha256sum "$here/wyse-native-proof.sh" "$here/native-proof-common.sh" >"$out/proof-sha256"
artifact_identity "$module" "$out"
expected_release=$(cat "$out/module-release")
expected_note=$(cat "$out/module-note-sha256")
capture() {
    cat "$here/native-proof-common.sh" "$here/wyse-native-proof.sh" |
        wyse observe "$sta" "$expected_release" "$expected_note" >"$1"
}
capture "$out/before"
# Preserve the post-observation even on a measurement failure; never report
# successful acceptance if the measurement or either identity check failed.
rc=0
"$here/measure.sh" "$mode" "$out/measurement" "$lease" "$@" \
    | tee "$out/measurement.log" || rc=$?
capture "$out/after"
cmp -s "$out/before" "$out/after" || die "Native station owner changed during measurement"
((rc==0)) || die "Shared measurement failed: $rc"
expected_status=checked
[[ $mode != run ]] || expected_status=measured
receipt=$(native_find_receipt "$out/measurement" "$mode" "$expected_status")
repeats=0
[[ $mode != run ]] || repeats=${15}
native_measurement_identity "$receipt" "$mode" "$sta" managed "$out/before" "$repeats"
printf '%s\n' "$expected_status" >"$out/status"
printf 'Native MT7925 identity and %s proof passed: %s\n' "$expected_status" "$out"
