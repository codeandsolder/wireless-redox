#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exact Wave7 native AP identity envelope for the shared physical measurement.
# Invoke through one campaign hardware-run holding Wave7 and Wyse together.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./lib.sh
source "$here/lib.sh"
# shellcheck source=./native-proof-common.sh
source "$here/native-proof-common.sh"

usage() {
    cat >&2 <<'EOF'
Usage:
  wave7-native-proof.sh check|run OUTPUT_ROOT LEASE_RECEIPT PINS_RECEIPT NATIVE_RECEIPT WYSE_MODULE_OR_none AP_IF STA_IF BSSID FREQ_MHZ WIDTH_MHZ AKM PAIRWISE GROUP PMF [STA_IP SERVER_IF SERVER_IP SECONDS STREAMS REPEATS PORT]
  wave7-native-proof.sh coldboot-check|coldboot-run|coldboot-lab-check|coldboot-lab-run OUTPUT_ROOT LEASE_RECEIPT PINS_RECEIPT RUNNING_RECEIPT PREFLIGHT_RECEIPT CONFIGURED_RECEIPT WYSE_MODULE_OR_none AP_IF STA_IF BSSID FREQ_MHZ WIDTH_MHZ AKM PAIRWISE GROUP PMF [STA_IP SERVER_IF SERVER_IP SECONDS STREAMS REPEATS PORT]
  wave7-native-proof.sh self-test [SCRATCH]

Execute the entire check or run inside one campaign hardware-run, with
Wave7 and Wyse reserved. The caller owns configuration and restoration.
Production PINS_RECEIPT and NATIVE_RECEIPT come from wave7-smoke.sh.
coldboot-check/run requires a Wave7 diagnostic lease (#354, #404 or #470), wave7-cold-boot.sh pins
and running observation, sealed preflight and AP configuration; it emits
a diagnostic-only receipt.
coldboot-lab-check/run additionally owns one temporary Wyse lab SAE
connection and its restoration; use none for the peer module and wlp2s0.
The AP must use the existing lab profile SSID/key; the caller owns AP
configuration and the cold restoration. No real secret is read.
Use WYSE_MODULE_OR_none to also prove exact native MT7925 ownership
within the same measurement. none does not assert the peer driver.
EOF
    exit 2
}

lease_field() {
    awk -v key="$2=" '
        index($0,key)==1 {n++; value=substr($0,length(key)+1)}
        END {if(n!=1 || value=="") exit 1; print value}
    ' "$1"
}

lease_identity() {
    local lease=$1 devices owner issue expiry
    [[ -f $lease && ! -L $lease ]] || die 'canonical lease receipt required'
    devices=$(lease_field "$lease" devices) || die 'missing lease devices'
    [[ ,$devices, == *,Wave7,* && ,$devices, == *,Wyse,* ]] ||
        die 'Wave7 and Wyse must both be reserved'
    owner=$(lease_field "$lease" owner) || die 'missing lease owner'
    issue=$(lease_field "$lease" issue) || die 'missing lease issue'
    expiry=$(lease_field "$lease" expiry) || die 'missing lease expiry'
    token "$owner" && [[ $issue =~ ^[1-9][0-9]*$ ]] || die 'invalid lease identity'
    expiry=$(date -d "$expiry" +%s) || die 'invalid lease expiry'
    ((expiry > $(date +%s))) || die 'expired physical lease'
    printf '%s\n' "$owner $issue $devices"
}

# A combined proof wraps the existing Wyse proof, not another traffic run.
# Require precisely one completed shared measurement receipt.
measurement_receipt() {
    local root=$1 mode=$2 peer=$3 status=checked
    [[ $mode == check || $mode == run ]] || die 'invalid measurement mode'
    [[ $mode == check ]] || status=measured
    if [[ $peer != none ]]; then
        root=$(native_find_receipt "$root" "wyse-native-$mode" "$status") ||
            die 'missing or incomplete native peer proof'
        root="$root/measurement"
    fi
    native_find_receipt "$root" "$mode" "$status"
}

self_test() (
    local scratch=$1 tmp sys ipq qcn net phy info receipt rep direction phase
    tmp=$(mktemp -d "$scratch/wave7-native-proof-test.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    sys="$tmp/sys"
    ipq="$sys/devices/platform/soc/c000000.wifi"
    qcn="$sys/devices/platform/soc/soc@0:wifi"
    net="$qcn/net/ap0"
    phy="$qcn/ieee80211/phy8"
    mkdir -p "$ipq" "$net" "$phy" "$sys/class/net" "$sys/class/ieee80211"
    ln -s "$net" "$sys/class/net/ap0"
    ln -s "$phy" "$sys/class/ieee80211/phy8"
    ln -s "$qcn" "$net/device"
    ln -s "$qcn" "$phy/device"
    printf '31\n' >"$net/ifindex"
    printf '02:12:34:56:78:9a\n' >"$net/address"
    printf '8\n' >"$phy/index"
    printf 'phy8\n' >"$phy/name"
    info=$'Interface ap0\n\tifindex 31\n\twdev 0x800000002\n\taddr 02:12:34:56:78:9a\n\ttype AP\n\twiphy 8'
    positive() { native_interface_snapshot "$sys" ap0 AP "$info" "$ipq" "$qcn"; }
    reject() {
        local label=$1
        if (positive) >"$tmp/rejected" 2>&1; then die "Accepted invalid $label"; fi
    }
    positive >"$tmp/positive"
    rg -Fxq "physical_parent=$qcn" "$tmp/positive"
    rg -Fxq 'wiphy_index=8' "$tmp/positive"

    # The second platform device may legitimately own another AP; it
    # cannot substitute its wiphy for the original netdev.
    ln -sfn "$ipq" "$phy/device"
    reject 'other-radio wiphy'
    ln -sfn "$qcn" "$phy/device"
    ln -sfn "$ipq" "$net/device"
    reject 'other-radio netdev'
    ln -sfn "$qcn" "$net/device"
    ln -sfn "$ipq" "$phy/device"
    ln -sfn "$ipq" "$net/device"
    positive >"$tmp/integrated"
    rg -Fxq "physical_parent=$ipq" "$tmp/integrated"
    ! cmp -s "$tmp/positive" "$tmp/integrated" || die 'physical parent change ignored'
    ln -sfn "$qcn" "$phy/device"
    ln -sfn "$qcn" "$net/device"
    mkdir "$sys/devices/foreign"
    ln -sfn "$sys/devices/foreign" "$phy/device"
    ln -sfn "$sys/devices/foreign" "$net/device"
    reject 'foreign radio'
    ln -sfn "$qcn" "$phy/device"
    ln -sfn "$qcn" "$net/device"
    info=${info/type AP/type managed}
    reject 'station mistaken for AP'
    info=${info/type managed/type AP}
    info+=$'\n\taddr 02:12:34:56:78:9a'
    reject 'ambiguous AP address'
    info=${info%$'\n\taddr 02:12:34:56:78:9a'}
    positive >"$tmp/again"
    cmp -s "$tmp/positive" "$tmp/again" || die 'stable identity changed'

    # The same portable library runs under ash on OpenWrt, not merely
    # in the host Bash wrapper.
    if command -v busybox >/dev/null; then
        # shellcheck disable=SC2016
        busybox ash -c '. "$1"; die() { exit 1; }; shift; native_interface_snapshot "$@"' \
            sh "$here/native-proof-common.sh" "$sys" ap0 AP "$info" "$ipq" "$qcn" >"$tmp/ash"
        cmp -s "$tmp/positive" "$tmp/ash" || die 'BusyBox identity differs'
    fi
    receipt="$tmp/measurement/check-original"
    mkdir -p "$receipt/observation"
    printf 'checked\n' >"$receipt/status"
    printf '%s\n' "$info" >"$receipt/observation/ap-info"
    [[ $(measurement_receipt "$tmp/measurement" check none) == "$receipt" ]]
    native_measurement_identity "$receipt" check ap0 AP "$tmp/positive" 0
    printf '%s\n' "${info/0x800000002/0x800000003}" >"$receipt/observation/ap-info"
    if (native_measurement_identity "$receipt" check ap0 AP "$tmp/positive" 0) >/dev/null 2>&1; then
        die 'accepted replaced AP WDEV'
    fi

    receipt="$tmp/combined/wyse-native-run-original/measurement/run-original"
    mkdir -p "$receipt"
    printf 'measured\n' >"$tmp/combined/wyse-native-run-original/status"
    printf 'measured\n' >"$receipt/status"
    for rep in 1 2; do
        for direction in upload download; do
            for phase in before after; do
                mkdir -p "$receipt/$rep-$direction/$phase"
                printf '%s\n' "$info" >"$receipt/$rep-$direction/$phase/ap-info"
            done
        done
    done
    [[ $(measurement_receipt "$tmp/combined" run production.ko) == "$receipt" ]]
    native_measurement_identity "$receipt" run ap0 AP "$tmp/positive" 2
    printf '%s\n' "${info/wiphy 8/wiphy 9}" >"$receipt/2-download/after/ap-info"
    if (native_measurement_identity "$receipt" run ap0 AP "$tmp/positive" 2) >/dev/null 2>&1; then
        die 'accepted changed AP wiphy on last transfer'
    fi
    rm "$receipt/2-download/after/ap-info"
    if (native_measurement_identity "$receipt" run ap0 AP "$tmp/positive" 2) >/dev/null 2>&1; then
        die 'accepted missing final AP observation'
    fi
    printf 'incomplete\n' >"$tmp/combined/wyse-native-run-original/status"
    if (measurement_receipt "$tmp/combined" run production.ko) >/dev/null 2>&1; then
        die 'accepted incomplete native peer proof'
    fi

    cat >"$tmp/lease" <<EOF
owner=worker
issue=311
devices=Wave7,Wyse
expiry=$(date -u -d '+5 minutes' +%FT%TZ)
EOF
    lease_identity "$tmp/lease" >/dev/null
    # Neither a production lease nor a diagnostic lease may cross the
    # outer proof classes, even before attempting any SSH observation.
    if "$here/wave7-native-proof.sh" coldboot-check "$tmp/forbidden" "$tmp/lease" \
        missing missing missing missing none ap0 sta0 02:12:34:56:78:9a 5975 160 SAE CCMP CCMP yes \
        >"$tmp/forbidden.log" 2>&1; then
        die 'production lease accepted for diagnostic traffic'
    fi
    rg -Fq 'diagnostic traffic requires a Wave7 cold-boot lease' "$tmp/forbidden.log"
    if "$here/wave7-native-proof.sh" coldboot-lab-check "$tmp/forbidden" "$tmp/lease" \
        missing missing missing missing none ap0 wlp2s0 02:12:34:56:78:9a 2412 20 SAE CCMP CCMP yes \
        >"$tmp/forbidden.log" 2>&1; then
        die 'production lease accepted for diagnostic lab setup'
    fi
    rg -Fq 'diagnostic traffic requires a Wave7 cold-boot lease' "$tmp/forbidden.log"
    if "$here/wave7-native-proof.sh" coldboot-lab-check "$tmp/forbidden" "$tmp/lease" \
        missing missing missing missing none ap0 sta0 02:12:34:56:78:9a 2412 20 SAE CCMP CCMP yes \
        >"$tmp/forbidden.log" 2>&1; then
        die 'lab setup accepted a foreign station interface'
    fi
    rg -Fq 'lab mode requires stock Wyse wlp2s0' "$tmp/forbidden.log"
    [[ ! -e "$tmp/forbidden" ]]
    sed -i 's/issue=311/issue=404/' "$tmp/lease"
    if "$here/wave7-native-proof.sh" check "$tmp/forbidden" "$tmp/lease" \
        missing missing none ap0 sta0 02:12:34:56:78:9a 5975 160 SAE CCMP CCMP yes \
        >"$tmp/forbidden.log" 2>&1; then
        die 'diagnostic lease accepted for production traffic'
    fi
    rg -Fq 'diagnostic lease cannot produce a production proof' "$tmp/forbidden.log"
    [[ ! -e "$tmp/forbidden" ]]
    sed -i 's/issue=404/issue=311/' "$tmp/lease"
    sed -i 's/devices=Wave7,Wyse/devices=Wave7/' "$tmp/lease"
    if (lease_identity "$tmp/lease") >/dev/null 2>&1; then die 'accepted partial lease'; fi
    sed -i 's/devices=Wave7/devices=Wave7,Wyse/; s/^expiry=.*/expiry=2000-01-01T00:00:00Z/' "$tmp/lease"
    if (lease_identity "$tmp/lease") >/dev/null 2>&1; then die 'accepted expired lease'; fi
    echo 'WAVE7 NATIVE IDENTITY SELF-TEST PASS'
)

if [[ ${1:-} == self-test ]]; then
    [[ $# -le 2 ]] || usage
    self_test "${2:-${TMPDIR:-/tmp}}"
    exit
fi
proof=native
lab=0
case "${1:-}" in
    check) [[ $# == 15 ]] || usage ;;
    run) [[ $# == 22 ]] || usage ;;
    coldboot-check|coldboot-lab-check) [[ $# == 17 ]] || usage ;;
    coldboot-run|coldboot-lab-run) [[ $# == 24 ]] || usage ;;
    *) usage ;;
esac
mode=$1 root=$2 lease=$3 pins=$4 native=$5
shift 5
preflight='' configured=''
if [[ $mode == coldboot-lab-* ]]; then lab=1; mode=${mode/coldboot-lab-/coldboot-}; fi
if [[ $mode == coldboot-* ]]; then
    proof=coldboot; mode=${mode#coldboot-}
    preflight=$1 configured=$2
    shift 2
fi
peer=$1
shift
ap=$1
if ((lab)); then
    [[ $peer == none && $2 == wlp2s0 && $6 == SAE && $7 == CCMP && $8 == CCMP && $9 == yes ]] ||
        die 'lab mode requires stock Wyse wlp2s0 and SAE/CCMP/CCMP/PMF'
    if ! { [[ $3 =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] && uint "$4" && uint "$5"; }; then
        die 'invalid lab BSSID or channel'
    fi
    if [[ $mode == run ]]; then
        ipv4 "${10}" && [[ ${11} == enp4s0f4u2u4 && ${12} == 192.168.76.2 ]] || die 'lab traffic must use the dedicated wired server'
    fi
fi
native_iface_valid "$ap" || die 'invalid AP interface'
lease_id=$(lease_identity "$lease")
lease=$(realpath -e "$lease")
if [[ $peer != none ]]; then peer=$(realpath -e "$peer"); fi
# #246 must prove both native endpoints in the same actual transfer.
read -r _owner issue _devices <<<"$lease_id"
[[ $issue != 246 || $peer != none ]] || die 'native-to-native proof requires the Wyse module'
if [[ $proof == coldboot ]]; then
    wave7_coldboot_issue "$issue" || die 'diagnostic traffic requires a Wave7 cold-boot lease'
    hold=$("$here/wave7-cold-boot.sh" hold-check "$lease") || die 'persistent recovery hold required'
    [[ $hold == "$(cat "$native/hold.json")" ]] || die 'diagnostic recovery hold changed'
    # No association/traffic until the actual AP configuration is
    # cryptographically bound to this diagnostic boot and recovery hold.
    configured_identity=$("$here/wave7-cold-boot.sh" ap-configured-identity \
        "$pins" "$native" "$preflight" "$configured") || die 'original configured AP receipt rejected'
    [[ $ap == wave7-diag-ap0 &&
       $3 == "$(lease_field "$configured/configure.txt" mac)" &&
       $4 == "$(lease_field "$configured/configure.txt" frequency_mhz)" &&
       $5 == "$(lease_field "$configured/configure.txt" width_mhz)" &&
       $6 == SAE && $7 == CCMP && $8 == CCMP && $9 == yes ]] ||
        die 'diagnostic measurement differs from configured AP/channel/security'

else
    if wave7_coldboot_issue "$issue"; then die 'diagnostic lease cannot produce a production proof'; fi
fi

mkdir -p "$root"
root=$(realpath -e "$root")
out=$(mktemp -d "$root/wave7-$proof-$mode-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
printf 'Evidence: %s\n' "$out"
printf 'incomplete\n' >"$out/status"
cp "$lease" "$out/lease-receipt.txt"
git -C "$here" rev-parse HEAD >"$out/harness-revision"
sha256sum "$here/wave7-native-proof.sh" "$here/native-proof-common.sh" \
    "$here/wave7-smoke.sh" "$here/wave7-smoke-remote.sh" "$here/wyse-native-proof.sh" >"$out/proof-sha256"
pin_tool="$here/wave7-smoke.sh"
pin_count=11
capture_action='ap-identity'
capture_args=("$ap")
receipt_file="$native/native.txt"
if [[ $proof == coldboot ]]; then
    pin_tool="$here/wave7-cold-boot.sh"
    pin_count=9
    if [[ -e $native/development-pins.txt || -L $native/development-pins.txt ]]; then
        pin_count=11
    fi
    capture_action='coldboot-ap-active-identity'
    capture_args+=("$(lease_field "$configured/configure.txt" wiphy_name)"
        "$(lease_field "$configured/configure.txt" frequency_mhz)"
        "$(lease_field "$configured/configure.txt" country)")
    receipt_file="$native/observation.txt"
    sha256sum "$pin_tool" >>"$out/proof-sha256"
    printf '%s\n' "$hold" >"$out/hold.json"
fi
pin_args=$("$pin_tool" measurement-pins "$pins" "$native")
read -r -a pin_tokens <<<"$pin_args"
[[ ${#pin_tokens[@]} == "$pin_count" ]] || die 'missing artifact identity arguments'
cp "$pins/pins.txt" "$pins/pins.sha256" "$out/"
cp "$receipt_file" "$out/verified-boot.txt"
sha256sum "$out/pins.txt" "$out/pins.sha256" "$out/verified-boot.txt" >"$out/native-proof-inputs.sha256"
if [[ $proof == coldboot ]]; then
    cp "$preflight/preflight.sha256" "$out/ap-preflight.sha256"
    cp "$preflight/preflight.txt" "$out/ap-preflight.txt"
    cp "$configured/configure.sha256" "$out/ap-configure.sha256"
    cp "$configured/configure.txt" "$out/ap-configure.txt"
    printf '%s\n' "$configured_identity" >"$out/configured-identity.txt"
    sha256sum "$out"/{ap-preflight.sha256,ap-preflight.txt,ap-configure.sha256,ap-configure.txt,configured-identity.txt} >>"$out/native-proof-inputs.sha256"
    cp "$native/observation.sha256" "$out/observation.sha256"
    cp "$native/start-evidence.sha256" "$out/start-evidence.sha256"
    sha256sum "$out/observation.sha256" "$out/start-evidence.sha256" "$out/hold.json" >>"$out/native-proof-inputs.sha256"
    if [[ $pin_count == 11 ]]; then
        cp "$native/development-pins.txt" "$out/development-pins.txt"
        sha256sum "$out/development-pins.txt" >>"$out/native-proof-inputs.sha256"
    fi
fi
capture() {
    cat "$here/native-proof-common.sh" "$here/wave7-smoke-remote.sh" |
        wave "$capture_action" "${pin_tokens[@]}" "${capture_args[@]}" >"$1"
}
capture "$out/before"
if [[ $proof == coldboot ]]; then
    [[ $("$pin_tool" ap-identity-key "$out/before") == "$configured_identity" ]] ||
        die 'live AP differs from original configuration'
fi
lab_profile=
restore_lab_peer() {
    local profile=$lab_profile
    lab_profile=
    if ! wyse restore "$profile" <"$here/wyse-lab-peer.sh" >"$out/peer-restore.txt" 2>&1 ||
       ! rg -Fxq 'WYSE LAB PEER RESTORED' "$out/peer-restore.txt" ||
       ! cmp -s <(rg '^wired=' "$out/peer-preflight.txt") <(rg '^wired=' "$out/peer-restore.txt"); then
        printf 'peer-restoration-failed\n' >"$out/status"
        return 1
    fi
}
lab_exit() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ -n $lab_profile ]]; then
        restore_lab_peer || rc=1
    fi
    exit "$rc"
}
if ((lab)); then
    [[ $(awk -F= '$1=="mac"{print $2}' "$out/before") == "$3" ]] || die 'lab BSSID differs from original native AP'
    sha256sum "$here/wyse-lab-peer.sh" >>"$out/proof-sha256"
    profile="redox-lab-peer-$(cat /proc/sys/kernel/random/uuid)"
    printf '%s\n' "$profile" >"$out/peer-profile.txt"
    wyse preflight "$profile" <"$here/wyse-lab-peer.sh" >"$out/peer-preflight.txt"
    lab_profile=$profile
    trap lab_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    lab_args=(prepare "$profile" "$3" "$4" "$mode")
    [[ $mode != run ]] || lab_args+=("${10}")
    wyse "${lab_args[@]}" <"$here/wyse-lab-peer.sh" >"$out/peer-prepare.txt" 2>&1
    rg -Fxq 'WYSE LAB PEER PREPARED' "$out/peer-prepare.txt" || die 'incomplete temporary peer preparation'
fi
rc=0
if [[ $peer == none ]]; then
    "$here/measure.sh" "$mode" "$out/measurement" "$lease" "$@" \
        | tee "$out/measurement.log" || rc=$?
else
    "$here/wyse-native-proof.sh" "$mode" "$out/measurement" "$lease" "$peer" "$@" \
        | tee "$out/measurement.log" || rc=$?
fi
if ((lab)); then
    restore_lab_peer || die 'temporary peer restoration failed'
fi
capture "$out/after"
cmp -s "$out/before" "$out/after" || die 'native AP owner changed during measurement'
[[ $(lease_identity "$lease") == "$lease_id" ]] || die 'physical lease identity changed'
[[ $("$pin_tool" measurement-pins "$pins" "$native") == "$pin_args" ]] ||
    die 'native artifact identity changed'
if [[ $proof == coldboot ]]; then
    [[ $("$pin_tool" hold-check "$lease") == "$hold" ]] || die 'recovery hold changed'
    [[ $("$pin_tool" ap-configured-identity "$pins" "$native" "$preflight" "$configured") == "$configured_identity" &&
       $("$pin_tool" ap-identity-key "$out/after") == "$configured_identity" ]] ||
        die 'configured AP identity changed during measurement'
    if ! { cmp -s "$preflight/preflight.sha256" "$out/ap-preflight.sha256" &&
           cmp -s "$configured/configure.sha256" "$out/ap-configure.sha256"; }; then
        die 'AP configuration receipts changed during measurement'
    fi

    if ! cmp -s "$native/observation.sha256" "$out/observation.sha256" ||
       ! cmp -s "$native/start-evidence.sha256" "$out/start-evidence.sha256"; then
        die 'diagnostic observation or start evidence changed during measurement'
    fi
    if [[ $pin_count == 11 ]]; then
        cmp -s "$native/development-pins.txt" "$out/development-pins.txt" ||
            die 'replacement admission changed during measurement'
    fi
fi
((rc==0)) || die "shared measurement or native peer proof failed: $rc"
receipt=$(measurement_receipt "$out/measurement" "$mode" "$peer")
repeats=0
[[ $mode != run ]] || repeats=${15}
native_measurement_identity "$receipt" "$mode" "$ap" AP "$out/before" "$repeats"
printf '%s\n' "${receipt#"$out/"}" >"$out/shared-measurement"
expected_status=checked
[[ $mode != run ]] || expected_status=measured
[[ $proof != coldboot ]] || expected_status="diagnostic-$expected_status"
printf '%s\n' "$expected_status" >"$out/status"
printf 'Wave7 %s identity and %s proof passed: %s\n' "$proof" "$expected_status" "$out"
