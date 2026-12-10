#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Explicit lab preset; the generic measurement harness is separate.
# Requires a coordinator lease. The run mode additionally requires an
# unused station address and a temporary root-owned firewall allowance.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
source "$here/lib.sh"
[[ ( $# == 3 && $3 == check ) || ( $# == 4 && $3 == run ) ]] || die "Usage: wave7-baseline.sh OUTPUT_ROOT LEASE_RECEIPT check | run UNUSED_STA_IPV4"
root=$1 lease=$2 mode=$3
[[ -s $lease && -f $lease ]] || die "Lease receipt required"
if [[ $mode == run ]]; then
    client=$4
    ipv4 "$client" || die "Invalid station address"
    [[ $client == 192.168.76.* && $client != 192.168.76.1 && $client != 192.168.76.2 && $client != 192.168.76.250 ]] || die "Wrong station subnet/address"
fi
mkdir -p "$root"
root=$(realpath "$root")
receipt=$(mktemp -d "$root/setup-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
cp "$lease" "$receipt/lease.txt"
printf '%s\n' incomplete >"$receipt/status"
profile="redox-c-baseline-275"
wave_changed=0
wyse_changed=0
rollback() {
    local rc=$? restore=0
    trap - EXIT INT TERM
    if ((wyse_changed)); then
        wyse "$profile" >"$receipt/wyse-restore.txt" 2>&1 <<'REMOTE' || restore=1
set -eu
sudo -n nmcli connection delete id "$1" || ! nmcli -t -f NAME connection show | grep -Fx "$1"
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status
iw dev wlp2s0 link
ip -j -4 route show
REMOTE
    fi
    if ((wave_changed)); then
        wave >"$receipt/wave-restore.txt" 2>&1 <<'REMOTE' || restore=1
set -eu
uci revert wireless.default_radio1
uci revert wireless.wave7_mlo_lab
wifi reload
sha256sum /etc/config/wireless
uci changes wireless
REMOTE
        # The AP comes back asynchronously after wireless reload.
        for ((attempt=0;attempt<30;attempt++)); do
            if wave >"$receipt/wave-after.txt" 2>&1 <<'REMOTE'
set -eu
test -z "$(uci changes wireless)"
sha256sum /etc/config/wireless
iw dev ap-mld0 info
REMOTE
            then
                if rg -q 'MLD with links:' "$receipt/wave-after.txt" &&
                    rg -q '2412 MHz' "$receipt/wave-after.txt" &&
                    rg -q '5975 MHz' "$receipt/wave-after.txt" &&
                    cmp -s <(head -1 "$receipt/wave-before.txt") <(head -1 "$receipt/wave-after.txt"); then
                    break
                fi
            fi
            sleep 1
        done
        ((attempt<30)) || restore=1
    fi
    wyse >"$receipt/wyse-after.txt" 2>&1 <<'REMOTE' || restore=1
set -eu
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status
ip -j -4 address show dev eno1
iw dev wlp2s0 link
REMOTE
    rg -q '^wlp2s0:wifi:disconnected:' "$receipt/wyse-after.txt" || restore=1
    rg -q '^eno1:ethernet:connected:' "$receipt/wyse-after.txt" || restore=1
    if ((restore)); then
        printf '%s\n' restoration-failed >"$receipt/status"
        printf 'Restoration failed; inspect %s\n' "$receipt" >&2
        exit 1
    fi
    printf '%s\n' restored >"$receipt/restoration"
    if ((rc==0)); then
        if [[ $mode == run ]]; then
            printf '%s\n' measured-and-restored >"$receipt/status"
        else
            printf '%s\n' checked-and-restored >"$receipt/status"
        fi
    fi
    exit "$rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
wave >"$receipt/wave-before.txt" <<'REMOTE'
set -eu
test -z "$(uci changes wireless)"
sha256sum /etc/config/wireless
test "$(uci get wireless.radio1.band)" = 6g
test "$(uci get wireless.radio1.channel)" = 5
test "$(uci get wireless.radio1.htmode)" = EHT160
test "$(uci get wireless.default_radio1.disabled)" = 1
test "$(uci get wireless.wave7_mlo_lab.encryption)" = sae
test -z "$(iw dev ap-mld0 station dump)"
iw dev ap-mld0 info
REMOTE
rg -q 'MLD with links:' "$receipt/wave-before.txt" || die "Unexpected original AP"
wyse "$profile" >"$receipt/wyse-before.txt" <<'REMOTE'
set -eu
! nmcli -t -f NAME connection show | grep -Fx "$1"
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status
iw dev wlp2s0 link
ip -j -4 route show
REMOTE
rg -q '^wlp2s0:wifi:disconnected:' "$receipt/wyse-before.txt" || die "Station is not idle"
rg -q '^eno1:ethernet:connected:' "$receipt/wyse-before.txt" || die "Wired station management unavailable"
# Changes remain uncommitted in UCI; the original file is never rewritten.
wave_changed=1
wave >"$receipt/wave-setup.txt" <<'REMOTE'
set -eu
test -z "$(uci changes wireless)"
uci set wireless.wave7_mlo_lab.disabled=1
uci set wireless.default_radio1.disabled=0
uci set "wireless.default_radio1.ssid=$(uci get wireless.wave7_mlo_lab.ssid)"
uci set wireless.default_radio1.encryption=sae
uci set "wireless.default_radio1.key=$(uci get wireless.wave7_mlo_lab.key)"
uci set wireless.default_radio1.ieee80211w=2
wifi reload
REMOTE
ap=
for ((attempt=0;attempt<30;attempt++)); do
    wave >"$receipt/ap-scan.txt" <<'REMOTE'
iw dev
REMOTE
    ap=$(awk '/Interface / {name=$2} /type AP$/ {print name}' "$receipt/ap-scan.txt")
    if token "$ap"; then
        if wave "$ap" >"$receipt/ap-single.txt" 2>"$receipt/ap-single.stderr" <<'REMOTE'
iw dev "$1" info
REMOTE
        then
            if single_link "$receipt/ap-single.txt" 5975 160; then break; fi
        fi
    fi
    sleep 1
done
((attempt<30)) || die "Single-link AP failed to come up"
bssid=$(awk '$1=="addr" { print tolower($2) }' "$receipt/ap-single.txt")
[[ $bssid =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die "AP BSSID unavailable"
wyse_changed=1
setup_args=("$profile" "$bssid" "$mode")
if [[ $mode == run ]]; then setup_args+=("$client"); fi
wyse "${setup_args[@]}" >"$receipt/wyse-setup.txt" <<'REMOTE'
set -eu
profile=$1 bssid=$2 mode=$3
sudo -n nmcli connection clone --temporary uuid a9542556-7900-4532-8830-96f9599a6a7e "$profile"
sudo -n nmcli connection modify --temporary id "$profile" connection.autoconnect no \
    802-11-wireless.bssid "$bssid" 802-11-wireless.cloned-mac-address permanent
if [[ $mode == run ]]; then
    sudo -n nmcli connection modify --temporary id "$profile" \
        ipv4.method manual ipv4.addresses "$4/24" ipv4.gateway "" ipv4.dns "" \
        ipv4.never-default yes ipv4.ignore-auto-routes yes ipv4.ignore-auto-dns yes \
        ipv6.method disabled
else
    sudo -n nmcli connection modify --temporary id "$profile" \
        ipv4.method disabled ipv4.addresses "" ipv4.gateway "" ipv4.dns "" \
        ipv6.method disabled ipv6.addresses "" ipv6.gateway "" ipv6.dns ""
fi
# NetworkManager's explicit "ap" selector requires a current scan-cache
# entry; the persistent BSSID restriction in this temporary profile does
# not. Request fresh scans, then let NM activate the pinned connection.
for attempt in {1..4}; do
    scan=$(sudo -n nmcli -t -e no -f BSSID,FREQ,SSID,SECURITY device wifi list ifname wlp2s0 --rescan yes)
    grep -Fi "$bssid:" <<<"$scan" || true
    if sudo -n nmcli --wait 30 connection up id "$profile" ifname wlp2s0; then break; fi
    sleep 2
done
((attempt < 4)) || iw dev wlp2s0 link | grep -Fqi "Connected to $bssid"
iw dev wlp2s0 link
ip -j address show dev wlp2s0
ip -j -4 route show
if [[ $mode == check ]]; then
    test -z "$(ip -o -4 address show dev wlp2s0)"
    test -z "$(ip -o -6 address show dev wlp2s0)"
fi
REMOTE
args=("$mode" "$root" "$lease" "$ap" wlp2s0 "$bssid" 5975 160 SAE CCMP CCMP yes)
if [[ $mode == run ]]; then args+=("$client" enp4s0f4u2u4 192.168.76.2 30 1 3 55275); fi
"$here/measure.sh" "${args[@]}" | tee "$receipt/measurement.txt"
