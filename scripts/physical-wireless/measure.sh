#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run on Asus; the management path is deliberately separate from test traffic.
set -euo pipefail
umask 077
source "$(dirname -- "$0")/lib.sh"
source "$(dirname -- "$0")/security.sh"
usage() {
    cat <<'USAGE'
Usage:
  measure.sh inventory OUTPUT_ROOT
  measure.sh check OUTPUT_ROOT LEASE_RECEIPT AP_IF STA_IF BSSID FREQ_MHZ WIDTH_MHZ AKM PAIRWISE GROUP PMF
  measure.sh run OUTPUT_ROOT LEASE_RECEIPT AP_IF STA_IF BSSID FREQ_MHZ WIDTH_MHZ AKM PAIRWISE GROUP PMF STA_IP SERVER_IF SERVER_IP SECONDS STREAMS REPEATS PORT
Requires already configured single-link AP and associated station.
run additionally requires exact test IPv4 endpoints and a wired server.
Does not change network configuration or modules.
AKM, PAIRWISE and GROUP are exact negotiated wpa_cli status tokens; PMF is
yes or no (negotiated MFP flag on both peers). Only AES data ciphers accepted.
Requires read-only access to the station supplicant control interface.
check verifies the same link/security snapshot without IP configuration or test traffic.
LEASE_RECEIPT is the operator/coordinator's recorded exclusive test lease.
The caller owns configuration and restoration under that lease.
USAGE
}
[[ $# -ge 2 ]] || { usage; exit 2; }
mode=$1
root=$2
shift 2
[[ $mode == inventory || $mode == check || $mode == run ]] || { usage; exit 2; }
mkdir -p -- "$root"
root=$(realpath -- "$root")
out=$(mktemp -d "$root/$mode-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXXXX")
printf 'Evidence: %s\n' "$out"
trap 'stop_server' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf '%s\n' incomplete >"$out/status"
date -u -Is >"$out/start-utc"
git -C "$(dirname -- "$0")" rev-parse HEAD >"$out/harness-revision"
sha256sum "$(dirname -- "$0")/measure.sh" "$(dirname -- "$0")/lib.sh" "$(dirname -- "$0")/module-inventory.sh" "$(dirname -- "$0")/security.sh" >"$out/harness-sha256"
if [[ $mode == inventory ]]; then
    [[ $# == 0 ]] || die "Unexpected inventory arguments"
else
    [[ ( $mode == run && $# == 17 ) || ( $mode == check && $# == 10 ) ]] || { usage; exit 2; }
    lease=$1; ap=$2; sta=$3; bssid=${4,,}; freq=$5; width=$6
    akm=$7; pairwise=$8; group=$9; pmf=${10}
    security_expectation "$akm" "$pairwise" "$group" "$pmf" || die "Invalid protected security expectation"
    [[ -s $lease && -f $lease ]] || die "Exclusive lease receipt required"
    safe_args "$ap" "$sta" "$bssid" "$freq" "$width"
    [[ $bssid =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die "Invalid BSSID"
    for n in "$freq" "$width"; do uint "$n" || die "Invalid channel parameter"; done
    if [[ $mode == run ]]; then
        client=${11}; server_if=${12}; server=${13}
        seconds=${14}; streams=${15}; repeats=${16}; port=${17}
        safe_args "$server_if"
        ipv4 "$client" && ipv4 "$server" && [[ $client != "$server" ]] || die "Invalid/distinct IPv4 endpoints required"
        for n in "$seconds" "$streams" "$repeats" "$port"; do uint "$n" || die "Invalid numeric test parameter"; done
        (( seconds >= 5 && seconds <= 120 && streams <= 32 && repeats <= 20 && port >= 1024 && port <= 65535 )) || die "Test parameters outside allowed bounds"
    fi
    cp -- "$lease" "$out/lease-receipt.txt"
    # Operator owns lease verification. The local lock prevents two harness runs
    # on this Asus instance; all physical workers must honor the external lease.
    exec 9>"$root/physical-test.lock"
    flock -n 9 || die "Another harness run holds the physical test lock"
    printf 'ap=%s\nstation=%s\nbssid=%s\nfreq=%s\nwidth=%s\n' "$ap" "$sta" "$bssid" "$freq" "$width" >"$out/parameters"
    printf 'akm=%s\npairwise_cipher=%s\ngroup_cipher=%s\npmf=%s\n' "$akm" "$pairwise" "$group" "$pmf" >>"$out/parameters"
    if [[ $mode == run ]]; then
        printf 'client=%s\nserver_if=%s\nserver=%s\nseconds=%s\nstreams=%s\nrepeats=%s\nport=%s\n' "$client" "$server_if" "$server" "$seconds" "$streams" "$repeats" "$port" >>"$out/parameters"
    fi
fi
{
    uname -a
    iperf3 --version
    ip -j address show
    ip -j route show table all
    cat /proc/cmdline
    cat /proc/stat
    for p in /sys/class/net/*/speed; do printf '%s ' "$p"; cat "$p" 2>/dev/null || true; done
} >"$out/asus-inventory.txt"
{ cat "$(dirname -- "$0")/module-inventory.sh"; cat <<'REMOTE'
set -eu
uname -a
ubus call system board
cat /proc/cmdline
sha256sum /etc/config/wireless /etc/config/network /etc/config/firewall
cat /proc/modules
iw dev
iw phy
iw reg get
ip -4 addr show
ip -4 route show
# Report only known non-secret radio/interface settings.
uci show wireless | grep -E '\.(type|path|radio|band|channel|htmode|country|he_6ghz_reg_pwr_type|device|network|mode|ssid|encryption|ieee80211w|mlo|disabled)='
find -L /lib/firmware/ath12k -type f -exec sha256sum {} \;
wireless_module_inventory /proc/modules /sys/module "/lib/modules/$(uname -r)"
logread | grep -Ei 'ath12k.*(firmware|board|qmi|fw_version)' || true
REMOTE
} | wave >"$out/wave-inventory.txt"
{ cat "$(dirname -- "$0")/module-inventory.sh"; cat <<'REMOTE'
set -eu
uname -a
iperf3 --version
cat /proc/cmdline
lspci -nnk
cat /proc/modules
iw dev
iw phy
iw reg get
ip -j address show
ip -j route show table all
nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status
wireless_module_inventory /proc/modules /sys/module "/lib/modules/$(uname -r)"
find -L /usr/lib/firmware/mediatek -type f -iname '*7925*' -exec sha256sum {} \;
journalctl -k -b --no-pager 2>/dev/null | grep -Ei 'mt7925.*(firmware|version|build time)' || true
REMOTE
} | wyse >"$out/wyse-inventory.txt"
if [[ $mode == inventory ]]; then
    printf '%s\n' inventory-only >"$out/status"
    exit 0
fi
peer=
check_path() {
    local dir=$1
    wyse "$sta" >"$dir/client-address.json" <<'REMOTE'
ip -j -4 address show dev "$1"
REMOTE
    source_address "$sta" "$client" "$dir/client-address.json" || die "Client address not assigned to station interface"
    ip -j -4 address show dev "$server_if" >"$dir/server-address.json"
    source_address "$server_if" "$server" "$dir/server-address.json" || die "Server address not assigned to designated interface"
    [[ ! -d /sys/class/net/$server_if/wireless && ! -e /sys/class/net/$server_if/phy80211 ]] || die "Server interface is wireless"
    cat "/sys/class/net/$server_if/speed" >"$dir/server-speed-mbps"
    wyse "$sta" "$client" "$server" >"$dir/client-route.json" <<'REMOTE'
set -eu
ip -j -4 route get "$3" from "$2"
REMOTE
    route_matches "$sta" "$client" "$dir/client-route.json" || die "Client route is not Wi-Fi"
    ip -j -4 route get "$client" from "$server" >"$dir/server-route.json"
    route_matches "$server_if" "$server" "$dir/server-route.json" || die "Server route is not designated wired interface"
}
check_link() {
    local dir=$1
    wave "$ap" >"$dir/ap-info" <<'REMOTE'
iw dev "$1" info
REMOTE
    single_link "$dir/ap-info" "$freq" "$width" || die "AP channel or link mode changed"
    [[ $(awk '$1=="addr" { print tolower($2) }' "$dir/ap-info") == "$bssid" ]] || die "AP address changed"
    wyse "$sta" >"$dir/sta-info" <<'REMOTE'
iw dev "$1" info
REMOTE
    single_link "$dir/sta-info" "$freq" "$width" || die "Station channel or link mode changed"
    local observed_peer
    observed_peer=$(awk '$1=="addr" { print tolower($2) }' "$dir/sta-info")
    [[ $observed_peer =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die "Unknown station address"
    if [[ -z $peer ]]; then peer=$observed_peer; fi
    [[ $observed_peer == "$peer" ]] || die "Station address changed"
    wyse "$sta" >"$dir/client-link" <<'REMOTE'
iw dev "$1" link
REMOTE
    rg -qi "^Connected to ${bssid}[[:space:]]" "$dir/client-link" || die "Station not associated to expected BSSID"
    rg -q "^[[:space:]]*freq: ${freq}(\\.0+)?$" "$dir/client-link" || die "Station frequency changed"
    ! rg -qi 'MLD with links:|^[[:space:]]*(- )?link ID[[:space:]]' "$dir/client-link" || die "MLO association is not a single-link baseline"
    wave "$ap" "$peer" >"$dir/ap-peer" <<'REMOTE'
iw dev "$1" station get "$2"
REMOTE
    wyse "$sta" "$bssid" >"$dir/sta-peer" <<'REMOTE'
iw dev "$1" station get "$2"
REMOTE
    station_security_matches "$dir/ap-peer" "$peer" "$ap" "$pmf" || die "AP peer security mismatch"
    station_security_matches "$dir/sta-peer" "$bssid" "$sta" "$pmf" || die "STA peer security mismatch"
    wyse "$sta" >"$dir/supplicant-status" <<'REMOTE'
set -euo pipefail
sudo -n wpa_cli -i "$1" status | awk -F= '$1 ~ /^(bssid|address|freq|wpa_state|key_mgmt|pairwise_cipher|group_cipher|pmf|mgmt_group_cipher)$/ {print}'
REMOTE
    supplicant_security_matches "$dir/supplicant-status" "$bssid" "$peer" "$freq" "$akm" "$pairwise" "$group" || die "Negotiated security or supplicant association mismatch"
    local ap_assoc sta_assoc
    ap_assoc=$(station_association_timestamp "$dir/ap-peer") || die "Ambiguous AP association timestamp"
    sta_assoc=$(station_association_timestamp "$dir/sta-peer") || die "Ambiguous STA association timestamp"
    jq -n --arg bssid "$bssid" --arg station "$peer" --argjson frequency_mhz "$freq" \
        --arg akm "$akm" --arg pairwise_cipher "$pairwise" --arg group_cipher "$group" --arg pmf "$pmf" \
        --arg ap_assoc "$ap_assoc" --arg sta_assoc "$sta_assoc" \
        '{bssid:$bssid,station:$station,frequency_mhz:$frequency_mhz,akm:$akm,pairwise_cipher:$pairwise_cipher,group_cipher:$group_cipher,pmf:($pmf=="yes"),authenticated:true,associated:true,authorized:true,association_boottime:{ap:($ap_assoc|select(length>0)//null),sta:($sta_assoc|select(length>0)//null)}}' >"$dir/security-proof.json"
}
snapshot() {
    local dir=$1
    mkdir "$dir"
    check_link "$dir"
    check_path "$dir"
    station_counters "$dir/ap-peer" "$peer" >/dev/null || die "AP peer counters unavailable"
    station_counters "$dir/sta-peer" "$bssid" >/dev/null || die "STA peer counters unavailable"
    wyse "$sta" >"$dir/sta-system" <<'REMOTE'
cat /proc/stat /proc/interrupts
ip -s -j link show dev "$1"
REMOTE
    wave "$ap" >"$dir/ap-system" <<'REMOTE'
cat /proc/stat /proc/interrupts
ip link show dev "$1"
for stat in /sys/class/net/"$1"/statistics/*; do
    printf '%s ' "${stat##*/}"
    cat "$stat"
done
REMOTE
    { cat /proc/stat /proc/interrupts; ip -s -j link show dev "$server_if"; } >"$dir/server-system"
}
if [[ $mode == check ]]; then
    mkdir "$out/observation"
    check_link "$out/observation"
    date -u -Is >"$out/end-utc"
    printf "%s\n" checked >"$out/status"
    exit 0
fi
for ((rep=1;rep<=repeats;rep++)); do
    for direction in upload download; do
        dir="$out/$rep-$direction"
        mkdir "$dir"
        snapshot "$dir/before"
        wyse "$sta" "$client" "$server" >"$dir/ping-before.txt" <<'REMOTE'
timeout 20 ping -n -4 -I "$2" -c 10 -i 0.2 -W 1 "$3"
REMOTE
        start_server "$server" "$server_if" "$port" "$((seconds+40))" "$dir/server.json"
        wyse "$sta" "$client" "$server" "$seconds" "$streams" "$port" "$direction" >"$dir/client.json" 2>"$dir/client.stderr" <<'REMOTE'
set -eu
sta=$1 client=$2 server=$3 seconds=$4 streams=$5 port=$6 direction=$7
set -- -4 -c "$server" -B "$client" --bind-dev "$sta" -t "$seconds" -P "$streams" -p "$port" -J --connect-timeout 5000
if [[ $direction == download ]]; then set -- "$@" -R --rcv-timeout 10000; fi
timeout --signal=TERM --kill-after=3s "$((seconds+25))" iperf3 "$@"
REMOTE
        wait "$server_pid" || die "iperf server failed"
        server_pid=
        snapshot "$dir/after"
        cmp -s "$dir/before/security-proof.json" "$dir/after/security-proof.json" || die "Security or observed peer association changed during transfer"
        connection_matches "$client" "$server" "$port" "$dir/client.json" || die "iperf client socket endpoints mismatch"
        iperf_result "$dir/client.json" "$seconds" | jq --slurpfile security "$dir/before/security-proof.json" '. + {security:($security[0] + {observed_before_and_after:true})}' >"$dir/result.json"
        bytes=$(jq -er .received_bytes "$dir/result.json")
        # AP receives STA uploads; STA receives AP downloads.
        sta_field=2; ap_field=1
        if [[ $direction == download ]]; then sta_field=1; ap_field=2; fi
        sta_bytes=$(counter_proof "$dir/before/sta-peer" "$dir/after/sta-peer" "$bssid" "$sta_field" "$bytes") || die "STA wireless byte proof failed"
        ap_bytes=$(counter_proof "$dir/before/ap-peer" "$dir/after/ap-peer" "$peer" "$ap_field" "$bytes") || die "AP wireless byte proof failed"
        jq -n --argjson sta "$sta_bytes" --argjson ap "$ap_bytes" '{sta_wireless_delta:$sta,ap_wireless_delta:$ap}' >"$dir/path-proof.json"
        wyse "$sta" "$client" "$server" >"$dir/ping-after.txt" <<'REMOTE'
timeout 20 ping -n -4 -I "$2" -c 10 -i 0.2 -W 1 "$3"
REMOTE
    done
done
# Retain individual results; summarize direction and sample number without
# averaging away variability or inferring native-driver acceptance.
for ((rep=1;rep<=repeats;rep++)); do
    for direction in upload download; do
        jq --arg direction "$direction" --argjson repetition "$rep"           '. + {direction:$direction,repetition:$repetition}' "$out/$rep-$direction/result.json"
    done
done | jq -s '.' >"$out/summary.json"
date -u -Is >"$out/end-utc"
printf '%s\n' measured >"$out/status"
