#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run on Asus; the management path is deliberately separate from test traffic.
set -euo pipefail
umask 077
source "$(dirname -- "$0")/lib.sh"
usage() {
    cat <<'USAGE'
Usage:
  measure.sh inventory OUTPUT_ROOT
  measure.sh run OUTPUT_ROOT LEASE_RECEIPT AP_IF STA_IF STA_IP SERVER_IF SERVER_IP BSSID FREQ_MHZ WIDTH_MHZ SECONDS STREAMS REPEATS PORT
Requires already configured single-link AP and associated station with the
exact test IPv4 address. Does not change network configuration or modules.
LEASE_RECEIPT is the operator/coordinator's recorded exclusive test lease.
The caller owns configuration and restoration under that lease.
USAGE
}
[[ $# -ge 2 ]] || { usage; exit 2; }
mode=$1
root=$2
shift 2
[[ $mode == inventory || $mode == run ]] || { usage; exit 2; }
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
sha256sum "$(dirname -- "$0")/measure.sh" "$(dirname -- "$0")/lib.sh" >"$out/harness-sha256"
{
    uname -a
    iperf3 --version
    ip -j address show
    ip -j route show table all
    cat /proc/cmdline
    cat /proc/stat
    for p in /sys/class/net/*/speed; do printf '%s ' "$p"; cat "$p" 2>/dev/null || true; done
} >"$out/asus-inventory.txt"
wave >"$out/wave-inventory.txt" <<'REMOTE'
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
for m in /lib/modules/"$(uname -r)"/ath12k*.ko /lib/modules/"$(uname -r)"/mac80211.ko /lib/modules/"$(uname -r)"/cfg80211.ko; do
    [ ! -f "$m" ] || sha256sum "$m"
done
logread | grep -Ei 'ath12k.*(firmware|board|qmi|fw_version)' || true
REMOTE
wyse >"$out/wyse-inventory.txt" <<'REMOTE'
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
for m in mt7925e mt7925_common mt792x_lib mt76_connac_lib mt76 mac80211 cfg80211; do
    modinfo "$m"
    p=$(modinfo -n "$m"); [ ! -f "$p" ] || sha256sum "$p"
done
find -L /usr/lib/firmware/mediatek -type f -iname '*7925*' -exec sha256sum {} \;
journalctl -k -b --no-pager 2>/dev/null | grep -Ei 'mt7925.*(firmware|version|build time)' || true
REMOTE
if [[ $mode == inventory ]]; then
    [[ $# == 0 ]] || die "Unexpected inventory arguments"
    printf '%s\n' inventory-only >"$out/status"
    exit 0
fi
[[ $# == 13 ]] || { usage; exit 2; }
lease=$1; ap=$2; sta=$3; client=$4; server_if=$5; server=$6
bssid=${7,,}; freq=$8; width=$9; seconds=${10}; streams=${11}; repeats=${12}; port=${13}
[[ -s $lease && -f $lease ]] || die "Exclusive lease receipt required"
safe_args "$ap" "$sta" "$server_if" "$bssid" "$freq" "$width"
ipv4 "$client" && ipv4 "$server" && [[ $client != "$server" ]] || die "Invalid/distinct IPv4 endpoints required"
[[ $bssid =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die "Invalid BSSID"
for n in "$freq" "$width" "$seconds" "$streams" "$repeats" "$port"; do uint "$n" || die "Invalid numeric test parameter"; done
(( seconds >= 5 && seconds <= 120 && streams <= 32 && repeats <= 20 && port >= 1024 && port <= 65535 )) || die "Test parameters outside allowed bounds"
cp -- "$lease" "$out/lease-receipt.txt"
# Operator owns lease verification. The local lock prevents two harness runs
# on this Asus instance; all physical workers must honor the external lease.
exec 9>"$root/physical-test.lock"
flock -n 9 || die "Another harness run holds the physical test lock"
printf 'ap=%s\nstation=%s\nclient=%s\nserver_if=%s\nserver=%s\nbssid=%s\nfreq=%s\nwidth=%s\nseconds=%s\nstreams=%s\nrepeats=%s\nport=%s\n' "$ap" "$sta" "$client" "$server_if" "$server" "$bssid" "$freq" "$width" "$seconds" "$streams" "$repeats" "$port" >"$out/parameters"
wave "$ap" >"$out/ap-info" <<'REMOTE'
iw dev "$1" info
REMOTE
single_link "$out/ap-info" "$freq" "$width" || die "AP is not the expected single-link channel"
[[ $(awk '$1=="addr" { print tolower($2) }' "$out/ap-info") == "$bssid" ]] || die "Wrong AP address"
wyse "$sta" >"$out/sta-info" <<'REMOTE'
iw dev "$1" info
REMOTE
single_link "$out/sta-info" "$freq" "$width" || die "Station is not on expected single-link channel"
peer=$(awk '$1=="addr" { print tolower($2) }' "$out/sta-info")
[[ $peer =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] || die "Unknown station address"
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
    wave "$ap" >"$dir/ap-info" <<'REMOTE'
iw dev "$1" info
REMOTE
    single_link "$dir/ap-info" "$freq" "$width" || die "AP channel or link mode changed"
    wyse "$sta" >"$dir/sta-info" <<'REMOTE'
iw dev "$1" info
REMOTE
    single_link "$dir/sta-info" "$freq" "$width" || die "Station channel or link mode changed"
    [[ $(awk '$1=="addr" { print tolower($2) }' "$dir/sta-info") == "$peer" ]] || die "Station address changed"
    wyse "$sta" "$client" "$server" >"$dir/client-route.json" <<'REMOTE'
set -eu
ip -j -4 route get "$3" from "$2"
REMOTE
    route_matches "$sta" "$client" "$dir/client-route.json" || die "Client route is not Wi-Fi"
    ip -j -4 route get "$client" from "$server" >"$dir/server-route.json"
    route_matches "$server_if" "$server" "$dir/server-route.json" || die "Server route is not designated wired interface"
    wyse "$sta" >"$dir/client-link" <<'REMOTE'
iw dev "$1" link
REMOTE
    rg -qi "^Connected to ${bssid}[[:space:]]" "$dir/client-link" || die "Station not associated to expected BSSID"
    rg -q "^[[:space:]]*freq: ${freq}(\\.0+)?$" "$dir/client-link" || die "Station frequency changed"
    ! rg -qi 'MLD with links:|^[[:space:]]*(- )?link ID[[:space:]]' "$dir/client-link" || die "MLO association is not a single-link baseline"
    wave "$ap" "$peer" >"$dir/ap-peer" <<'REMOTE'
iw dev "$1" station get "$2"
REMOTE
    station_counters "$dir/ap-peer" "$peer" >/dev/null || die "AP peer absent or counters unavailable"
}
snapshot() {
    local dir=$1
    mkdir "$dir"
    check_path "$dir"
    wyse "$sta" "$bssid" >"$dir/sta-peer" <<'REMOTE'
iw dev "$1" station get "$2"
REMOTE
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
        connection_matches "$client" "$server" "$port" "$dir/client.json" || die "iperf client socket endpoints mismatch"
        iperf_result "$dir/client.json" "$seconds" >"$dir/result.json"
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
