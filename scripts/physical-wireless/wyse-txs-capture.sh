#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run under a campaign hardware lease for Wyse and its stock AP peer.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
[[ $# == 6 || $# == 8 ]] || die "Usage: $0 OUTPUT_ROOT LEASE_RECEIPT PROFILE INTERFACE UNUSED_IPV4 PEER_IPV4 [2.4_GHZ_BSSID EXPECTED_MHZ]"
root=$1
receipt=$2
profile=$3
iface=$4
address=$5
peer=$6
bssid=${7:-none}
freq=${8:-none}
if [[ $# == 8 ]]; then
    [[ $bssid =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || die "Invalid BSSID"
    [[ $freq =~ ^[0-9]{4}$ ]] && ((freq >= 2400 && freq <= 2500)) || die "Expected 2.4 GHz frequency in MHz"
    bssid=${bssid,,}
fi
safe_args "$profile" "$iface" "$address" "$peer"
ipv4 "$address" && ipv4 "$peer" || die "Invalid IPv4 address"
[[ "$address" != "$peer" && "${address%.*}" == "${peer%.*}" ]] || die "Expected distinct addresses on the lab /24"
[[ -s $receipt ]] || die "Missing hardware lease receipt"
mkdir -p "$root"
out=$(mktemp -d "$root/txs-XXXXXXXX")
cp "$receipt" "$out/lease.txt"
printf 'incomplete\n' > "$out/status"
wyse "$profile" "$iface" "$address" "$peer" "$bssid" "$freq" <<'REMOTE' | tee "$out/capture.txt"
set -euo pipefail
sudo -n bash -s -- "$@" <<'ROOT'
set -euo pipefail
profile=$1
iface=$2
address=$3
peer=$4
bssid=$5
freq=$6
tracefs=/sys/kernel/tracing
group=wr_txs_${BASHPID}
instance="$tracefs/instances/$group"
temp="$group"
connection=$(nmcli -g GENERAL.CONNECTION device show "$iface")
[[ -z $connection || $connection == -- ]]
[[ "$(iw dev "$iface" link)" == "Not connected." ]]
[[ "$(nmcli -g connection.autoconnect,ipv4.never-default,ipv6.never-default connection show "$profile")" == $'no\nyes\nyes' ]]
if nmcli -g connection.id connection show "$temp" >/dev/null 2>&1; then
    echo "Temporary profile already exists" >&2
    exit 1
fi
before_route=$(ip -4 route)
before_address=$(ip -4 -o addr show dev "$iface")
echo BEFORE
uname -r
iw dev "$iface" link
printf '%s\n' "$before_route"
modinfo -F srcversion mt7925_common
for symbol in mt7925_mac_add_txs mt7925_rx_check; do
    rg -q "^$symbol " "$tracefs/available_filter_functions"
done
mkdir "$instance"
registered=()
cloned=0
assigned=0
cleanup() {
    local result=$?
    set +e
    echo 0 > "$instance/tracing_on" || result=1
    if ((${#registered[@]})); then
        for event in "${registered[@]}"; do
            echo 0 > "$instance/events/$group/$event/enable" || result=1
        done
        echo TRACE
        cat "$instance/trace" || result=1
        echo 'TRACE END'
        awk '/entries-in-buffer\/entries-written:/ {
            split($3, n, "/"); found=1
            if (n[1]+0 == 0 || n[1] != n[2]) exit 1
        } END { if (!found) exit 1 }' "$instance/trace" || result=1
        rg -q ': record: ' "$instance/trace" || result=1
    fi
    if ((assigned)); then
        ip address del "$address/24" dev "$iface" || result=1
    fi
    if ((cloned)); then
        if [[ $(nmcli -g GENERAL.CONNECTION device show "$iface") == "$temp" ]]; then
            nmcli -w 10 connection down id "$temp" || result=1
        fi
        nmcli connection delete id "$temp" || result=1
    fi
    rmdir "$instance" || result=1
    for event in "${registered[@]}"; do
        printf -- '-:%s/%s\n' "$group" "$event" >> "$tracefs/kprobe_events" || result=1
    done
    echo RESTORED
    iw dev "$iface" link
    ip -4 route
    [[ "$(iw dev "$iface" link)" == "Not connected." ]] || result=1
    [[ "$(ip -4 route)" == "$before_route" ]] || result=1
    [[ "$(ip -4 -o addr show dev "$iface")" == "$before_address" ]] || result=1
    if rg -q "$group/" "$tracefs/kprobe_events"; then result=1; fi
    if [[ -e "$instance" ]]; then result=1; fi
    if nmcli -g connection.id connection show "$temp" >/dev/null 2>&1; then result=1; fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
echo 0 > "$instance/tracing_on"
echo mono > "$instance/trace_clock"
# Observe the original raw DMA extent and delimit each RX check.
# A handler invocation outside a matching raw RX check is not proof of
# a 48-byte record: the stock skb path uses different framing.
echo 1024 > "$instance/buffer_size_kb"
register() {
    local event=$1 probe=$2
    printf '%s\n' "$probe" >> "$tracefs/kprobe_events"
    registered+=("$event")
    cat "$instance/events/$group/$event/format"
}
register rx "p:$group/rx mt7925_rx_check buffer=\$arg2:x64 len=\$arg3:u32 h0=+0(\$arg2):x32"
register rx_end "r:$group/rx_end mt7925_rx_check accepted=\$retval:u8"
probe="p:$group/record mt7925_mac_add_txs address=\$arg2:x64"
for ((i=0;i<12;i++)); do
    probe+=" w$i=+$((4*i))(\$arg2):x32"
done
register record "$probe"
for event in "${registered[@]}"; do
    echo 1 > "$instance/events/$group/$event/enable"
done
echo 1 > "$instance/tracing_on"
nmcli connection clone "$profile" "$temp"
cloned=1
nmcli connection modify "$temp" connection.autoconnect no ipv4.method disabled ipv6.method disabled
if [[ $bssid != none ]]; then
    nmcli connection modify "$temp" 802-11-wireless.band bg 802-11-wireless.bssid "$bssid"
fi
nmcli -w 30 connection up id "$temp" ifname "$iface"
echo CONNECTED
observe_link() {
    local link
    link=$(iw dev "$iface" link)
    printf '%s\n' "$link"
    iw dev "$iface" info
    if [[ $bssid != none ]]; then
        # A single active link can belong to an MLD. Reject any additional
        # active link or different link BSSID rather than rejecting MLO
        # identity itself. Require exactly one observed frequency.
        awk -v bssid="$bssid" -v freq="$freq" '
          $1=="Connected" && $2=="to" { connected++; peer=tolower($3) }
          $1=="Link" && $3=="BSSID" { links++; if (tolower($4)!=bssid) bad=1 }
          $1=="freq:" { frequencies++; if ($2+0!=freq) bad=1 }
          END { exit (bad || connected!=1 || links>1 || frequencies!=1 || (links==0 && peer!=bssid)) }
        ' <<< "$link"
    fi
}
observe_link
iw dev "$iface" station dump
arping -D -I "$iface" -c 3 -w 4 "$address"
ip address add "$address/24" dev "$iface"
assigned=1
route=$(ip -4 route get "$peer" oif "$iface")
printf '%s\n' "$route"
[[ " $route " == *" dev $iface "* && " $route " == *" src $address "* ]]
echo BEGIN_SMALL_PINGS > "$instance/trace_marker"
ping -I "$iface" -c 30 -i 0.15 -W 1 "$peer"
echo BEGIN_LARGE_PINGS > "$instance/trace_marker"
ping -I "$iface" -c 30 -i 0.15 -W 1 -s 1400 "$peer"
echo END_PINGS > "$instance/trace_marker"
observe_link
iw dev "$iface" station dump
echo 0 > "$instance/tracing_on"
ROOT
REMOTE
printf 'measured-and-restored\n' > "$out/status"
printf '%s\n' "$out"
