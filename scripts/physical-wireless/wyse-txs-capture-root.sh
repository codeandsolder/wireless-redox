#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Execute as root on the leased Wyse.
set -euo pipefail
[[ $# == 6 && $(id -u) == 0 ]]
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
printf "runtime_srcversion=%s\n" "$(cat /sys/module/mt7925_common/srcversion)"
printf "installed_srcversion=%s\n" "$(modinfo -F srcversion mt7925_common)"
for symbol in mt7925_mac_add_txs mt7925_rx_check; do
    rg -q "^$symbol " "$tracefs/available_filter_functions"
done
mkdir "$instance"
registered=()
extra=()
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
        for event in "${extra[@]}"; do
            echo 0 > "$instance/events/mt7925_lab/$event/enable" || result=1
        done
        echo PROBE_PROFILE
        awk -v group="${group}_" 'index($1,group)==1 { print }' "$tracefs/kprobe_profile" || result=1
        echo TRACE_CLOCK "$(cat "$instance/trace_clock")"
        echo TRACE_STATS
        for cpu in "$instance"/per_cpu/cpu*/stats; do cat "$cpu" || result=1; done
        echo TRACE
        cat "$instance/trace" || result=1
        echo 'TRACE END'
        awk '/entries-in-buffer\/entries-written:/ {
            split($3, n, "/"); found=1
            if (n[1]+0 == 0 || n[1] != n[2]) exit 1
        } END { if (!found) exit 1 }' "$instance/trace" || result=1
        rg -q ": ${group}_record: " "$instance/trace" || result=1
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
register "${group}_rx" "p:$group/${group}_rx mt7925_rx_check buffer=\$arg2:x64 len=\$arg3:u32 h0=+0(\$arg2):x32"
register "${group}_rx_end" "r:$group/${group}_rx_end mt7925_rx_check accepted=\$retval:u8"
probe="p:$group/${group}_record mt7925_mac_add_txs address=\$arg2:x64"
for ((i=0;i<12;i++)); do
    probe+=" w$i=+$((4*i))(\$arg2):x32"
done
register "${group}_record" "$probe"
for event in "${registered[@]}"; do
    echo 1 > "$instance/events/$group/$event/enable"
done
# An optional lab-reference build can provide exact descriptor requests
# and successful stock skb lookup; require both or neither.
if [[ -d "$instance/events/mt7925_lab/mt7925_lab_txs_request" ]]; then
    for event in mt7925_lab_txs_request mt7925_lab_txs_peer_data; do
        [[ -e "$instance/events/mt7925_lab/$event/enable" ]]
        extra+=("$event")
        cat "$instance/events/mt7925_lab/$event/format"
        echo 1 > "$instance/events/mt7925_lab/$event/enable"
    done
    cat /sys/module/mt7925_common/parameters/lab_aggregate_txs
fi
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
