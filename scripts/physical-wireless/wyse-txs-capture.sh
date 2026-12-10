#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run under a campaign hardware lease for Wyse and its stock AP peer.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
[[ $# == 6 ]] || die "Usage: $0 OUTPUT_ROOT LEASE_RECEIPT PROFILE INTERFACE UNUSED_IPV4 PEER_IPV4"
root=$1
receipt=$2
profile=$3
iface=$4
address=$5
peer=$6
safe_args "$profile" "$iface" "$address" "$peer"
ipv4 "$address" && ipv4 "$peer" || die "Invalid IPv4 address"
[[ "$address" != "$peer" && "${address%.*}" == "${peer%.*}" ]] || die "Expected distinct addresses on the lab /24"
[[ -s $receipt ]] || die "Missing hardware lease receipt"
mkdir -p "$root"
out=$(mktemp -d "$root/txs-XXXXXXXX")
cp "$receipt" "$out/lease.txt"
printf 'incomplete\n' > "$out/status"
wyse "$profile" "$iface" "$address" "$peer" <<'REMOTE' | tee "$out/capture.txt"
set -euo pipefail
sudo -n bash -s -- "$@" <<'ROOT'
set -euo pipefail
profile=$1
iface=$2
address=$3
peer=$4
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
rg -q '^mt7925_mac_add_txs ' "$tracefs/available_filter_functions"
mkdir "$instance"
registered=0
cloned=0
assigned=0
cleanup() {
    local result=$?
    set +e
    echo 0 > "$instance/tracing_on" || result=1
    if ((registered)); then
        echo 0 > "$instance/events/$group/record/enable" || result=1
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
    if ((registered)); then
        printf -- '-:%s/record\n' "$group" >> "$tracefs/kprobe_events" || result=1
    fi
    echo RESTORED
    iw dev "$iface" link
    ip -4 route
    [[ "$(iw dev "$iface" link)" == "Not connected." ]] || result=1
    [[ "$(ip -4 route)" == "$before_route" ]] || result=1
    [[ "$(ip -4 -o addr show dev "$iface")" == "$before_address" ]] || result=1
    if rg -q "$group/record" "$tracefs/kprobe_events"; then result=1; fi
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
# The exact pinned mt7925 handler receives a pointer to a 48-byte record
# as argument two. Capture the original words before the C owner checks.
probe="p:$group/record mt7925_mac_add_txs"
for ((i=0;i<12;i++)); do
    probe+=" w$i=+$((4*i))(\$arg2):x32"
done
printf '%s\n' "$probe" >> "$tracefs/kprobe_events"
registered=1
cat "$instance/events/$group/record/format"
echo 1 > "$instance/events/$group/record/enable"
echo 1 > "$instance/tracing_on"
nmcli connection clone "$profile" "$temp"
cloned=1
nmcli connection modify "$temp" connection.autoconnect no ipv4.method disabled ipv6.method disabled
nmcli -w 30 connection up id "$temp" ifname "$iface"
echo CONNECTED
iw dev "$iface" link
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
iw dev "$iface" link
iw dev "$iface" station dump
echo 0 > "$instance/tracing_on"
ROOT
REMOTE
printf 'measured-and-restored\n' > "$out/status"
printf '%s\n' "$out"
