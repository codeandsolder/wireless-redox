#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
source "$(dirname -- "$0")/lib.sh"
[[ $# == 1 ]] || die "Usage: self-test.sh EXISTING_SCRATCH"
scratch=$(mktemp -d "$1/physical-harness-selftest.XXXXXXXX")
trap 'stop_server; rm -rf -- "$scratch"' EXIT
cd "$scratch"
must_fail() { if "$@"; then die "Unexpected success: $*"; fi; }
for address in 0.0.0.0 192.168.76.2 255.255.255.255; do ipv4 "$address"; done
for address in 256.0.0.0 192.168.1 1.2.3.4.5 01.2.3.4 '1.2.3.4;echo'; do must_fail ipv4 "$address"; done
for number in 0 01 000000 100000 -1; do must_fail uint "$number"; done
for name in 'lo;id' "\$(id)" '-option' 'has space'; do must_fail token "$name"; done
printf '%s\n' '[{"dev":"wlp2s0","from":"192.168.76.40"}]' >route
route_matches wlp2s0 192.168.76.40 route
must_fail route_matches eno1 192.168.76.40 route
must_fail route_matches wlp2s0 192.168.76.41 route
printf '%s\n' '[{"dev":"wlp2s0","prefsrc":"192.168.76.40"},{"dev":"eno1","prefsrc":"192.168.76.40"}]' >route
must_fail route_matches wlp2s0 192.168.76.40 route
printf '%s\n' '[{"ifname":"wlp2s0","addr_info":[{"family":"inet","local":"192.168.76.40"}]}]' >addr
source_address wlp2s0 192.168.76.40 addr
must_fail source_address eno1 192.168.76.40 addr
must_fail source_address wlp2s0 192.168.76.41 addr
printf '\tchannel 5 (5975 MHz), width: 160 MHz, center1: 6025 MHz\n' >info
single_link info 5975 160
must_fail single_link info 5975 80
must_fail single_link info 2412 160
printf 'MLD with links:\n - link ID 0\n' >>info
must_fail single_link info 5975 160
peer=aa:bb:cc:dd:ee:ff
printf 'Station %s (on wlp2s0)\n\trx bytes: 100\n\ttx bytes: 200\n' "$peer" >before
printf 'Station %s (on wlp2s0)\n\trx bytes: 1000\n\ttx bytes: 2200\n' "$peer" >after
[[ $(counter_proof before after "$peer" 1 1000) == 900 ]]
[[ $(counter_proof before after "$peer" 2 2100) == 2000 ]]
must_fail counter_proof before after "$peer" 1 1100
must_fail counter_proof after before "$peer" 1 1
must_fail counter_proof before after bb:bb:bb:bb:bb:bb 1 1
cat before >>after
must_fail counter_proof before after "$peer" 1 1
printf '{"error":"failed"}\n' >bad.json
must_fail iperf_result bad.json 5
# Actual process lifecycle and interface-bound traffic on loopback; not RF.
port=55273
while [[ -n $(ss -H -ltn "sport = :$port") ]]; do
    ((port+=1)); ((port<=55300)) || die "No selftest port available"
done
for direction in upload download; do
    start_server 127.0.0.1 lo "$port" 20 "$direction-server.json"
    args=(-4 -c 127.0.0.1 -B 127.0.0.2 --bind-dev lo -t 5 -P 1 -p "$port" -J --connect-timeout 5000)
    if [[ $direction == download ]]; then args+=(-R); fi
    timeout 15 iperf3 "${args[@]}" >"$direction-client.json"
    wait "$server_pid"
    server_pid=
    connection_matches 127.0.0.2 127.0.0.1 "$port" "$direction-client.json"
    must_fail connection_matches 127.0.0.3 127.0.0.1 "$port" "$direction-client.json"
    iperf_result "$direction-client.json" 5 | jq -e '.received_bytes>0' >/dev/null
done
printf 'PASS: input, route, single-link, counter and real bidirectional loopback lifecycle tests\n'
