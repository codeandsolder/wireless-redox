#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
source "$(dirname -- "$0")/lib.sh"
source "$(dirname -- "$0")/module-inventory.sh"
source "$(dirname -- "$0")/security.sh"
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
# Security evidence must come from the negotiated connection and both peers,
# not advertised AP capabilities or configured profile security.
security_expectation SAE CCMP CCMP yes
security_expectation WPA2-EAP GCMP-256 CCMP no
must_fail security_expectation NONE CCMP CCMP yes
must_fail security_expectation SAE TKIP CCMP yes
must_fail security_expectation SAE CCMP NONE yes
must_fail security_expectation SAE CCMP CCMP unknown
printf "Station %s (on wlp2s0)\n\tauthorized:\tyes\n\tauthenticated:\tyes\n\tassociated:\tyes\n\tMFP:\tyes\n" "$peer" >secure-peer
station_security_matches secure-peer "$peer" wlp2s0 yes
must_fail station_security_matches secure-peer bb:bb:cc:dd:ee:ff wlp2s0 yes
must_fail station_security_matches secure-peer "$peer" eno1 yes
must_fail station_security_matches secure-peer "$peer" wlp2s0 no
for flag in authorized authenticated associated MFP; do
    sed "/^[[:space:]]*$flag:/d" secure-peer >bad-peer
    must_fail station_security_matches bad-peer "$peer" wlp2s0 yes
    sed "/^[[:space:]]*$flag:/s/yes/no/" secure-peer >bad-peer
    must_fail station_security_matches bad-peer "$peer" wlp2s0 yes
    { cat secure-peer; printf "\t%s:\tyes\n" "$flag"; } >bad-peer
    must_fail station_security_matches bad-peer "$peer" wlp2s0 yes
done
cat secure-peer secure-peer >bad-peer
must_fail station_security_matches bad-peer "$peer" wlp2s0 yes
sed "/^[[:space:]]*MFP:/s/yes/no/" secure-peer >no-pmf-peer
station_security_matches no-pmf-peer "$peer" wlp2s0 no
[[ -z $(station_association_timestamp secure-peer) ]]
{ cat secure-peer; printf '\tassociated at [boottime]:\t421.301s\n'; } >timestamp-peer
[[ $(station_association_timestamp timestamp-peer) == 421.301s ]]
{ cat timestamp-peer; printf '\tassociated at [boottime]:\t421.301s\n'; } >bad-timestamp-peer
must_fail station_association_timestamp bad-timestamp-peer
sed 's/421.301s/invalid/' timestamp-peer >bad-timestamp-peer
must_fail station_association_timestamp bad-timestamp-peer
printf "bssid=%s\naddress=11:22:33:44:55:66\nfreq=5975\nwpa_state=COMPLETED\nkey_mgmt=SAE\npairwise_cipher=CCMP\ngroup_cipher=CCMP\n" "$peer" >secure-status
status_matches() { supplicant_security_matches "$1" "$peer" 11:22:33:44:55:66 5975 SAE CCMP CCMP; }
status_matches secure-status
must_fail supplicant_security_matches secure-status "$peer" 11:22:33:44:55:77 5975 SAE CCMP CCMP
must_fail supplicant_security_matches secure-status "$peer" 11:22:33:44:55:66 2412 SAE CCMP CCMP
for field in bssid address freq wpa_state key_mgmt pairwise_cipher group_cipher; do
    sed "/^$field=/d" secure-status >bad-status
    must_fail status_matches bad-status
    sed "/^$field=/s/=.*/=wrong/" secure-status >bad-status
    must_fail status_matches bad-status
    { cat secure-status; sed -n "/^$field=/p" secure-status; } >bad-status
    must_fail status_matches bad-status
done
printf "wpa_state=4WAY_HANDSHAKE\n" >bad-status
must_fail status_matches bad-status
sed "s/^wpa_state=COMPLETED$/wpa_state=4WAY_HANDSHAKE/" secure-status >bad-status
must_fail status_matches bad-status
sed "s/^key_mgmt=SAE$/key_mgmt=NONE/; s/^pairwise_cipher=CCMP$/pairwise_cipher=NONE/" secure-status >bad-status
must_fail status_matches bad-status

# Module inventory must work on a kernel that does not contain stock drivers.
mkdir -p fixture/sys/wireless_mt7925_native/notes fixture/sys/cfg80211 fixture/installed/kernel
printf "wireless_mt7925_native 123 0 - Live 0x0\n" >fixture/modules
printf "live\n" >fixture/sys/wireless_mt7925_native/initstate
printf "native-src\n" >fixture/sys/wireless_mt7925_native/srcversion
printf "\001\002\003" >fixture/sys/wireless_mt7925_native/notes/.note.gnu.build-id
printf "stock on disk, not loaded\n" >fixture/installed/kernel/mt7925e.ko.zst
printf "native installed candidate A\n" >fixture/installed/kernel/wireless_mt7925-native.ko.xz
printf "native installed candidate B\n" >fixture/installed/wireless-mt7925-native.ko
mkdir -p fixture/other-tree
printf "candidate reached through installed symlink\n" >fixture/other-tree/external-module
printf "not installed\n" >fixture/other-tree/wireless_mt7925_native.ko
ln -s ../../other-tree/external-module fixture/installed/kernel/wireless_mt7925_native.ko
ln -s ../other-tree fixture/installed/build
wireless_module_inventory fixture/modules fixture/sys fixture/installed >native-inventory
rg -qx "module=wireless_mt7925_native presence=loaded" native-inventory
rg -qx "module=cfg80211 presence=sysfs-only" native-inventory
rg -qx "runtime_srcversion=native-src" native-inventory
note_hash=$(sha256sum fixture/sys/wireless_mt7925_native/notes/.note.gnu.build-id)
rg -Fxq "runtime_build_id_note_sha256=${note_hash%% *}" native-inventory
for candidate in fixture/installed/kernel/wireless_mt7925-native.ko.xz fixture/installed/wireless-mt7925-native.ko fixture/installed/kernel/wireless_mt7925_native.ko; do
    rg -Fxq "installed_candidate_sha256=$(sha256sum "$(pwd -P)/$candidate")" native-inventory
done
must_fail rg -q "mt7925e" native-inventory
must_fail rg -q "/fixture/installed/build/" native-inventory
rg -qx "runtime_version=unavailable" native-inventory
# A manually inserted native module can have no installed copy at all.
rm fixture/installed/kernel/wireless_mt7925-native.ko.xz fixture/installed/wireless-mt7925-native.ko fixture/installed/kernel/wireless_mt7925_native.ko
wireless_module_inventory fixture/modules fixture/sys fixture/installed >manual-inventory
rg -qx "module=wireless_mt7925_native presence=loaded" manual-inventory
rg -qx "installed_candidates=none" manual-inventory
must_fail rg -q "installed_candidate_sha256=" manual-inventory
# Native Wave7 must not be mistaken for an on-disk stock module.
mkdir -p fixture/wave-sys/wireless_ath12k_native fixture/wave-installed
printf "wireless_ath12k_native 42 0 - Live 0x0\n" >fixture/wave-modules
printf "native Wave7 module\n" >fixture/wave-installed/wireless_ath12k_native.ko
printf "old stock package\n" >fixture/wave-installed/ath12k.ko
wireless_module_inventory fixture/wave-modules fixture/wave-sys fixture/wave-installed >wave-native-inventory
rg -qx "module=wireless_ath12k_native presence=loaded" wave-native-inventory
rg -Fxq "installed_candidate_sha256=$(sha256sum "$(readlink -f fixture/wave-installed/wireless_ath12k_native.ko)")" wave-native-inventory
must_fail rg -q "^module=ath12k|/ath12k\.ko" wave-native-inventory
# Stock module collection remains intact, including a compressed module file.
rm -r fixture/sys/wireless_mt7925_native
printf "mt7925e 123 0 - Live 0x0\nath12k 123 0 - Live 0x0\n" >fixture/modules
mkdir -p fixture/sys/mt7925e fixture/sys/ath12k
printf "stock wave7 module\n" >fixture/installed/kernel/ath12k.ko
wireless_module_inventory fixture/modules fixture/sys fixture/installed >stock-inventory
rg -qx "module=mt7925e presence=loaded" stock-inventory
rg -qx "module=ath12k presence=loaded" stock-inventory
for candidate in fixture/installed/kernel/mt7925e.ko.zst fixture/installed/kernel/ath12k.ko; do
    rg -Fxq "installed_candidate_sha256=$(sha256sum "$(pwd -P)/$candidate")" stock-inventory
done
must_fail rg -q "wireless_mt7925_native" stock-inventory
wireless_module_inventory fixture/modules fixture/sys fixture/nonexistent >missing-installed
rg -qx "installed_candidates=unavailable" missing-installed
must_fail wireless_module_inventory fixture/missing-proc-modules fixture/sys fixture/installed
printf "unrelated 123 0 - Live 0x0\n" >fixture/modules
mkdir fixture/empty-sys
wireless_module_inventory fixture/modules fixture/empty-sys fixture/installed >no-wireless
rg -qx "wireless_modules=none-observed" no-wireless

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
printf 'PASS: input, route, single-link, counter, negotiated security, module inventory and real bidirectional loopback lifecycle tests\n'
