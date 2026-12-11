#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run only under a Wave7+Wyse campaign hardware-run lease.
set -euo pipefail
[[ $# == 10 ]]
out=$1
receipt=$2
object=$3
collector=$4
shift 4
profile=$1
iface=$2
address=$3
peer=$4
bssid=$5
freq=$6
capture="$(dirname "$0")/../../physical-wireless/wyse-txs-capture-root.sh"
[[ -s $receipt && -f $object && -f $collector && -f $capture ]]
[[ $profile == Wave7-MLO-Lab && $iface == wlp2s0 ]]
[[ $address =~ ^192\.168\.76\.[0-9]+$ && $peer == 192.168.76.1 ]]
[[ $bssid =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ && $freq == 2412 ]]
mkdir -p "$out"
out=$(mktemp -d "$out/txfree-XXXXXXXX")
cp "$receipt" "$out/lease.txt"
remote=$(ssh acer "ssh wyse-eth 'mktemp -d /home/jan/analysis/mt7925-txfree-XXXXXXXX'")
[[ $remote =~ ^/home/jan/analysis/mt7925-txfree-[a-zA-Z0-9]+$ ]]
cleanup() {
    local rc=$?
    trap - EXIT
    ssh acer "ssh wyse-eth 'sudo -n tar -C $remote --exclude=./packets.bpf.o --exclude=./capture.o --exclude=./capture -cf - .'" | tar -xf - -C "$out" || rc=1
    ssh acer "ssh wyse-eth 'sudo -n rm -rf -- $remote'" || rc=1
    printf '%s\n' "$out"
    if ((rc == 0)); then printf 'measured-and-restored\n' > "$out/status"; fi
    exit "$rc"
}
trap cleanup EXIT
printf 'incomplete\n' > "$out/status"
for file in "$object" "$collector" "$capture"; do
    ssh acer "ssh wyse-eth 'cat > $remote/$(basename "$file")'" < "$file"
done
sha256sum "$object" "$collector" "$capture" > "$out/local-inputs.sha256"
ssh acer "ssh wyse-eth 'sudo -n bash -s -- $remote $profile $iface $address $peer $bssid $freq'" <<'REMOTE' > "$out/remote.log" 2>&1
set -euo pipefail
cd "$1"
shift
cap=
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -n $cap ]]; then
        kill -INT "$cap" 2>/dev/null || true
        wait "$cap" || rc=1
    fi
    echo END_STATE
    iw dev wlp2s0 link
    ip -4 route
    cat /sys/module/mt7925_common/srcversion
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 143' TERM HUP
trap 'exit 130' INT
[[ $(uname -r) == 7.4.0-rc1-2-cachyos-rc ]]
[[ $(cat /sys/module/mt7925_common/srcversion) == DB4C3E1671DC2EA009803A0 ]]
[[ $(cat /sys/class/net/eno1/carrier) == 1 ]]
[[ $(iw dev wlp2s0 link) == 'Not connected.' ]]
sha256sum packets.bpf.o capture.o wyse-txs-capture-root.sh
# Link the already compiled object; no compiler invocation on Wyse.
cc capture.o -lbpf -o capture
./capture packets.bpf.o packets.raw > collector.log 2>&1 & cap=$!
for ((i=0;i<100;i++)); do
    kill -0 "$cap"
    if rg -q '^READY$' collector.log; then break; fi
    sleep .1
done
rg -q '^READY$' collector.log
bash wyse-txs-capture-root.sh "$@" > trace.txt 2>&1
kill -INT "$cap"
wait "$cap"
cap=
cat collector.log
[[ $(iw dev wlp2s0 link) == 'Not connected.' ]]
REMOTE
