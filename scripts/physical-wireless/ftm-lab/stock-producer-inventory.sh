#!/bin/bash
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
cd "${2:?exact lab inventory directory required}"
# Called exclusively by campaign.sh hardware-run, with Wyse and Asus leased.
# Fixed ordinary associated HT20 responder experiment; read-only host
# inventory, original stock firmware request and completion.
mode=normal; channel=6; freq=2437; frames="${1:-16}"; delta=255; mask=0; value=0
host_action=0; arm_idle=0; monitor=0; native_host=0
if [[ "$frames" == arm-idle || "$frames" == arm-idle-monitor ]]; then
    mode=$frames
    if [[ "$frames" == arm-idle-monitor ]]; then monitor=1; fi
    arm_idle=1; frames=1
    [[ $# == 3 ]]
elif [[ "$frames" == native-host-monitor || "$frames" == native-host-preload-monitor || "$frames" == native-host-burst-monitor ]]; then
    mode=$frames; native_host=1; monitor=1; host_action=1; frames=8; delta=100
    [[ $# == 5 && -r "$4" && -r "$5" ]]
elif [[ "$frames" == host || "$frames" == arm-host || "$frames" == arm-host-monitor ]]; then
    mode=$frames
    if [[ "$frames" == arm-host-monitor ]]; then monitor=1; arm_idle=1; elif [[ "$frames" == arm-host ]]; then arm_idle=1; fi
    host_action=1; frames=8; delta=100
    [[ $# == 5 && -r "$4" && -r "$5" ]]
elif [[ "$frames" == stock-monitor ]]; then
    monitor=1; frames=1; mode=stock-monitor
    [[ $# == 4 && -r "$4" ]]
else
    [[ "$frames" =~ ^([1-9]|[12][0-9]|3[01])$ ]]
    [[ $# == 3 || ( $# == 4 && -r "$4" ) ]]
fi
out=$(runuser -u jan -- mktemp -d "/home/jan/analysis/mt7925-ftm-20261207/hostapd-preparation/ap-test-XXXXXX")
echo "results: $out"; echo "$mode" >"$out/mode.txt"; printf "%s %s\n" "$mask" "$value" >"$out/route-parameters.txt"; printf "%s %s
" "$frames" "$delta" >"$out/ftm-parameters.txt"
sed "s/^channel=.*/channel=$channel/" hostapd.conf >"$out/hostapd.conf"
pid=""
remote=""
hostcap=0
hostmon=0
wyse(){ runuser -u jan -- ssh -o BatchMode=yes acer "ssh -o BatchMode=yes wyse-eth '$1'"; }
phy=$(wyse 'basename "$(readlink -f /sys/class/net/wlp2s0/phy80211)"')
[[ "$phy" =~ ^phy[0-9]+$ ]]
cleanup(){
 local cleanup_rc=$?
 trap - EXIT INT TERM
 set +e
 if [[ "$hostcap" == 1 ]]; then
   wyse "sudo -n kill -INT \$(cat $remote/capture.pid) 2>/dev/null || true; sleep 1"
   wyse "sudo -n cat $remote/host-rxd.bin" >"$out/host-rxd.bin" || cleanup_rc=1
   wyse "sudo -n cat $remote/host-rxd.log" >"$out/host-rxd.log" || cleanup_rc=1
 fi
 if [[ "$hostmon" == 1 ]]; then
   wyse "sudo -n iw dev ftmhost del" || cleanup_rc=1
 fi
 if [[ -n "$remote" ]]; then
   wyse "sudo -n rmmod ftm_active_fast 2>/dev/null || true; sudo -n rm -rf -- $remote"
 fi
 wyse 'sudo -n iw dev wlp2s0 disconnect; sudo -n nmcli dev set wlp2s0 managed yes'
 if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi
 nmcli dev set wlan0 managed no || cleanup_rc=1
 ip link set wlan0 down || cleanup_rc=1
 iw dev wlan0 set type managed || cleanup_rc=1
 nmcli dev set wlan0 managed yes || cleanup_rc=1
 sleep 2
 nmcli --wait 25 con up Monsanto ifname wlan0 || cleanup_rc=1
 chown -R jan:jan "$out"
 exit "$cleanup_rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
wyse 'sudo -n nmcli dev set wlp2s0 managed no; sudo -n ip link set wlp2s0 up; nmcli -t -f DEVICE,STATE dev' | tee "$out/wyse-pre.txt"
nmcli device disconnect wlan0
nmcli device set wlan0 managed no
sleep 2
ip link set wlan0 down
iw dev wlan0 set type __ap
/home/jan/tools/hostapd-ftm-2.12/bin/hostapd -dd "$out/hostapd.conf" >"$out/hostapd.log" 2>&1 &
pid=$!
for _ in {1..50}; do
 if rg -q AP-ENABLED "$out/hostapd.log" 2>/dev/null; then break; fi
 kill -0 "$pid"; sleep .2
done
rg -q AP-ENABLED "$out/hostapd.log" 2>/dev/null
sleep 2
iw dev wlan0 info | tee "$out/ap-info.txt"
for n in 1 2 3; do
 if wyse "sudo -n iw dev wlp2s0 scan freq $freq flush" >"$out/wyse-scan-$n.txt" 2>"$out/wyse-scan-$n.err"; then
   if rg -qi 'MT7925-FTM-Lab' "$out/wyse-scan-$n.txt"; then break; fi
 fi
 sleep 2
done
rg -n -i -C 6 '08:5b:d6:35:2e:2e|MT7925-FTM-Lab|FTM responder|Fine Timing' "$out"/wyse-scan-*.txt | head -90 || true
for n in 1 2 3; do
 wyse "sudo -n iw dev wlp2s0 connect -w MT7925-FTM-Lab $freq 08:5b:d6:35:2e:2e" 2>&1 | tee "$out/connect-$n.txt" || true
 sleep 1
 wyse 'iw dev wlp2s0 link' | tee "$out/link.txt"
 if rg -q 'Connected to 08:5b:d6:35:2e:2e' "$out/link.txt"; then break; fi
 sleep 1
done
iw dev wlan0 station dump | tee "$out/stations.txt"

rg -q 'Connected to 08:5b:d6:35:2e:2e' "$out/link.txt"
rg -q 'FTM Responder' "$out"/wyse-scan-*.txt
iw dev wlan0 ftm get_stats | tee "$out/responder-before.txt"
remote=$(wyse 'mktemp -d /home/jan/analysis/mt7925-ftm-active-XXXXXX')
[[ $remote =~ ^/home/jan/analysis/mt7925-ftm-active-[A-Za-z0-9]+$ ]]
module=${3:?exact built diagnostic module required}
runuser -u jan -- ssh -o BatchMode=yes acer "ssh wyse-eth 'cat > $remote/ftm_active_fast.ko'" <"$module"
expected=$(sha256sum "$module" | cut -d' ' -f1)
[[ "$expected" == "$(cat "$PWD/qualified-module.sha256")" ]]
actual=$(wyse "sha256sum $remote/ftm_active_fast.ko" | cut -d' ' -f1)
[[ $expected == "$actual" ]]
echo "$expected" >"$out/module-sha256.txt"
wyse "ethtool -i wlp2s0; sudo -n cat /sys/kernel/debug/ieee80211/$phy/mt76/runtime-pm; sudo -n cat /sys/kernel/debug/ieee80211/$phy/mt76/deep-sleep" | tee "$out/driver-before.txt"
rg -q 'firmware-version: ____000000-20260813113118' "$out/driver-before.txt"
wyse 'set -o pipefail; zstd -dc /usr/lib/firmware/mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin.zst | sha256sum; zstd -dc /usr/lib/firmware/mediatek/mt7925/WIFI_MT7925_PATCH_MCU_1_1_hdr.bin.zst | sha256sum' >"$out/firmware-sha256.txt"
[[ $(cat "$out/firmware-sha256.txt") == $'23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120  -\n8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1  -' ]]

wyse 'uname -r' | tee "$out/kernel.txt"
rg -qx '7.4.0-rc1-2-cachyos-rc' "$out/kernel.txt"
if [[ $monitor == 1 ]]; then
    wyse "test ! -e /sys/class/net/ftmhost && sudo -n iw phy $phy interface add ftmhost type monitor"
    hostmon=1
    wyse "sudo -n ip link set ftmhost up; iw dev ftmhost info" | tee "$out/monitor.txt"
fi
bpf=""
if [[ $host_action == 1 ]]; then
    bpf=$5
elif [[ $# == 4 ]]; then
    bpf=$4
fi
if [[ -n "$bpf" ]]; then
runuser -u jan -- ssh -o BatchMode=yes acer "ssh wyse-eth 'cat > $remote/ftm-rxd.bpf.o'" <"$bpf"
runuser -u jan -- ssh -o BatchMode=yes acer "ssh wyse-eth 'sudo -n bash -s -- $remote'" <<'CAPTURE'
set -eu
d=$1
nohup /home/jan/analysis/mt792x-20261202/diagnostic-capture/capture-v2 "$d/ftm-rxd.bpf.o" "$d/host-rxd.bin" >"$d/host-rxd.log" 2>&1 </dev/null &
echo $! >"$d/capture.pid"
CAPTURE
hostcap=1
for _ in {1..30}; do
 if wyse "sudo -n rg -q ^READY $remote/host-rxd.log"; then break; fi
 sleep .2
done
wyse "sudo -n rg -q ^READY $remote/host-rxd.log"
fi
if [[ $host_action == 1 ]]; then
helper=$4
runuser -u jan -- ssh -o BatchMode=yes acer "ssh wyse-eth 'cat > $remote/host-ftm-request.o'" <"$helper"
helper_sha=$(sha256sum "$helper" | cut -d' ' -f1)
[[ "$helper_sha" == "$(wyse "sha256sum $remote/host-ftm-request.o" | cut -d' ' -f1)" ]]
echo "$helper_sha" >"$out/host-helper-object-sha256.txt"
# Link the already sccache-compiled baseline object against the exact
# target userspace startup files and libnl. No compiler invocation on Wyse.
wyse "clang $remote/host-ftm-request.o -lnl-genl-3 -lnl-3 -o $remote/host-ftm-request"
wyse "readelf -n $remote/host-ftm-request" >"$out/host-helper-isa.txt"
rg -q "x86 ISA needed: x86-64-baseline$" "$out/host-helper-isa.txt"
wyse "sha256sum $remote/host-ftm-request" | cut -d' ' -f1 >"$out/host-helper-sha256.txt"
runuser -u jan -- ssh -o BatchMode=yes acer "ssh wyse-eth 'cat > $remote/run-host-action.sh'" <"$script_dir/run-host-action.sh"
wyse "bash $remote/run-host-action.sh $remote ${mode%-monitor}" | tee "$out/host-action.txt"
if [[ $arm_idle == 1 ]]; then
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/arm-receipt' >"$out/arm-receipt.bin"
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/arm-after' >"$out/arm-after.bin"
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/first-held' >"$out/first-held.bin"
fi
elif [[ $arm_idle == 1 ]]; then
    wyse "sudo -n insmod $remote/ftm_active_fast.ko arm_idle=1"
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/arm-receipt' >"$out/arm-receipt.bin"
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/arm-after' >"$out/arm-after.bin"
else
    wyse "sudo -n insmod $remote/ftm_active_fast.ko frame_count=$frames min_delta=$delta"
fi
if [[ $native_host == 1 ]]; then
    for name in native-host native-host-outcome native-host-trace native-host-rxd; do
        wyse "sudo -n cat /sys/kernel/debug/ftm_active_fast/$name" >"$out/$name.bin"
    done
    if [[ "$mode" == native-host-burst-monitor ]]; then
        for name in native-host-burst native-host-boundaries; do
            wyse "sudo -n cat /sys/kernel/debug/ftm_active_fast/$name" >"$out/$name.bin"
        done
    fi
    if [[ "$mode" == native-host-preload-monitor || "$mode" == native-host-burst-monitor ]]; then
        for name in native-host-preload native-host-preload-trace; do
            wyse "sudo -n cat /sys/kernel/debug/ftm_active_fast/$name" >"$out/$name.bin"
        done
    fi
else
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/bytes' >"$out/snapshots.bin"
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/baseline' >"$out/baseline.bin"
    wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/response' >"$out/response.bin"
fi
wyse 'sudo -n rmmod ftm_active_fast'
iw dev wlan0 ftm get_stats | tee "$out/responder-after.txt"
wyse 'sudo -n dmesg | tail -60' | tee "$out/wyse-dmesg.txt"
wyse 'iw dev wlp2s0 link; ethtool -i wlp2s0' | tee "$out/driver-after.txt"
