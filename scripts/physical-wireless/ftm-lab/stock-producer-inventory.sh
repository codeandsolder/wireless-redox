#!/bin/bash
set -euo pipefail
cd "${2:?exact lab inventory directory required}"
# Called exclusively by campaign.sh hardware-run, with Wyse and Asus leased.
# Fixed ordinary associated HT20 responder experiment; read-only host
# inventory, original stock firmware request and completion.
mode=normal; channel=6; freq=2437; frames="${1:-16}"; delta=255; mask=0; value=0
[[ "$frames" =~ ^([1-9]|[12][0-9]|3[01])$ ]]
out=$(runuser -u jan -- mktemp -d "/home/jan/analysis/mt7925-ftm-20261207/hostapd-preparation/ap-test-XXXXXX")
echo "results: $out"; echo "$mode" >"$out/mode.txt"; printf "%s %s\n" "$mask" "$value" >"$out/route-parameters.txt"; printf "%s %s
" "$frames" "$delta" >"$out/ftm-parameters.txt"
sed "s/^channel=.*/channel=$channel/" hostapd.conf >"$out/hostapd.conf"
pid=""
remote=""
wyse(){ runuser -u jan -- ssh -o BatchMode=yes acer "ssh -o BatchMode=yes wyse-eth '$1'"; }
phy=$(wyse 'basename "$(readlink -f /sys/class/net/wlp2s0/phy80211)"')
[[ "$phy" =~ ^phy[0-9]+$ ]]
cleanup(){
 local cleanup_rc=$?
 trap - EXIT INT TERM
 set +e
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
wyse "sudo -n insmod $remote/ftm_active_fast.ko frame_count=$frames min_delta=$delta"
wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/bytes' >"$out/snapshots.bin"
wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/baseline' >"$out/baseline.bin"
wyse 'sudo -n cat /sys/kernel/debug/ftm_active_fast/response' >"$out/response.bin"
wyse 'sudo -n rmmod ftm_active_fast'
iw dev wlan0 ftm get_stats | tee "$out/responder-after.txt"
wyse 'sudo -n dmesg | tail -60' | tee "$out/wyse-dmesg.txt"
wyse 'iw dev wlp2s0 link; ethtool -i wlp2s0' | tee "$out/driver-after.txt"
