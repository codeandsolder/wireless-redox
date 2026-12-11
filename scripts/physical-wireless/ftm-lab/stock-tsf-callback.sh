#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
# Invoked through campaign.sh hardware-run on Asus with Wyse + Asus leased.
module=$(realpath "${1:?stock callback module}")
channel=${2:-11}
lab=/home/jan/analysis/mt7925-ftm-20261207
case "$channel" in 1) freq=2412;; 6) freq=2437;; 11) freq=2462;; *) exit 2;; esac
wyse(){ runuser -u jan -- ssh -o BatchMode=yes acer "ssh -o BatchMode=yes -o ConnectTimeout=3 wyse-eth '$1'"; }
# Do not change the boot state for this experiment.
[[ $(wyse 'uname -r') == 7.4.0-rc1-2-cachyos-rc ]]
wyse 'test ! -e /sys/kernel/debug/stock_tsf_callback && test ! -e /sys/class/net/ftmhost && ! lsmod | rg -q "^(stock_tsf_callback|ftm_active_fast) "'
[[ $(nmcli -g GENERAL.CONNECTION dev show wlan0) == Monsanto ]]
iw dev wlan0 info | rg -q '^\s*type managed$'
[[ $(wyse 'nmcli -g GENERAL.STATE dev show wlp2s0') == 30* ]]

out=$(runuser -u jan -- mktemp -d "$lab/timing-handoff/rxd-clock-bridge-20261210/stock-callback-XXXXXX")
echo "results: $out"
pid=
remote=
station_changed=0
ap_changed=0
monitor_added=0
cleanup(){
 local rc=$?
 trap - EXIT INT TERM
 set +e
 if [[ -n "$remote" ]]; then
   wyse "sudo -n rmmod stock_tsf_callback 2>/dev/null || ! lsmod | rg -q '^stock_tsf_callback '" || rc=1
   wyse "rm -rf -- $remote" || rc=1
 fi
 if ((monitor_added)); then
   wyse 'sudo -n iw dev ftmhost del' || rc=1
 fi
 if ((station_changed)); then
   wyse 'sudo -n iw dev wlp2s0 disconnect; sudo -n nmcli dev set wlp2s0 managed yes' || rc=1
 fi
 if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi
 if ((ap_changed)); then
   # hostapd may leave the device in AP mode even after clean exit.
   # Return to the original managed type before asking NM to activate it.
   nmcli dev set wlan0 managed no || rc=1
   ip link set wlan0 down || rc=1
   iw dev wlan0 set type managed || rc=1
   nmcli dev set wlan0 managed yes || rc=1
   sleep 2
   nmcli --wait 25 con up Monsanto ifname wlan0 || rc=1
   iw dev wlan0 info | rg -q '^\s*type managed$' || rc=1
   [[ $(nmcli -g GENERAL.CONNECTION dev show wlan0) == Monsanto ]] || rc=1
 fi
 chown -R jan:jan "$out"
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
station_changed=1
wyse 'sudo -n nmcli dev set wlp2s0 managed no; sudo -n ip link set wlp2s0 up'
ap_changed=1
nmcli device disconnect wlan0
nmcli device set wlan0 managed no
ip link set wlan0 down
iw dev wlan0 set type __ap
sed "s/^channel=.*/channel=$channel/" "$lab/timing-handoff/ax200-mcsi-20261210/hostapd.conf" >"$out/hostapd.conf"
/home/jan/tools/hostapd-ftm-2.12/bin/hostapd -dd "$out/hostapd.conf" >"$out/hostapd.log" 2>&1 &
pid=$!
for _ in {1..50}; do
 if rg -q AP-ENABLED "$out/hostapd.log"; then break; fi
 kill -0 "$pid"; sleep .2
done
rg -q AP-ENABLED "$out/hostapd.log"
for n in 1 2 3; do
 wyse "sudo -n iw dev wlp2s0 scan freq $freq flush" >"$out/scan-$n.txt" 2>"$out/scan-$n.err" || true
 rg -q 'MT7925-FTM-Lab' "$out/scan-$n.txt" && break
done
for n in 1 2 3; do
 wyse "sudo -n iw dev wlp2s0 connect -w MT7925-FTM-Lab $freq 08:5b:d6:35:2e:2e" >"$out/connect-$n.txt" 2>&1 || true
 sleep 1
 wyse 'iw dev wlp2s0 link' >"$out/link.txt"
 rg -q 'Connected to 08:5b:d6:35:2e:2e' "$out/link.txt" && break
done
rg -q 'Connected to 08:5b:d6:35:2e:2e' "$out/link.txt"
wyse 'ethtool -i wlp2s0' >"$out/driver.txt"
rg -q 'firmware-version: ____000000-20260813113118' "$out/driver.txt"
remote=$(wyse 'mktemp -d /home/jan/analysis/mt7925-tsf-callback-XXXXXX')
[[ $remote =~ ^/home/jan/analysis/mt7925-tsf-callback-[A-Za-z0-9]+$ ]]
runuser -u jan -- ssh -o BatchMode=yes acer "ssh -o BatchMode=yes wyse-eth 'cat > $remote/stock_tsf_callback.ko'" <"$module"
expected=$(sha256sum "$module" | cut -d' ' -f1)
actual=$(wyse "sha256sum $remote/stock_tsf_callback.ko" | cut -d' ' -f1)
[[ $expected == "$actual" ]]
echo "$expected" >"$out/module-sha256.txt"
phy=$(wyse 'basename "$(readlink -f /sys/class/net/wlp2s0/phy80211)"')
[[ "$phy" =~ ^phy[0-9]+$ ]]
# Same association, with and without the monitor VIF used by the
# prior direct LPON experiment. Do not mix samples across these
# configurations. No private FTM module or direct register access.
observe(){
 local label=$1
 wyse 'iw dev; iw dev wlp2s0 link' >"$out/interfaces-$label.txt"
 rg -q 'Connected to 08:5b:d6:35:2e:2e' "$out/interfaces-$label.txt"
 wyse "sudo -n insmod $remote/stock_tsf_callback.ko ifname=wlp2s0 peer=08:5b:d6:35:2e:2e"
 wyse 'sudo -n cat /sys/kernel/debug/stock_tsf_callback/observations' >"$out/observations-$label.bin"
 [[ $(stat -c %s "$out/observations-$label.bin") == 768 ]]
 wyse 'sudo -n rmmod stock_tsf_callback'
}
observe normal
wyse "sudo -n iw phy $phy interface add ftmhost type monitor"
monitor_added=1
wyse 'sudo -n ip link set ftmhost up'
observe monitor
wyse 'sudo -n iw dev ftmhost del'
monitor_added=0
observe restored
wyse 'iw dev wlp2s0 link; sudo -n dmesg | tail -40' >"$out/after.txt"
rg -q 'Connected to 08:5b:d6:35:2e:2e' "$out/after.txt"
