#!/bin/bash
set -euo pipefail
cd "$1"
test "$(uname -r)" = 7.4.0-rc1-2-cachyos-rc
ethtool -i wlp2s0 | rg '^driver: mt7925e$|^firmware-version: ____000000-20260813113118$'
test "$(ethtool -i wlp2s0 | awk '/^firmware-version:/{print $2}')" = ____000000-20260813113118
test "$(cat /sys/class/net/eno1/carrier)" = 1
route_dev() { ip route get 10.1.0.128 | awk '{for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}'; }
admin_up() { ip -o link show wlp2s0 | awk -F '[<>]' '{n=split($2,flags,","); for (i=1;i<=n;i++) if (flags[i]=="UP") {print "true"; exit} print "false"}'; }
test "$(route_dev)" = eno1
test "$(nmcli -g GENERAL.NM-MANAGED device show wlp2s0)" = yes
test "$(nmcli -g GENERAL.STATE device show wlp2s0)" = "30 (disconnected)"
test "$(iw dev wlp2s0 link)" = "Not connected."
test ! -d /sys/module/hminfo_diag
sha256sum -c SHA256SUMS
sed "s@  btf/@  /sys/kernel/btf/@" btf-sha256.txt | sha256sum -c
test "$(zstd -dc /usr/lib/firmware/mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin.zst | sha256sum | cut -d' ' -f1)" = 23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120
test "$(zstd -dc /usr/lib/firmware/mediatek/mt7925/WIFI_MT7925_PATCH_MCU_1_1_hdr.bin.zst | sha256sum | cut -d' ' -f1)" = 8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1
rg ' [tT] (mt7925_mcu_rx_event|mt7925_mcu_parse_response|mt7925_mcu_fill_message)\s' /proc/kallsyms
cc capture.o -lbpf -o capture
boot=$(cat /proc/sys/kernel/random/boot_id)
original_up=$(admin_up)
capture_pid=
cleanup() {
 rc=$?; trap - EXIT INT TERM; set +e
 if [[ -n $capture_pid ]]; then kill -INT "$capture_pid" 2>/dev/null || :; wait "$capture_pid" || rc=1; fi
 if [[ -d /sys/module/hminfo_diag ]]; then rmmod hminfo_diag || rc=1; fi
 restore=0
 test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot" || restore=1
 test "$(cat /sys/class/net/eno1/carrier)" = 1 || restore=1
 test "$(route_dev)" = eno1 || restore=1
 test "$(nmcli -g GENERAL.NM-MANAGED device show wlp2s0)" = yes || restore=1
 test "$(nmcli -g GENERAL.STATE device show wlp2s0)" = "30 (disconnected)" || restore=1
 test "$(iw dev wlp2s0 link)" = "Not connected." || restore=1
 test "$(admin_up)" = "$original_up" || restore=1
 test ! -d /sys/module/hminfo_diag || restore=1
 ethtool -i wlp2s0
 ip -br link
 echo "TRIAL_RC=$rc RESTORATION_RC=$restore"
 test "$restore" = 0 || exit 1
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
echo "BOOT $boot ORIGINAL_UP $original_up"
./capture reply.bpf.o stream.bin >capture.log 2>&1 & capture_pid=$!
for i in {1..100}; do
 kill -0 "$capture_pid"
 if rg -q '^READY' capture.log; then break; fi
 sleep .1
done
rg -q '^READY' capture.log
echo BASELINE
sleep 3
for i in {0..47}; do
 sel=$((i % 8))
 echo "QUERY $i $sel"
 insmod hminfo_diag.ko selector="$sel"
 rmmod hminfo_diag
 if ((i % 8 == 7)); then sleep .5; else sleep .05; fi
done
echo POST
sleep 6
kill -INT "$capture_pid"
wait "$capture_pid"; capture_pid=
cat capture.log
