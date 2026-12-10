#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $# -eq 1 && ( $1 == mlo || $1 == single ) ]]
out=$(mktemp -d "$PWD/trial-XXXXXX")
echo "evidence $out"
remote=$(ssh acer "ssh wyse-eth 'mktemp -d /home/jan/analysis/mt7925-hminfo-XXXXXX'")
[[ $remote =~ ^/home/jan/analysis/mt7925-hminfo-[a-zA-Z0-9]+$ ]]
cleanup() {
  local rc=$?
  trap - EXIT
  ssh acer "ssh wyse-eth 'tar -C $remote --exclude=./hminfo_diag.ko --exclude=./hminfo.bpf.o --exclude=./capture.o --exclude=./capture -cf - .'" | tar -xf - -C "$out" || rc=1
  ssh acer "ssh wyse-eth 'sudo -n rm -rf -- $remote'" || rc=1
  cat "$out"/run.log
  for f in "$out"/*.capture.log; do [[ ! -f $f ]] || cat "$f"; done
  exit "$rc"
}
trap cleanup EXIT
for f in hminfo.bpf.o capture.o module/hminfo_diag.ko btf-sha256.txt; do
  ssh acer "ssh wyse-eth 'cat > $remote/$(basename "$f")'" < "$f"
done
sha256sum hminfo.bpf.o capture.o module/hminfo_diag.ko
ssh acer "ssh wyse-eth 'cd $remote; sha256sum hminfo.bpf.o capture.o hminfo_diag.ko'"
ssh acer "ssh wyse-eth 'sudo -n bash -s -- $remote $*'" <<'REMOTE' > "$out/run.log" 2>&1
set -euo pipefail
cd "$1"
shift
cap=
temporary=
assigned=0
before_route=$(ip -4 route)
before_address=$(ip -4 -o addr show dev wlp2s0)
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -d /sys/module/hminfo_diag ]]; then rmmod hminfo_diag || rc=1; fi
    if [[ -n $cap ]]; then kill -INT "$cap" 2>/dev/null || true; wait "$cap" || rc=1; fi
    if ((assigned)); then ip address del 192.168.76.223/24 dev wlp2s0 || rc=1; fi
    if [[ -n $temporary ]]; then
        if [[ $(nmcli -g GENERAL.CONNECTION device show wlp2s0) == "$temporary" ]]; then
            nmcli -w 10 connection down id "$temporary" || rc=1
        fi
        nmcli connection delete id "$temporary" || rc=1
    fi
    test "$(iw dev wlp2s0 link)" = "Not connected." || rc=1
    test "$(ip -4 route)" = "$before_route" || rc=1
    test "$(ip -4 -o addr show dev wlp2s0)" = "$before_address" || rc=1
    echo "post state"
    iw dev wlp2s0 link
    nmcli -g GENERAL.STATE device show wlp2s0
    ethtool -i wlp2s0
    ip route get 10.1.0.128
    dmesg | tail -25
    chown -R jan:jan ./*
    exit "$rc"
}
trap cleanup EXIT
test "$(uname -r)" = 7.4.0-rc1-2-cachyos-rc
sed 's@  btf/@  /sys/kernel/btf/@' btf-sha256.txt | sha256sum -c
test "$(cat /sys/class/net/eno1/carrier)" = 1
test "$(nmcli -g GENERAL.STATE device show wlp2s0)" = "30 (disconnected)"
test "$(nmcli -g GENERAL.NM-MANAGED device show wlp2s0)" = yes
test ! -d /sys/module/hminfo_diag
ethtool -i wlp2s0 | rg 'firmware-version: ____000000-20260813113118'
test "$(zstd -dc /usr/lib/firmware/mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin.zst | sha256sum | cut -d' ' -f1)" = 23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120
test "$(zstd -dc /usr/lib/firmware/mediatek/mt7925/WIFI_MT7925_PATCH_MCU_1_1_hdr.bin.zst | sha256sum | cut -d' ' -f1)" = 8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1
echo "firmware disk digests match"
ip route get 10.1.0.128 | rg 'dev eno1'
cc capture.o -lbpf -o capture
profile=Wave7-MLO-Lab
test "$(nmcli -g connection.autoconnect,ipv4.never-default,ipv6.never-default connection show "$profile")" = $'no\nyes\nyes'
temporary="wr-hminfo-$(basename "$PWD")"
nmcli connection clone --temporary "$profile" "$temporary"
nmcli connection modify --temporary "$temporary" connection.autoconnect no ipv4.method disabled ipv6.method disabled
if [[ $1 == single ]]; then
    nmcli connection modify --temporary "$temporary" 802-11-wireless.band bg 802-11-wireless.bssid 70:5a:6f:5a:bb:16
fi
nmcli -w 25 connection up id "$temporary" ifname wlp2s0
iw dev wlp2s0 link | tee link-before.txt
peer=$(awk '/^Connected to /{print $3;exit}' link-before.txt)
test "$peer" = 70:5a:6f:5a:bb:16
if [[ $1 == mlo ]]; then
    rg 'Link 0 BSSID' link-before.txt
    rg 'Link 1 BSSID' link-before.txt
else
    test "$(rg -c 'Link [0-9]+ BSSID' link-before.txt)" = 1
fi
arping -D -I wlp2s0 -c 3 -w 4 192.168.76.223
ip address add 192.168.76.223/24 dev wlp2s0
assigned=1
ip -4 route get 192.168.76.1 oif wlp2s0 | rg 'dev wlp2s0.*src 192.168.76.223'
ip route get 10.1.0.128 | rg 'dev eno1'
iw dev wlp2s0 station dump > station-before.txt
for phase in before after; do
    mkdir "$phase"
    for selector in 0 1 2 3 4 5 6 7; do
        echo "phase=$phase selector=$selector"
        ./capture hminfo.bpf.o "$phase/$selector.raw" >"$phase/$selector.capture.log" 2>&1 & cap=$!
        for i in {1..100}; do
            kill -0 "$cap"
            if rg -q '^READY' "$phase/$selector.capture.log"; then break; fi
            sleep .1
        done
        rg -q '^READY' "$phase/$selector.capture.log"
        insmod hminfo_diag.ko selector="$selector"
        rmmod hminfo_diag
        kill -INT "$cap"
        wait "$cap"
        cap=
        rg -q '^seen=1 emitted=1 bytes=380 invalid=0 read_errors=0 output_errors=0$' "$phase/$selector.capture.log"
        test "$(iw dev wlp2s0 link | awk '/^Connected to /{print $3;exit}')" = "$peer"
    done
    if [[ $phase == before ]]; then
        ping -I wlp2s0 -c 15 -i .15 -W 1 192.168.76.1 | tee ping-small.txt
        ping -I wlp2s0 -c 15 -i .15 -W 1 -s 1400 192.168.76.1 | tee ping-large.txt
    fi
done
iw dev wlp2s0 link | tee link-after.txt
iw dev wlp2s0 station dump > station-after.txt
# Capture exact original post-run link identities; do not assume aggregate
# station counters identify the actual physical link for any packet.
test "$(awk '/^Connected to /{print $3;exit}' link-after.txt)" = "$peer"
REMOTE
