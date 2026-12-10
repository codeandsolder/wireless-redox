#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $# -ge 1 ]]
for selector in "$@"; do [[ $selector =~ ^[0-7]$ ]]; done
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
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ -d /sys/module/hminfo_diag ]]; then rmmod hminfo_diag || rc=1; fi
    if [[ -n $cap ]]; then kill -INT "$cap" 2>/dev/null || true; wait "$cap" || rc=1; fi
    echo "post state"
    iw dev wlp2s0 link
    nmcli -g GENERAL.STATE device show wlp2s0
    ethtool -i wlp2s0
    ip route get 10.1.0.128
    dmesg | tail -25
    chown jan:jan ./*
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
for selector in "$@"; do
    echo "selector=$selector"
    ./capture hminfo.bpf.o "$selector.raw" >"$selector.capture.log" 2>&1 & cap=$!
    for i in {1..100}; do
        kill -0 "$cap"
        if rg -q '^READY' "$selector.capture.log"; then break; fi
        sleep .1
    done
    rg -q '^READY' "$selector.capture.log"
    insmod hminfo_diag.ko selector="$selector"
    rmmod hminfo_diag
    kill -INT "$cap"
    wait "$cap"
    cap=
    rg -q '^seen=1 emitted=1 bytes=380 invalid=0 read_errors=0 output_errors=0$' "$selector.capture.log"
    test "$(nmcli -g GENERAL.STATE device show wlp2s0)" = "30 (disconnected)"
    echo "selector=$selector completed"
done
REMOTE
