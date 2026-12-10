#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run this script through campaign hardware-run, not directly.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=scripts/physical-wireless/lib.sh
source "$here/lib.sh"
[[ $# == 7 || $# == 8 ]] || die "Usage: $0 NEW_RECEIPT LEASE EXACT_ABI_RECEIPT CANDIDATE_KO WIRED_INTERFACE ROUTER_IPV4 SECONDS [mixed]"
out=$(realpath -m "$1")
lease=$(realpath -e "$2")
abi=$(realpath -e "$3")
candidate=$(realpath -e "$4")
iface=$5 router=$6 seconds=$7
mode=${8:-ppdu}
[[ $mode == ppdu || $mode == mixed ]] || die "invalid observer mode"
if ! token "$iface" || ! ipv4 "$router" || ! uint "$seconds"; then die "invalid lab target"; fi
[[ $seconds =~ ^([1-9]|10)$ ]] || die "capture interval must be one through ten seconds"
[[ -s $lease && -f $lease ]] || die "lease receipt required"
rg -q '^devices=(.*,)?Wave7(,.*)?$' "$lease" || die "Wave7 lease required"
[[ $(cat "$abi/status") == abi-shape-and-export-preflight-not-loaded ]] ||
    die "exact kernel ABI preflight required"
[[ $(cat "$abi/fit.sha256") == 59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e ]] ||
    die "unexpected stock FIT"
sha=$(cat "$abi/candidate.sha256")
boot=$(head -1 "$abi/live-start.txt")
[[ $sha =~ ^[0-9a-f]{64}$ && $boot =~ ^[0-9a-f-]{36}$ ]] ||
    die "invalid preflight identity"
[[ $(sha256sum "$candidate" | awk '{print $1}') == "$sha" ]] ||
    die "candidate changed since preflight"
[[ $(modinfo -F name "$candidate") == wireless_wave7_ppdu_capture &&
    -z $(modinfo -F depends "$candidate") ]] || die "unexpected observer module"
[[ -d /sys/class/net/$iface && ! -e /sys/class/net/$iface/phy80211 &&
    ! -d /sys/class/net/$iface/wireless ]] || die "wired management required"
route=$(ip -j route get "$router" oif "$iface")
source_ip=$(jq -er '.[0].prefsrc' <<< "$route")
ipv4 "$source_ip" || die "missing wired source"
jq -e --arg iface "$iface" 'length==1 and .[0].dev==$iface' <<< "$route" >/dev/null ||
    die "unexpected route"
wave() {
    ssh -b "$source_ip" -o HostName="$router" -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt "$@"
}
mkdir -- "$out"
printf 'incomplete\n' > "$out/status"
cp "$lease" "$out/lease.txt"
printf '%s\n' "$route" > "$out/route.json"
scratch=$(mktemp -d "$out/.scratch.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
# Verify actual loaded module layout and original ftrace instruction.
wave 'cat /lib/modules/6.18.64/ath12k.ko' > "$scratch/stock.ko"
printf '%s  %s\n' 0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30 "$scratch/stock.ko" |
    sha256sum -c
llvm-nm "$scratch/stock.ko" > "$scratch/nm"
llvm-objdump -d --disassemble-symbols=ath12k_dp_htt_htc_t2h_msg_handler "$scratch/stock.ko" > "$scratch/entry"
head -n 20 "$scratch/entry" > "$out/stock-entry-disassembly.txt"
rg -q '^[[:space:]]*3c890: d503201f[[:space:]]+nop' "$scratch/entry" ||
    die "unexpected HTT entry"
rg -q '^[[:space:]]*3c894: d503201f[[:space:]]+nop' "$scratch/entry" ||
    die "unexpected HTT ftrace instruction"
wave 'cat /sys/module/ath12k/sections/.text' > "$out/stock-text.txt"
wave 'cat /proc/kallsyms' > "$scratch/kallsyms"
wave 'cat /sys/kernel/tracing/available_filter_functions_addrs' > "$scratch/ftrace"
base=$(cat "$out/stock-text.txt")
[[ $base =~ ^0x[0-9a-f]{16}$ ]] || die "invalid stock text base"
while read -r name offset; do
    elf=$(awk -v s="$name" '$3==s{print $1; n++} END{if(n!=1)exit 1}' "$scratch/nm")
    live=$(awk -v s="$name" '$3==s && $4=="[ath12k]"{print $1; n++} END{if(n!=1)exit 1}' "$scratch/kallsyms")
    [[ $elf =~ ^[0-9a-f]{16}$ && $live =~ ^[0-9a-f]{16}$ ]] || die "missing stock symbol"
    ((0x$elf == offset && 0x$live == base + offset)) || die "stock symbol mismatch"
    printf '%s %s %s\n' "$name" "$offset" "$live"
done > "$out/stock-symbols.txt" <<'SYMBOLS'
ath12k_ahb_probe 0x4b0d8
ath12k_ahb_remove 0x4be08
ath12k_dp_htt_htc_t2h_msg_handler 0x3c890
SYMBOLS
entry=$(awk '$2=="ath12k_dp_htt_htc_t2h_msg_handler" && $3=="[ath12k]"{print $1; n++} END{if(n!=1)exit 1}' "$scratch/ftrace")
[[ $entry =~ ^[0-9a-f]{16}$ ]] || die "missing ftrace entry"
((0x$entry == base + 0x3c894)) || die "ftrace instruction mismatch"
printf '%s\n' "$entry" > "$out/stock-ftrace-entry.txt"
wbm_parent=0
plugin=0
if [[ $mode == mixed ]]; then
    # Match the exact CPU callsite which feeds the copied WBM batch.
    wave 'cat /lib/modules/6.18.64/ath12k_wifi7.ko' > "$scratch/stock-wifi7.ko"
    printf '%s  %s\n' 8d1ba9898861aa194c10f86e9f798effa846c5160ac216c1d0ab22431b3a9bf3 "$scratch/stock-wifi7.ko" |
        sha256sum -c
    wave 'cat /sys/module/ath12k_wifi7/sections/.text' > "$out/stock-wifi7-text.txt"
    plugin=$(cat "$out/stock-wifi7-text.txt")
    [[ $plugin =~ ^0x[0-9a-f]{16}$ ]] || die "invalid stock Wi-Fi7 text base"
    llvm-objdump -dr --disassemble-symbols=ath12k_wifi7_dp_tx_completion_handler "$scratch/stock-wifi7.ko" > "$out/stock-wifi7-wbm-reader.txt"
    rg -q '^[[:space:]]*93c8: .*bl' "$out/stock-wifi7-wbm-reader.txt" ||
        die "missing original WBM getter call"
    rg -q '00000000000093c8:.*R_AARCH64_CALL26[[:space:]]+ath12k_hal_srng_dst_get_next_entry' "$out/stock-wifi7-wbm-reader.txt" ||
        die "wrong original WBM getter target"
    rg -q '^[[:space:]]*93cc: .*cbz[[:space:]]+x0' "$out/stock-wifi7-wbm-reader.txt" ||
        die "wrong WBM getter return site"
    llvm-objdump -d --disassemble-symbols=ath12k_hal_srng_dst_get_next_entry "$scratch/stock.ko" > "$out/stock-wbm-getter.txt"
    rg -q '^[[:space:]]*3e28: d503201f[[:space:]]+nop' "$out/stock-wbm-getter.txt" ||
        die "unexpected WBM getter entry"
    rg -q '^[[:space:]]*3e2c: d503201f[[:space:]]+nop' "$out/stock-wbm-getter.txt" ||
        die "unexpected WBM getter trace instruction"
    getter=$(awk '$2=="ath12k_hal_srng_dst_get_next_entry" && $3=="[ath12k]"{print $1; n++} END{if(n!=1)exit 1}' "$scratch/ftrace")
    [[ $getter =~ ^[0-9a-f]{16}$ ]] || die "missing stock WBM getter ftrace entry"
    ((0x$getter == base + 0x3e2c)) || die "WBM getter trace address mismatch"
    wbm_parent=$(printf '0x%016x' "$((plugin+0x93cc))")
    printf '%s\n' "$wbm_parent" > "$out/stock-wbm-parent.txt"
fi
cp "$candidate" "$scratch/capture.ko"
cp "$here/wave7-ppdu-capture-remote.sh" "$scratch/capture.sh"
# The remote script checks the exact boot again, captures for a bounded
# interval, freezes the observer, then removes it even on failure.
tar -C "$scratch" -cf - capture.ko capture.sh |
    wave "set -eu; d=\$(mktemp -d /tmp/wave7-ppdu.XXXXXX); trap 'rm -rf -- \"\$d\"' EXIT; tar -xf - -C \"\$d\"; sh \"\$d/capture.sh\" \"\$d/capture.ko\" $boot $sha $seconds $wbm_parent $plugin"     > "$out/reports.bin" 2> "$out/remote.log"
rg -qx 'original stock binding/configuration restored' "$out/remote.log" ||
    die "missing stock restoration receipt"
sha256sum "$out/reports.bin" > "$out/reports.sha256"
printf 'stock-capture-restored-not-native-qualified\n' > "$out/status"
