#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Read the reference on the original Wave7. Redirect stdout to a private
# file on the deployment host. Contains the two factory addresses.
set -eu
export LC_ALL=C
test "$(cat /tmp/sysinfo/board_name)" = acer,wave7
test -z "$(uci changes wireless)"
test "$(uci -q get wireless.radio0.country)" = PL
test "$(uci -q get wireless.radio0.channel)" = 1
test "$(uci -q get wireless.radio0.band)" = 2g
boot=$(cat /proc/sys/kernel/random/boot_id)
art=$(awk '$4 == "\"0:art\"" {sub(":", "", $1);print $1}' /proc/mtd)
case "$art" in mtd[0-9]|mtd[0-9][0-9]) ;; *) exit 1 ;; esac
factory=$(hexdump -v -n 12 -e '1/1 "%02x"' "/dev/$art")
test "${#factory}" = 24
reg=$(iw reg get)
test "$(printf '%s\n' "$reg" | grep -c '^country PL: DFS-ETSI$')" = 2
printf '%s\n' "$reg" | grep -Fxq 'phy#0 (self-managed)'
printf '%s\n' "$reg" | grep -Eq '^[[:space:]]*\(2400 - 2483 @ 40\), \(N/A, 20\), \(N/A\)$'
printf '%s\n' "$reg" | grep -Eq '^[[:space:]]*\(2402 - 2482 @ 40\), \(N/A, 20\), \(N/A\), NO-80MHZ, NO-160MHZ, NO-320MHZ$'
iw phy phy0 info | grep -Eq '^[[:space:]]*\* 2412\.0 MHz \[1\] \(20\.0 dBm\)$'
iw dev | grep -Eq '^[[:space:]]*channel 1 \(2412 MHz\), width: 20 MHz, center1: 2412 MHz$'
test "$(cat /sys/kernel/debug/ieee80211/phy0/netdev:ap-mld0/link-0/txpower)" = 20
stats=$(timeout 10 cat /sys/kernel/debug/ath12k/ahb-c000000.wifi/mac0/tpc_stats)
# The stock formatter labels twice_max_reg_power / 2 as "power limit"
# and power_limit as "max reg-domain Power". Preserve the displayed tuple.
printf '%s\n' "$stats" | grep -Eq '^reg domain-55[[:space:]]+chan freq-2412$'
printf '%s\n' "$stats" | grep -Eq '^power limit-40[[:space:]]+max reg-domain Power-80$'
printf '%s\n' "$stats" | grep -Eq '^No.of tx chain-2[[:space:]]+No.of rates-588$'
printf '%s\n' "$stats" | grep -Eq '^0[[:space:]]+CCK[[:space:]]+0x100[[:space:]]+80[[:space:]]+68[[:space:]]*$'
printf 'wave7-ipq5332-stock-v2\nfactory=%s\n' "$factory"
printf 'PL ETSI 2412 20MHz 20dBm\nTPC 55 40 80 2 588\n'
cd /lib/firmware/ath12k/IPQ5332/hw1.0
for file in *; do
    test -f "$file" && test -s "$file"
    sha256sum "$file"
done
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
test -z "$(uci changes wireless)"
printf 'complete\n'
