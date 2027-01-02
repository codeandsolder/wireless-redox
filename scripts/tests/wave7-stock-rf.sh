#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise only the stock text decoders. No sysfs, debugfs or device reads.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# shellcheck source=/dev/null
source <(sed '/^test .*\/tmp\/sysinfo\/board_name/,$d' "$here/../physical-wireless/wave7-stock-rf.sh")
reject() {
    if "$@" >/dev/null; then
        printf 'unexpected stock parser success: %s\n' "$*" >&2
        exit 1
    fi
}
stock_companion_binding ath12k_ahb ath12k phy0 phy0
stock_companion_binding ath12k_wifi7_ahb ath12k phy0 phy0.1
reject stock_companion_binding ath12k_wifi7_ahb ath12k phy0 phy0.0
reject stock_companion_binding ath12k_wifi7_ahb ath12k phy0 phy1.1
reject stock_companion_binding ath12k_wifi7_ahb foreign phy0 phy0.1
reject stock_companion_binding foreign ath12k phy0 phy0.1
cat >"$work/reg" <<'REG'
global
country PL: DFS-ETSI
	(5150 - 5250 @ 80), (N/A, 23), (N/A), NO-OUTDOOR, AUTO-BW

phy#0 (self-managed)
country PL: DFS-ETSI
	(2402 - 2482 @ 40), (N/A, 20), (N/A), NO-80MHZ, NO-160MHZ, NO-320MHZ
	(5170 - 5250 @ 80), (N/A, 23), (N/A), NO-OUTDOOR, AUTO-BW, NO-320MHZ
	(5945 - 6425 @ 320), (N/A, 23), (N/A), NO-OUTDOOR, PSD
REG
[[ $(stock_companion_rule 0 <"$work/reg") == 23 ]]
reject stock_companion_rule 1 <"$work/reg"
[[ $(stock_companion_rule 0 80 <"$work/reg") == 23 ]]
for substitution in 's/5170 - 5250/5170 - 5230/' 's/@ 80/@ 40/' 's/NO-320MHZ/NO-80MHZ/'; do
    sed "$substitution" "$work/reg" >"$work/invalid"
    reject stock_companion_rule 0 80 <"$work/invalid"
done
for substitution in 's/5170 - 5250/5175 - 5250/' 's/NO-OUTDOOR, AUTO-BW, NO-320MHZ/AUTO-BW, NO-320MHZ/' \
    's/NO-OUTDOOR, AUTO-BW, NO-320MHZ/NO-OUTDOOR, DFS, NO-320MHZ/' 's/country PL:/country US:/' \
    's/(N\/A, 23)/(2, 23)/' 's/23), (N\/A), NO-OUTDOOR/23), (N\/A), NO-OUTDOOR, PSD/'; do
    sed "$substitution" "$work/reg" >"$work/invalid"
    reject stock_companion_rule 0 <"$work/invalid"
done

{
    printf '%s\n' 'Configured Antennas: TX 0x3 RX 0x3' 'Band 2:' 'HE Iftypes: AP'
    for direction in RX TX; do
        printf 'HE %s MCS and NSS set <= 80 MHz\n' "$direction"
        printf '%s\n' '1 streams: MCS 0-11' '2 streams: MCS 0-11'
        for n in {3..8}; do printf '%s streams: not supported\n' "$n"; done
    done
    printf '%s\n' 'Frequencies:' '* 5180.0 MHz [36] (23.0 dBm)' 'Band 4:' '* 5975.0 MHz [5] (23.0 dBm)'
} >"$work/wiphy"
stock_companion_phy 23 <"$work/wiphy"
for substitution in 's/RX 0x3/RX 0x1/' 's/RX 0x3/RX 0x7/' 's/HE Iftypes: AP/HE Iftypes: managed/' \
    's/^2 streams: MCS 0-11$/2 streams: not supported/' 's/5180.0/5200.0/' 's/\[36\]/[37]/' \
    's/\[36\] (23.0 dBm)/[36] (23.0 dBm) (no IR)/'; do
    sed "$substitution" "$work/wiphy" >"$work/invalid"
    reject stock_companion_phy 23 <"$work/invalid"
done

reject stock_companion_phy 23 80 <"$work/wiphy"
sed '/^Band 4:/,$d' "$work/wiphy" >"$work/wide"
printf '%s\n' '* 5200.0 MHz [40] (23.0 dBm)' '* 5220.0 MHz [44] (23.0 dBm)' '* 5240.0 MHz [48] (23.0 dBm)' >>"$work/wide"
stock_companion_phy 23 80 <"$work/wide"
for substitution in 's/5200\.0 MHz \[40\]/5220.0 MHz [44]/' '/5220/s/23.0/22.0/' '/5240/s/$/ (no 80MHz)/' '/5240/s/$/ (no IR)/'; do
    sed "$substitution" "$work/wide" >"$work/invalid"
    reject stock_companion_phy 23 80 <"$work/invalid"
done

printf '%s\n' '**************** SU ****************' >"$work/tpc"
printf 'reg domain-55\t\tchan freq-5180\npower limit-46\t\tmax reg-domain Power-92\nNo.of tx chain-2\tNo.of rates-588\n' >>"$work/tpc"
[[ $(stock_companion_tpc <"$work/tpc") == 'TPC 55 5180 46 92 2 588' ]]
for substitution in 's/freq-5180/freq-5975/' 's/chain-2/chain-1/' 's/ SU / MU /' 's/rates-588/rates-0/'; do
    sed "$substitution" "$work/tpc" >"$work/invalid"
    reject stock_companion_tpc <"$work/invalid"
done

printf '%s\n' 'Interface fixture0' 'wiphy 0' 'type AP' 'channel 36 (5180 MHz), width: 20 MHz, center1: 5180 MHz' >"$work/interface"
[[ $(stock_companion_interface <"$work/interface") == phy0 ]]
reject stock_companion_interface 80 <"$work/interface"
sed 's/width: 20/width: 80/; s/center1: 5180/center1: 5210/' "$work/interface" >"$work/wide"
[[ $(stock_companion_interface 80 <"$work/wide") == phy0 ]]
reject stock_companion_interface <"$work/wide"
sed 's/center1: 5210/center1: 5190/' "$work/wide" >"$work/invalid"
reject stock_companion_interface 80 <"$work/invalid"
printf '%s\n' 'link 0:' >>"$work/interface"
reject stock_companion_interface <"$work/interface"
printf '%s\n' interface=fixture0 country_code=PL hw_mode=a channel=36 ieee80211ax=1 >"$work/hostapd"
[[ $(stock_companion_config fixture0 "$work/hostapd") == HE20 ]]
reject stock_companion_config fixture0 "$work/hostapd" 80
cp "$work/hostapd" "$work/wide"
printf '%s\n' he_oper_chwidth=1 he_oper_centr_freq_seg0_idx=42 >>"$work/wide"
[[ $(stock_companion_config fixture0 "$work/wide" 80) == HE80 ]]
printf '%s\n' he_oper_centr_freq_seg0_idx=38 >>"$work/wide"
reject stock_companion_config fixture0 "$work/wide" 80
printf '%s\n' ieee80211be=1 >>"$work/hostapd"
reject stock_companion_config fixture0 "$work/hostapd"
printf 'Wave7 stock companion evidence parser tests passed\n'
