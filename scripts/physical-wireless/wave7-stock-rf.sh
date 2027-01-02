#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Read the reference on the original Wave7. Redirect stdout to a private
# file on the deployment host. Contains the two factory addresses.
set -eu
export LC_ALL=C

stock_integrated() {
    test "$(uci -q get wireless.radio0.country)" = PL
    test "$(uci -q get wireless.radio0.channel)" = 1
    test "$(uci -q get wireless.radio0.band)" = 2g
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
}

# The self-managed 5 GHz rule is the source of the WMI VDEV antenna
# integer. cfg80211 applies max_antenna_gain to the channel and the stock
# driver passes it to WMI. In pinned iw, N/A here means zero whole dBi.
stock_companion_rule() {
    awk -v phy="phy#$1" -v width="${2:-20}" '
        /^global[[:space:]]*$/ { selected=0 }
        /^phy#/ {
            selected=($1==phy); if (selected) { sections++; if ($2!="(self-managed)" || NF!=2) bad=1 }
        }
        selected && $1=="country" { countries++; if ($0!="country PL: DFS-ETSI") bad=1 }
        selected && /^[[:space:]]*\([0-9]+ - [0-9]+ @ [0-9]+\), / {
            low=$1; sub(/^\(/,"",low)
            if (low+0>5170 || $3+0<5170+width) next
            rules++
            if ($5+0<width || $6!="(N/A," || $7!~/^[1-9][0-9]*\),$/ || $8!="(N/A),") bad=1
            if ($0!~/, NO-OUTDOOR(,|$)/ || $0~/, (DFS|NO-IR|NO-INDOOR|NO-20MHZ|PSD)(,|$)/) bad=1
            if (width==80 && $0~/, (NO-80MHZ|NO-HT40\+)(,|$)/) bad=1
            power=$7+0
        }
        END {if (bad || sections!=1 || countries!=1 || rules!=1 || power<1 || power>23) exit 1; print power}'
}

# Stock GET_ANTENNA returns the numerical max over all radios in each
# direction. If both maxima are 0x3 and the 5180 MHz AP HE map enables two
# streams per direction, the companion masks can only be 0x3 / 0x3.
stock_companion_phy() {
    awk -v power="$1" -v width="${2:-20}" '
        $1=="Configured" && $2=="Antennas:" {
            antenna++; if (NF!=6 || $3 $4 $5 $6!="TX0x3RX0x3") bad=1
        }
        $1=="Band" { band=$2; ap=0; direction="" }
        band=="2:" && $1=="HE" && $2=="Iftypes:" { ap=(NF==3 && $3=="AP"); direction="" }
        ap && $1=="HE" && $0~/MCS and NSS set <= 80 MHz$/ {
            direction=$2; if (direction=="RX" || direction=="TX") maps[direction]++
            next
        }
        direction!="" && $2=="streams:" {
            if ($1==1 || $1==2) {
                streams[direction,$1]++; if ($3!="MCS" || $4!="0-11") bad=1
            } else if ($1>=3 && $1<=8) {
                streams[direction,$1]++; if ($3 $4!="notsupported") bad=1
            }
            next
        }
        { direction="" }
        $1=="*" && $2+0>=5180 && $2+0<5180+width && ($2-5180)%20==0 && $3=="MHz" {
            if (++seen[$2+0]!=1) bad=1
            channels++
            if (width==80 && tolower($0)~/no 80[[:space:]]*mhz/) bad=1
            if (band!="2:" || $4!="[" (($2-5000)/5) "]" || $5!="(" power ".0" || $6!="dBm)" ||
                tolower($0)~/disabled|no ir|passive scan|radar detection|no 20[[:space:]]*mhz/) bad=1
        }
        END {
            for (direction in maps)
                for (i=1; i<=8; i++) if (streams[direction,i]!=1) bad=1
            if (bad || antenna!=1 || channels!=width/20 || maps["TX"]!=1 || maps["RX"]!=1) exit 1
        }'
}

stock_companion_tpc() {
    # The pinned stock formatter displays twice_max_reg_power / 2 and
    # raw power_limit, followed by its per-PDEV TX count and rate count.
    awk '
        /^reg domain-[0-9]+[[:space:]]+chan freq-5180$/ { n++; split($2,a,"-"); domain=a[2] }
        /^power limit-[0-9]+[[:space:]]+max reg-domain Power-[0-9]+$/ {
            limits++; split($2,a,"-"); reg_half=a[2]; split($5,a,"-"); limit_quarter=a[2]
        }
        /^No.of tx chain-2[[:space:]]+No.of rates-[0-9]+$/ { chains++; split($5,a,"-"); rates=a[2] }
        /^\*+ SU \*+$/ { su++ }
        END {
            if (n!=1 || limits!=1 || chains!=1 || su!=1 || domain+0<=0 || rates+0<=0) exit 1
            print "TPC", domain, 5180, reg_half, limit_quarter, 2, rates
        }'
}

stock_companion_interface() {
    awk -v width="${1:-20}" '
        $1=="wiphy" && $2~/^(0|[1-9][0-9]*)$/ { wiphy++; index_number=$2 }
        $1=="type" && $2=="AP" && NF==2 { ap++ }
        $1=="channel" {
            channels++
            expected="channel 36 (5180 MHz), width: " width " MHz, center1: " (5170+width/2) " MHz"
            sub(/^[[:space:]]*/, "")
            if ($0!=expected) bad=1
        }
        tolower($0)~/^[[:space:]]*(link|mld)[[:space:]]/ { bad=1 }
        END { if (bad || wiphy!=1 || ap!=1 || channels!=1) exit 1; print "phy" index_number }'
}

# The generated stock hostapd file is named for the live phy and radio.
# Parse only the waveform and the interface binding. No configuration
# values outside that whitelist leave this function.
stock_companion_config() {
    awk -F= -v iface="$1" -v width="${3:-20}" '
        ($1=="interface" || $1=="bss") && $2==iface && NF==2 { found++ }
        /^(ieee80211ax|ieee80211be|hw_mode|channel|country_code|mld_ap|he_oper_chwidth|he_oper_centr_freq_seg0_idx)=/ { n[$1]++; value[$1]=$2 }
        END {
            if (!found) exit
            if (found!=1 || n["ieee80211ax"]!=1 || value["ieee80211ax"]!="1" ||
                n["hw_mode"]!=1 || value["hw_mode"]!="a" || n["channel"]!=1 || value["channel"]!="36" ||
                n["country_code"]!=1 || value["country_code"]!="PL" ||
                n["ieee80211be"]>1 || (n["ieee80211be"] && value["ieee80211be"]!="0") ||
                n["mld_ap"]>1 || (n["mld_ap"] && value["mld_ap"]!="0")) exit 1
            if (width==80 && (n["he_oper_chwidth"]!=1 || value["he_oper_chwidth"]!="1" ||
                n["he_oper_centr_freq_seg0_idx"]!=1 || value["he_oper_centr_freq_seg0_idx"]!="42")) exit 1
            print "HE" width
        }' "$2"
}

# The OpenWrt wifi7 backport registers a distinct AHB driver name and
# hostapd qualifies a grouped wiphy by its radio index. The Wave's QCN
# is radio 1. Keep the kernel phy name for iw and debugfs.
stock_companion_binding() {
    case "$1:$2" in
        ath12k_ahb:ath12k|ath12k_wifi7_ahb:ath12k) ;;
        *) return 1 ;;
    esac
    test "$4" = "$3" || test "$4" = "$3.1"
}

stock_companion() (
    iface=$1
    bw=$2
    case "$iface" in ''|*[!a-zA-Z0-9_.-]*|[!a-zA-Z0-9]*) exit 1 ;; esac
    test "${#iface}" -le 15
    qcn=/sys/bus/platform/devices/soc@0:wifi
    driver=$(basename "$(readlink -f "$qcn/driver")")
    module=$(basename "$(readlink -f "$qcn/driver/module")")
    tr '\000' '\n' <"$qcn/of_node/compatible" | grep -Fxq qcom,qcn6432-wifi
    test "$(hexdump -v -e '1/1 "%02x"' "$qcn/of_node/qcom,board_id")" = 00000053
    observed=$(iw dev "$iface" info)
    phy=$(printf '%s\n' "$observed" | stock_companion_interface "$bw")
    status=$(ubus -t 2 call "hostapd.$iface" get_status)
    test "$(jsonfilter -s "$status" -e '@.status')" = ENABLED
    test "$(jsonfilter -s "$status" -e '@.freq')" = 5180
    instance=$(jsonfilter -s "$status" -e '@.phy')
    stock_companion_binding "$driver" "$module" "$phy" "$instance"
    test -z "$(jsonfilter -s "$status" -e '@.links[*].link_id')"
    matched=
    for config in /var/run/hostapd-"$phy"*.conf; do
        test -f "$config" && test ! -L "$config" || continue
        result=$(stock_companion_config "$iface" "$config" "$bw")
        if [ "$result" = "HE$bw" ]; then
            test "$config" = "/var/run/hostapd-$instance.conf"
            test -z "$matched"
            matched=$config
        fi
    done
    test -n "$matched"
    reg=$(iw reg get)
    channel_dbm=$(printf '%s\n' "$reg" | stock_companion_rule "${phy#phy}" "$bw")
    info=$(iw phy "$phy" info)
    printf '%s\n' "$info" | stock_companion_phy "$channel_dbm" "$bw"
    # The non-MLO vif's default link files live in the netdev directory.
    vdev_dbm=$(cat "/sys/kernel/debug/ieee80211/$phy/netdev:$iface/txpower")
    case "$vdev_dbm" in ''|*[!0-9]*|0*) exit 1 ;; esac
    test "$vdev_dbm" -le "$channel_dbm"
    tpc=$(timeout 10 cat /sys/kernel/debug/ath12k/ahb-soc@0:wifi/mac0/tpc_stats)
    tpc=$(printf '%s\n' "$tpc" | stock_companion_tpc)
    test "$(iw dev "$iface" info)" = "$observed"
    test "$(stock_companion_config "$iface" "$matched" "$bw")" = "HE$bw"
    test "$(iw reg get)" = "$reg"
    test "$(iw phy "$phy" info)" = "$info"
    test "$(cat "/sys/kernel/debug/ieee80211/$phy/netdev:$iface/txpower")" = "$vdev_dbm"
    case "$bw" in
        20) echo wave7-qcn6432-stock-v3 ;;
        80) echo wave7-qcn6432-stock-v4 ;;
        *) exit 2 ;;
    esac
    printf 'factory=%s\nQCN6432 0x53 PL ETSI 5180 %sMHz HE%s\n' "$factory" "$bw" "$bw"
    printf 'POWER %s %s 0\n%s\nMASKS 3 3 NSS 2 2\n' "$channel_dbm" "$vdev_dbm" "$tpc"
)

test "$(cat /tmp/sysinfo/board_name)" = acer,wave7
test -z "$(uci changes wireless)"
boot=$(cat /proc/sys/kernel/random/boot_id)
art=$(awk '$4 == "\"0:art\"" {sub(":", "", $1);print $1}' /proc/mtd)
case "$art" in mtd[0-9]|mtd[0-9][0-9]) ;; *) exit 1 ;; esac
factory=$(hexdump -v -n 12 -e '1/1 "%02x"' "/dev/$art")
test "${#factory}" = 24
case "$#" in
    0)
        stock_integrated
        cd /lib/firmware/ath12k/IPQ5332/hw1.0
        for file in *; do
            test -f "$file" && test -s "$file"
            sha256sum "$file"
        done
        ;;
    2)
        case "$1" in
            --companion-5g) stock_companion "$2" 20 ;;
            --companion-5g-he80) stock_companion "$2" 80 ;;
            *) exit 2 ;;
        esac
        cd /lib/firmware/ath12k
        for file in IPQ5332/hw1.0/* QCN6432/hw1.0/*; do
            test -f "$file" && test ! -L "$file" && test -s "$file"
            sha256sum "$file"
        done
        ;;
    *) exit 2 ;;
esac
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
test -z "$(uci changes wireless)"
printf 'complete\n'
