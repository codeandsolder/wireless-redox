#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Actual ARM64 UCI/ucode/jsonfilter, with isolated simulated radio and bus.
# No board access or host wireless configuration.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
[[ $# == 3 ]] || { echo "usage: $0 VERIFIED_RAM_ROOT OPENWRT_REPOSITORY NEW_RECEIPT" >&2; exit 2; }
root=$(realpath -e "$1")
owrt=$(realpath -e "$2")
mkdir -- "$3"
out=$(realpath -e "$3")
printf 'incomplete\n' >"$out/status"
tmp=$(mktemp -d "$out/fixture.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
# Current main contains the qualified policy. Retain the published source
# checkpoint for tests using an older OpenWrt checkout. In either case
# the exact known owner hashes must match before the simulated transaction.
source_dir=package/network/config/wifi-scripts/files
copy_policy() {
    local commit=$1 dest=$2 path
    mkdir -p "$dest/lib/netifd"
    for path in lib/netifd/wireless-device.uc lib/netifd/wireless.uc; do
        git -C "$owrt" show "$commit:$source_dir/$path" >"$dest/$path" || return 1
        test -s "$dest/$path" || return 1
    done
}
check_policy() { bash "$here/wave7-smoke-remote.sh" coldboot-ap-policy "$1"; }
policy_rev=$(git -C "$owrt" rev-parse HEAD)
copy_policy "$policy_rev" "$tmp/policy"
if ! check_policy "$tmp/policy" >"$out/policy.sha256"; then
    policy_rev=9f94355b977cc189b6ff6b962c31969613262b41
    copy_policy "$policy_rev" "$tmp/policy"
    check_policy "$tmp/policy" >"$out/policy.sha256"
fi
printf '%s\n' "$policy_rev" >"$out/policy-revision"
# A qualified image may already carry the corrected policy. Always
# exercise a genuine earlier owner in the rejection case.
previous=$root
if check_policy "$root" >"$out/installed-policy.log"; then
    previous=$tmp/previous
    copy_policy 0742d38ae2bb2d795ed2d9e7d0e1ffe818f5a277 "$previous"
fi
if check_policy "$previous" >"$out/old-policy.log" 2>&1; then
    echo 'unqualified original netifd owner admitted' >&2; exit 1
fi
printf 'PASS exact qualified lifecycle policy, original refused\n'
# The original immutable script's functions, without its CLI dispatcher.
sed '/^case "${1:-}" in/,$d' "$here/wave7-smoke-remote.sh" >"$tmp/remote-functions.sh"
cat >"$tmp/credentials.json" <<'JSON'
{"ssid":"Fixture 'quotes' \\ å","key":"synthetic 'quoted' \\ key"}
JSON
sandbox=(bwrap --unshare-all --die-with-parent --new-session --ro-bind / /
    --tmpfs /tmp --tmpfs /run --proc /proc --dev /dev)
# Test the real parser and exact byte limits. Each private config stays
# inside the isolated /tmp; no secret-bearing package enters the receipt.
cat >"$tmp/render-cases.sh" <<'CASES'
#!/usr/bin/env bash
set -euo pipefail
root=$1
here=$2
fixture=$3
run() {
    qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" \
        "$root/usr/bin/ucode" -L "$root/usr/lib/ucode" "$here/wave7-ap-config.uc" "$@"
}
for spec in '2412 1 HT20 2g' '2412 1 HE20 2g' '2472 13 HE20 2g' '5180 36 HE20 5g'; do
    read -r freq channel mode band <<<"$spec"
    dir="/tmp/ap-$freq-$mode"
    rendered=$(run "$dir" phy0 "$freq" "$channel" PL "$mode" <"$fixture/credentials.json")
    [[ -s $dir/wireless ]]
    # Independently parse UCI using the target CLI; never emit the values.
    uci() {
        qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" \
            "$root/sbin/uci" -c "$dir" -C "" -t "$dir/delta" -q "$@"
    }
    [[ $(uci get wireless.diag_radio.band) == "$band" &&
       $(uci get wireless.diag_radio.channel) == "$channel" &&
       $(uci get wireless.diag_radio.phy) == phy0 &&
       $(uci get wireless.diag_radio.country) == PL &&
       $(uci get wireless.diag_bss.network) == lan &&
       $(uci get wireless.diag_bss.encryption) == sae+ccmp &&
       $(uci get wireless.diag_bss.ieee80211w) == 2 &&
       $(uci get wireless.diag_bss.bss_load_update_period) == 0 &&
       $(uci get wireless.diag_bss.wpa_group_rekey 2>/dev/null || :) == '' &&
       $(uci get wireless.diag_bss.ssid) == "$(jq -r .ssid "$fixture/credentials.json")" &&
       $(uci get wireless.diag_bss.key) == "$(jq -r .key "$fixture/credentials.json")" ]]
    if rg -q '^wpa_group_rekey=' <<<"$rendered"; then
        echo 'default renderer unexpectedly reports a rekey override' >&2
        exit 1
    fi
    if [[ $mode == HE20 ]]; then
        [[ $(uci get wireless.diag_radio.he_bss_color_enabled) == 0 ]]
    elif uci get wireless.diag_radio.he_bss_color_enabled; then
        echo 'HT20 unexpectedly sets HE BSS coloring' >&2
        exit 1
    fi
done
printf '%s\n' '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":30}' >/tmp/rekey.json
dir=/tmp/ap-rekey-30
run "$dir" phy0 2412 1 PL HT20 </tmp/rekey.json >/tmp/rekey-render.log
uci() {
    qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" \
        "$root/sbin/uci" -c "$dir" -C "" -t "$dir/delta" -q "$@"
}
[[ $(uci get wireless.diag_bss.wpa_group_rekey) == 30 ]]
for seconds in 60 86400; do
    jq -cn --argjson seconds "$seconds" '{ssid:"fixture",key:"synthetic-fixture-key",wpa_group_rekey:$seconds}' >/tmp/rekey.json
    dir="/tmp/ap-rekey-$seconds"
    run "$dir" phy0 2412 1 PL HT20 </tmp/rekey.json >/dev/null
    uci() {
        qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" \
            "$root/sbin/uci" -c "$dir" -C "" -t "$dir/delta" -q "$@"
    }
    [[ $(uci get wireless.diag_bss.wpa_group_rekey) == "$seconds" ]]
done
reject() {
    local name=$1 freq=$2 channel=$3 mode=$4 value=$5 country=${6:-PL}
    if printf '%s' "$value" | run "/tmp/reject-$name" phy0 "$freq" "$channel" "$country" "$mode" >/tmp/rejected 2>&1; then
        echo "unexpected renderer success: $name" >&2; exit 1
    fi
    [[ ! -e /tmp/reject-$name ]]
    printf 'PASS rejected %s\n' "$name"
}
valid='{"ssid":"fixture","key":"synthetic-fixture-key"}'
reject wrong-channel 2412 2 HT20 "$valid"
reject wrong-5g-mode 5180 36 HT20 "$valid"
reject wrong-5g-country 5180 36 HE20 "$valid" US
reject other-5g-channel 5200 40 HE20 "$valid"
reject public-safety 4910 182 HT20 "$valid"
reject wrong-6g-mode 5955 1 HE20 "$valid"
reject width 2412 1 HT40 "$valid"
reject missing 2412 1 HT20 '{"ssid":"fixture"}'
reject extra 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","mlo":true}'
reject rekey-string 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":"30"}'
reject rekey-fraction 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":30.5}'
reject rekey-bool 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":true}'
reject rekey-null 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":null}'
reject rekey-low 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":29}'
reject rekey-high 2412 1 HT20 '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":86401}'
reject short 2412 1 HT20 '{"ssid":"fixture","key":"short"}'
reject newline 2412 1 HT20 '{"ssid":"fixture\noption mlo 1","key":"synthetic-fixture-key"}'
reject nul 2412 1 HT20 '{"ssid":"fixture\u0000suffix","key":"synthetic-fixture-key"}'
reject overlong-ssid 2412 1 HT20 "$(jq -cn '{ssid:("å"*17),key:"synthetic-fixture-key"}')"
reject raw-psk 2412 1 HT20 "$(jq -cn '{ssid:"fixture",key:("a"*64)}')"
reject malformed 2412 1 HT20 '{"ssid":"fixture"'
printf 'PASS target UCI render, optional rekey, and semantic round trip\n'
CASES
timeout --kill-after=3s 30s "${sandbox[@]}" -- /bin/bash "$tmp/render-cases.sh" \
    "$root" "$here" "$tmp" >"$out/render.log" 2>&1
rg -Fxq 'PASS target UCI render, optional rekey, and semantic round trip' "$out/render.log"
printf 'PASS real target UCI renderer\n'

# The actual remote transaction; only the hardware and service observations
# are simulated. The fixture uses the same policy hashes and real UCI files.
cat >"$tmp/transaction.sh" <<'TRANSACTION'
#!/usr/bin/env bash
set -euo pipefail
root=$1
fixture=$2
here=$3
scenario=$4
# shellcheck source=/dev/null
source "$fixture/remote-functions.sh"
# shellcheck source=./native-proof-common.sh
source "$here/native-proof-common.sh"
boot=12345678-1234-1234-1234-123456789abc
stock=abcdefab-1234-1234-1234-123456789abc
fixture_mac=02:12:34:56:78:9a
fixture_parent=/sys/devices/platform/fixture-ipq
mkdir -p /sys/kernel "$fixture_parent/of_node" /sys/bus/platform/devices \
    /sys/class/ieee80211/phy0 /sys/class/net /etc/config
ln -s "$fixture_parent" /sys/bus/platform/devices/fixture-ipq
printf 'qcom,ipq5332-wifi\000' >"$fixture_parent/of_node/compatible"
ln -s "$fixture_parent" /sys/class/ieee80211/phy0/device
printf '0\n' >/sys/class/ieee80211/phy0/index
printf 'kernel fixture\n' >/sys/kernel/notes
knote=$(digest /sys/kernel/notes)
rf_root=/tmp/rf-root
rf_profile=IPQ5332/hw1.0/wave7-rf-v1.bin
rf_file="$rf_root/lib/firmware/ath12k/$rf_profile"
mkdir -p "${rf_file%/*}" "$rf_root/etc/wave7" "$rf_root/lib/functions"
printf 'W7RF\002\002\001\000PL\000\000' >"$rf_file"
truncate -s 76 "$rf_file"
printf '%s  %s\n' "$(digest "$rf_file")" "$rf_profile" >"$rf_root/etc/wave7/native-radio-firmware-ap.sha256"
printf 'helper fixture\n' >"$rf_root/lib/functions/wave7-native-ap.sh"
rf_hash=$(digest "$rf_file")
module=wireless_ath12k_coldboot_native
note_dir="/sys/module/$module/notes"
mkdir -p "$note_dir" /tmp/wave7-development
printf 'original module note\n' >"$note_dir/.note.gnu.build-id"
original_note=$(digest "$note_dir/.note.gnu.build-id")
printf 'replacement module\n' >/tmp/replacement.ko
replacement_hash=$(digest /tmp/replacement.ko)
replacement_path="/tmp/wave7-development/$replacement_hash.ko"
mv /tmp/replacement.ko "$replacement_path"
printf 'replacement module note\n' >/tmp/replacement.note
replacement_note=$(digest /tmp/replacement.note)
cat >/etc/config/network <<'NETWORK'
config interface 'lan'
    option device 'br-lan'
    option proto 'static'
    option ipaddr '192.168.76.1'
    option netmask '255.255.255.0'
NETWORK
network_hash=$(digest /etc/config/network)
# These are original observer boundaries; use real parsing and the
# transaction itself, not a second implementation of its guards.
boot_id() { printf '%s\n' "$boot"; }
wired_path() { printf 'wired_port=lan1\n'; }
ram_root() { :; }
coldboot_payload_matches() {
    [[ $scenario != changed-static-payload && $scenario != late-static-payload ]]
}
coldboot_mount_policy() { :; }
coldboot_ap_policy() { bash "$here/wave7-smoke-remote.sh" coldboot-ap-policy "$fixture/policy"; }
coldboot_ap_waveform() {
    [[ $1 == / ]] || return 1
    bash "$here/wave7-smoke-remote.sh" coldboot-ap-waveform "$rf_root" "${@:2}"
}
# Point the real RF guard at the fixture root while retaining manifest
# and digest validation. The target's system root is read-only here.
# shellcheck source=/dev/null
source <(declare -f coldboot_ap_rf_matches | sed '1s/coldboot_ap_rf_matches/fixture_ap_rf_matches/')
coldboot_ap_rf_matches() {
    [[ $1 == / ]] && fixture_ap_rf_matches "$rf_root" "$2"
}
coldboot_ap_preflight() {
    local parent=$fixture_parent
    [[ $scenario != development-wrong-radio ]] || parent=/foreign
    if [[ $# == 14 ]]; then
        coldboot_loaded_artifact "" "$5" "$7" "${10}" "${11}" || return 1
    fi
    printf 'ap_preflight_boot=%s\nwiphy_name=phy0\nwiphy_index=0\nphysical_parent=%s\nfrequency_mhz=2412\nwidth_mhz=20\ncountry=PL\nchannel_observation=* 2412 MHz [1] (20.0 dBm)\nCOLD_BOOT_AP_PREFLIGHT_PASS\n' \
        "$boot" "$parent"
}
coldboot_ap_identity() {
    local reported_parent=$fixture_parent
    [[ $scenario != wrong-parent ]] || reported_parent=/foreign
    printf 'boot_id=%s\ninterface=wave7-diag-ap0\nrole=AP\nifindex=17\nwiphy_index=0\nwiphy_name=phy0\nwdev=0x1\nmac=%s\nphysical_parent=%s\nwired_port=lan1\n' \
        "$boot" "$fixture_mac" "$reported_parent"
    if [[ $# == 12 ]]; then
        coldboot_loaded_artifact "" "$5" "$7" "${10}" "${11}" || return 1
        printf 'loaded_development_sha256=%s\n' "${10}"
    fi
}
uci() {
    qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" "$root/sbin/uci" "$@"
}
ucode() {
    qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" "$root/usr/bin/ucode" \
        -L "$root/usr/lib/ucode" "$@"
}
jsonfilter() {
    qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" "$root/usr/bin/jsonfilter" "$@"
}
tr() {
    qemu-aarch64 "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" "$root/bin/busybox" tr "$@"
}
ap_config_program() { cat "$here/wave7-ap-config.uc"; }
ap_credentials() {
    if [[ $scenario == development-late-bytes ]]; then
        printf 'changed staged replacement\n' >"$replacement_path"
    fi
    if [[ $scenario == wrong-credentials ]]; then printf '%s' '{"ssid":"fixture","key":"short"}'
    elif [[ $scenario == rekey-success ]]; then
        jq -c '. + {wpa_group_rekey:30}' "$fixture/credentials.json"
    else cat "$fixture/credentials.json"; fi
}
iw() {
    case "$*" in
        'phy phy0 info')
            if [[ $scenario == changed-regulatory ]]; then
                printf 'Wiphy phy0\n\twiphy index: 0\n\tSupported interface modes:\n\t * AP\nBand 1:\n\t * 2412 MHz [1] (20.0 dBm) (no IR)\n'
            else
                printf 'Wiphy phy0\n\twiphy index: 0\n\tSupported interface modes:\n\t * AP\nBand 1:\n\t * 2412 MHz [1] (20.0 dBm)\n'
            fi
            ;;
        'reg get') printf 'phy#0 (self-managed)\ncountry PL: DFS-ETSI\n' ;;
        'dev')
            if [[ -e /tmp/reloads || $scenario == existing-interface ]]; then
                printf 'phy#0\n\tInterface wave7-diag-ap0\n'
            fi
            ;;
        'dev wave7-diag-ap0 info')
            local freq=2412
            [[ $scenario != wrong-channel ]] || freq=2437
            printf 'Interface wave7-diag-ap0\n\tifindex 17\n\twdev 0x1\n\taddr %s\n\ttype AP\n\twiphy 0\n\tchannel 1 (%s MHz), width: 20 MHz, center1: %s MHz\n' "$fixture_mac" "$freq" "$freq"
            ;;
        *) return 99 ;;
    esac
}
wifi() {
    [[ $* == reload ]] || return 99
    printf 'reload\n' >>/tmp/reloads
    [[ $scenario != reload-fail ]] || return 7
    mkdir /tmp/wave7-coldboot-ap-attempt
}
ubus() {
    case "$*" in
        '-t 2 call network.wireless status {}') printf '{\n\t\n}\n' ;;
        '-t 2 call service get_data {"type":"wifi-device"}'|'-t 2 call service get_data {"type":"wifi-iface"}')
            if [[ $scenario == foreign-service || $scenario == active-foreign-service ]]; then printf '{"foreign":{}}\n'; else printf '{\n\t\n}\n'; fi
            ;;
        '-t 2 call network.wireless status {"device":"diag_radio"}')
            if [[ $scenario == held ]]; then
                printf '%s\n' '{"diag_radio":{"up":false,"coldboot_attempted":true,"pending":false,"retry_setup_failed":true,"config":{"key":"synthetic-leak-canary"}}}'
            else
                printf '%s\n' '{"diag_radio":{"up":true,"coldboot_attempted":true,"pending":false,"retry_setup_failed":false,"config":{"key":"synthetic-leak-canary"}}}'
            fi
            ;;
        '-t 2 call hostapd.wave7-diag-ap0 get_status')
            if [[ $scenario == late-config-change ]]; then
                uci set wireless.diag_bss.key=synthetic-leak-canary
                uci commit wireless
            fi
            local reported_mac=$fixture_mac
            [[ $scenario != wrong-bssid ]] || reported_mac=02:12:34:56:78:9b
            local reported_ssid
            reported_ssid=$(jq -r .ssid "$fixture/credentials.json")
            [[ $scenario != changed-ssid ]] || reported_ssid=$(uci -q get wireless.diag_bss.ssid)
            [[ $scenario != wrong-ssid ]] || reported_ssid=synthetic-leak-canary
            jq -cn --arg mac "$reported_mac" --arg ssid "$reported_ssid" \
                '{status:"ENABLED",driver:"nl80211",phy:"phy0",freq:2412,bssid:$mac,ssid:$ssid}'
            ;;
        *) return 99 ;;
    esac
}
sleep() { :; }
selection=$(coldboot_ap_preflight | coldboot_ap_preflight_key /dev/stdin)
case "$scenario" in
    existing-config) printf "config wifi-device 'foreign'\n" >/etc/config/wireless ;;
    pending-network) uci set network.lan.ipaddr=192.168.76.99 ;;
    prior-attempt) mkdir /tmp/wave7-coldboot-ap-attempt ;;
    prior-config) mkdir /tmp/wave7-coldboot-ap-configure ;;
    wrong-selection) selection=$(printf wrong | stream_digest) ;;
esac
args=("$stock" "$boot" 6.18.64 "$knote" "$module" fixture "$original_note" fixture fixture)
replacement=()
case "$scenario" in
    development-*)
        cp /tmp/replacement.note "$note_dir/.note.gnu.build-id"
        [[ $scenario != development-wrong-rf ]] || rf_hash=$(printf wrong | stream_digest)
        [[ $scenario != development-wrong-note ]] || replacement_note=$(printf wrong | stream_digest)
        replacement=("$replacement_hash" "$replacement_note" "$rf_hash")
        # A legacy development replacement can observe but cannot enable RF.
        [[ $scenario != development-unpinned ]] || replacement=("$replacement_hash" "$replacement_note")
        ;;
esac
args+=("${replacement[@]}" phy0 2412 PL HT20 "$selection")
rc=0
# Run in a normal errexit shell, not as the condition of an if statement.
set +e
( set -e; coldboot_ap_configure "${args[@]}" ) >/tmp/transaction.log 2>&1
rc=$?
set -e
if rg -q 'synthetic-leak-canary|synthetic .*key|Fixture .*quotes' /tmp/transaction.log; then
    echo 'secret appeared in transaction output' >&2; exit 1
fi
cat /tmp/transaction.log
[[ $(digest /etc/config/network) == "$network_hash" ]]
case "$scenario" in
    development-success)
        [[ $rc == 0 && $(cat /tmp/reloads) == reload ]]
        rg -Fxq COLD_BOOT_AP_CONFIGURE_PASS /tmp/transaction.log
        rg -Fxq "loaded_development_sha256=$replacement_hash" /tmp/transaction.log
        coldboot_ap_active_identity "${args[@]:0:9}" "$replacement_hash" "$replacement_note" \
            wave7-diag-ap0 phy0 2412 PL >/tmp/active-identity
        rg -Fxq "loaded_development_sha256=$replacement_hash" /tmp/active-identity
        ;;
    success)
        [[ $rc == 0 && $(cat /tmp/reloads) == reload ]]
        rg -Fxq COLD_BOOT_AP_CONFIGURE_PASS /tmp/transaction.log
        [[ $(uci -q get wireless.diag_bss.key) == "$(jq -r .key "$fixture/credentials.json")" &&
           $(uci -q get wireless.diag_bss.ssid) == "$(jq -r .ssid "$fixture/credentials.json")" &&
           $(stat -c %a /etc/config/wireless) == 600 ]]
        [[ ! -e /tmp/wave7-coldboot-ap-configure/config ]]
        active_args=("${args[@]:0:9}" wave7-diag-ap0 phy0 2412 PL)
        coldboot_ap_active_identity "${active_args[@]}" >/tmp/active-identity
        rg -Fxq 'wdev=0x1' /tmp/active-identity
        rg -Fxq 'ap_config_binding=matched' /tmp/active-identity
        scenario=held
        if (coldboot_ap_active_identity "${active_args[@]}") >/tmp/retained.log 2>&1; then
            echo 'retained interface accepted as active' >&2; exit 1
        fi
        scenario=success
        # The same wdev/parent/status can survive changes to the private
        # input. In the old harness the key/bridge changes and a matching
        # changed hostapd/UCI SSID would all be accepted. Exercise the
        # original active observer with those independent mutations.
        cp /etc/config/wireless /tmp/original-wireless
        cp /etc/config/network /tmp/original-network
        expect_binding_rejection() {
            local label=$1
            if (coldboot_ap_active_identity "${active_args[@]}") >/tmp/binding-rejected 2>&1; then
                echo "changed AP configuration accepted: $label" >&2; exit 1
            fi
            rg -Fq 'original private AP configuration binding changed' /tmp/binding-rejected
            ! rg -q 'synthetic-leak-canary|synthetic .*key|Fixture .*quotes' /tmp/binding-rejected
            printf 'PASS active binding rejected %s\n' "$label"
        }
        for scenario in changed-key changed-ssid changed-bridge changed-network pending-wireless active-foreign-service \
            runtime-override missing-seal seal-permissions wireless-symlink; do
            case "$scenario" in
                changed-key) uci set wireless.diag_bss.key=synthetic-leak-canary; uci commit wireless ;;
                changed-ssid) uci set wireless.diag_bss.ssid=synthetic-leak-canary; uci commit wireless ;;
                changed-bridge) uci set wireless.diag_bss.network=foreign; uci commit wireless ;;
                changed-network) uci set network.lan.ipaddr=192.168.76.99; uci commit network ;;
                pending-wireless) uci set wireless.diag_bss.key=synthetic-leak-canary ;;
                active-foreign-service) : ;;
                runtime-override) mkdir -p /var/run/uci; printf 'foreign\n' >/var/run/uci/wireless ;;
                missing-seal) mv /tmp/wave7-coldboot-ap-configure/wireless.sha256 /tmp/saved-seal ;;
                seal-permissions) chmod 644 /tmp/wave7-coldboot-ap-configure/wireless.sha256 ;;
                wireless-symlink) rm /etc/config/wireless; ln -s /tmp/original-wireless /etc/config/wireless ;;
            esac
            expect_binding_rejection "$scenario"
            case "$scenario" in
                pending-wireless) uci revert wireless ;;
                runtime-override) rm /var/run/uci/wireless ;;
                missing-seal) mv /tmp/saved-seal /tmp/wave7-coldboot-ap-configure/wireless.sha256 ;;
                seal-permissions) chmod 600 /tmp/wave7-coldboot-ap-configure/wireless.sha256 ;;
                wireless-symlink) rm /etc/config/wireless ;;
            esac
            cp /tmp/original-wireless /etc/config/wireless
            chmod 600 /etc/config/wireless
            cp /tmp/original-network /etc/config/network
            scenario=success
            coldboot_ap_active_identity "${active_args[@]}" >/tmp/active-identity
        done
        # Inject a change after the first guard, while collecting the
        # hostapd status; the trailing bracket must also reject it.
        scenario=late-config-change
        expect_binding_rejection "$scenario"
        cp /tmp/original-wireless /etc/config/wireless
        chmod 600 /etc/config/wireless
        scenario=late-static-payload
        if (coldboot_ap_active_identity "${active_args[@]}") >/tmp/static-rejected 2>&1; then
            echo 'changed static payload accepted after AP observation' >&2; exit 1
        fi
        rg -Fq 'static payload changed during active-state observation' /tmp/static-rejected
        printf 'PASS active binding rejected changed static payload\n'
        scenario=success
        set +e
        ( set -e; coldboot_ap_configure "${args[@]}" ) >/tmp/repeat.log 2>&1
        repeat=$?
        set -e
        [[ $repeat != 0 && $(cat /tmp/reloads) == reload ]]
        ;;
    rekey-success)
        [[ $rc == 0 && $(cat /tmp/reloads) == reload ]]
        rg -Fxq COLD_BOOT_AP_CONFIGURE_PASS /tmp/transaction.log
        [[ $(rg -Fxc 'wpa_group_rekey=30' /tmp/transaction.log) == 1 ]]
        [[ $(uci -q get wireless.diag_bss.wpa_group_rekey) == 30 &&
           $(uci -q get wireless.diag_bss.key) == "$(jq -r .key "$fixture/credentials.json")" &&
           $(stat -c %a /etc/config/wireless) == 600 ]]
        coldboot_ap_active_identity "${args[@]:0:9}" wave7-diag-ap0 phy0 2412 PL >/tmp/active-identity
        rg -Fxq 'wdev=0x1' /tmp/active-identity
        [[ $(rg -Fxc 'wpa_group_rekey=30' /tmp/active-identity) == 1 ]]
        ;;
    reload-fail|held|wrong-channel|wrong-bssid|wrong-parent|wrong-ssid)
        [[ $rc != 0 && $(cat /tmp/reloads) == reload && -s /etc/config/wireless ]]
        if rg -Fxq COLD_BOOT_AP_CONFIGURE_PASS /tmp/transaction.log; then exit 1; fi
        ;;
    wrong-credentials)
        [[ $rc != 0 && ! -e /tmp/reloads && ! -e /etc/config/wireless &&
           -d /tmp/wave7-coldboot-ap-configure && ! -e /tmp/wave7-coldboot-ap-configure/config ]]
        ;;
    *)
        [[ $rc != 0 && ! -e /tmp/reloads ]]
        ;;
esac
printf 'PASS remote AP transaction %s\n' "$scenario"
TRANSACTION
for scenario in success rekey-success reload-fail held wrong-channel wrong-bssid wrong-parent wrong-ssid wrong-credentials \
    existing-config existing-interface pending-network prior-attempt prior-config wrong-selection changed-regulatory foreign-service changed-static-payload \
    development-success development-wrong-rf development-wrong-note development-late-bytes development-unpinned development-wrong-radio; do
    # The successful lifecycle includes the complete active-binding mutation suite.
    budget=30
    [[ $scenario != success ]] || budget=180
    timeout --kill-after=3s "${budget}s" "${sandbox[@]}" --tmpfs /sys --tmpfs /etc --dir /etc/config -- \
        /bin/bash "$tmp/transaction.sh" "$root" "$tmp" "$here" "$scenario" >"$out/transaction-$scenario.log" 2>&1
    rg -Fxq "PASS remote AP transaction $scenario" "$out/transaction-$scenario.log"
    printf 'PASS remote AP transaction %s\n' "$scenario"
done
sha256sum "$here/wave7-ap-config.uc" "$here/wave7-ap-config-test.sh" "$here/wave7-smoke-remote.sh" \
    "$root/usr/bin/ucode" "$root/sbin/uci" "$root/usr/bin/jsonfilter" \
    "$root/usr/lib/ucode/uci.so" "$root/lib/ld-musl-aarch64.so.1" \
    "$here/native-proof-common.sh" >"$out/inputs.sha256"
(cd "$out"; sha256sum inputs.sha256 policy-revision policy.sha256 ./*.log) >"$out/evidence.sha256"
printf 'ap-config-fixture-verified\n' >"$out/status"
printf 'WAVE7 AP CONFIGURATION TRANSACTION SELF-TEST PASS (isolated, not RF qualification)\n'
