#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Executed by the host harness through a scheduler-owned Wave7 SSH session.
# Also used locally to generate the exact same payload manifest.
# BusyBox ash on Wave7 and bash on the host both support local and pipefail.
# shellcheck disable=SC3040,SC3043
set -eu
set -o pipefail
export LC_ALL=C

die() { printf 'Wave7 smoke: %s\n' "$*" >&2; exit 1; }
driver=wireless_ath12k_native

digest() {
    local output
    output=$(sha256sum "$1") || return 1
    printf '%s\n' "${output%% *}"
}

emit_digest() {
    local value
    value=$(digest "$2") || return 1
    printf '%s=%s\n' "$1" "$value"
}

stream_digest() {
    local output
    output=$(sha256sum) || return 1
    printf '%s\n' "${output%% *}"
}

# Emit paths relative to the selected root, independent of extraction
# location. Do not ignore a nonregular entry or a failed inventory read.
tree_manifest() (
    local path="$1" files sorted item bad
    [ -d "$path" ] && [ ! -L "$path" ] || return 1
    bad=$(find "$path" ! -type d ! -type f -print) || return 1
    [ -z "$bad" ] || return 1
    files=$(find "$path" -type f -print) || return 1
    [ -n "$files" ] || return 1
    sorted=$(printf '%s\n' "$files" | sort) || return 1
    while IFS= read -r item; do
        case "$item" in
            "$path/"*) ;;
            *) return 1 ;;
        esac
        case "$item" in *[!a-zA-Z0-9_./+-]*) return 1 ;; esac
        [ -f "$item" ] && [ ! -L "$item" ] || return 1
        sha256sum "$item" || return 1
    done <<EOF
$sorted
EOF
)

payload_manifest() (
    local root="$1" release="$2" path
    case "$release" in ''|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
    cd "$root" || return 1
    for path in etc/openwrt_release etc/openwrt_version \
        etc/wave7/native-radio-policy \
        etc/wave7/native-radio-firmware-5g.sha256 \
        etc/wave7/native-radio-firmware-6g.sha256 \
        lib/functions/wave7-native-radio.sh \
        lib/preinit/05_wave7_firstboot_watchdog \
        lib/preinit/81_wave7_native_payload \
        etc/init.d/wave7-firstboot-failsafe \
        lib/firmware/regulatory.db lib/firmware/regulatory.db.p7s; do
        [ -s "$path" ] && [ -f "$path" ] && [ ! -L "$path" ] || return 1
        sha256sum "$path" || return 1
    done
    tree_manifest "lib/modules/$release"
)

effective_root() {
    awk '{for (i=1;i<=NF;i++) if ($i ~ /^root=/) r=substr($i,6)}
         END {if (r=="") exit 1; print r}' /proc/cmdline
}

# Linux bridge FDB UAPI: MAC[6], low port byte, is_local,
# ageing_timer[4], high port byte, pad[3]. Input is actual raw records.
fdb_ports() {
    local mac="$1" file="$2"
    hexdump -v -e '16/1 "%02x " "\n"' "$file" |
        awk -v mac="$mac" '
        function byte(s) {return 16*(index("0123456789abcdef",substr(s,1,1))-1)+index("0123456789abcdef",substr(s,2,1))-1}
        NF==16 && $1$2$3$4$5$6==mac && $8=="00" {
            print byte($7)+256*byte($13)
        }' | sort -u
}

unique_port() {
    local ports
    ports=$(fdb_ports "$1" "$2") || return 1
    case "$ports" in ''|*[!0-9]*) return 1 ;; esac
    [ "$ports" -gt 0 ] || return 1
    printf '%s\n' "$ports"
}

# The SSH route alone cannot distinguish a bridged Wi-Fi peer from a
# physical LAN peer. Resolve the actual neighbor through the Linux bridge
# FDB's stable 16-byte UAPI record, including the high port-number byte.
# OpenWrt stock does not install the bridge command.
wired_path() {
    local peer peerport localip localport extra route neigh mac ports entry port n found=''
    IFS=' ' read -r peer peerport localip localport extra <<EOF
${SSH_CONNECTION:-}
EOF
    [ -n "$peer" ] && [ -n "$peerport" ] && [ -n "$localip" ] &&
        [ -n "$localport" ] && [ -z "$extra" ] || die 'missing SSH connection identity'
    route=$(ip route get "$peer" from "$localip") || die 'no management route'
    printf '%s\n' "$route" | awk '
        {for(i=1;i<NF;i++) if ($i=="dev") {n++; if($(i+1)!="br-lan") bad=1}}
        END {exit (n!=1 || bad)}' || die 'management route is not br-lan'
    neigh=$(ip neigh show to "$peer" dev br-lan) || die 'no management neighbor'
    mac=$(printf '%s\n' "$neigh" | awk '
        {for(i=1;i<NF;i++) if ($i=="lladdr") {n++; mac=tolower($(i+1))}}
        END {if(n!=1) exit 1; gsub(/:/,"",mac); print mac}') ||
        die 'management neighbor has no unique MAC'
    [ "${#mac}" -eq 12 ] || die 'invalid neighbor MAC'
    ports=$(unique_port "$mac" /sys/class/net/br-lan/brforward) ||
        die 'no unique learned management port'
    for entry in /sys/class/net/br-lan/brif/*; do
        [ -r "$entry/port_no" ] || continue
        n=$(cat "$entry/port_no") || return 1
        [ "$((n))" -eq "$ports" ] || continue
        [ -z "$found" ] || die 'ambiguous bridge port'
        found=${entry##*/}
    done
    [ -n "$found" ] || die 'learned port missing'
    port="/sys/class/net/$found"
    [ -L "$port/device" ] && [ ! -e "$port/phy80211" ] &&
        [ ! -e "$port/wireless" ] && [ "$(cat "$port/carrier")" = 1 ] ||
        die 'management peer is not on a live physical wired port'
    printf 'wired_port=%s\n' "$found"
}

board_identity() {
    [ "$(uname -m)" = aarch64 ] || die 'wrong architecture'
    [ "$(cat /tmp/sysinfo/board_name)" = acer,wave7 ] || die 'wrong board'
    wired_path
}

nand_root() {
    local dev
    [ "$(effective_root)" = /dev/ubiblock0_2 ] || die 'not a NAND root boot'
    dev=$(cat /sys/class/block/ubiblock0_2/dev) || return 1
    awk -v dev="$dev" '
        $5=="/rom" {
            rom++; if($3!=dev || $4!="/" || $6 !~ /^ro(,|$)/ ||
                $0 !~ / - squashfs /) bad=1
        }
        $5=="/overlay" {
            upper++; if($4!="/" || $6 !~ /^rw(,|$)/ ||
                $0 !~ / - ubifs ubi1:openwrt_data /) bad=1
        }
        / - ubifs / && $5!="/overlay" {bad=1}
        END {exit (bad || rom!=1 || upper!=1)}' /proc/self/mountinfo ||
        die 'unexpected NAND lower/overlay mount identity'
    [ "$(cat /sys/class/ubi/ubi0_1/name)" = kernel ] &&
        [ "$(cat /sys/class/ubi/ubi0_1/type)" = static ] &&
        [ "$(cat /sys/class/ubi/ubi0_2/name)" = ubi_rootfs ] &&
        [ "$(cat /sys/class/ubi/ubi0_2/type)" = dynamic ] &&
        [ -c /dev/ubi0_1 ] && [ -b /dev/ubiblock0_2 ] ||
        die 'unexpected physical UBI volume identity'
}

ram_root() {
    [ "$(effective_root)" = /dev/ram0 ] || die 'not a RAM root boot'
    awk '$5=="/rom" || $5=="/overlay" || / - ubifs / {bad=1}
         END {exit bad}' /proc/self/mountinfo || die 'RAM boot has a mounted NAND lower or overlay'
}

boot_id() {
    local id
    id=$(cat /proc/sys/kernel/random/boot_id) || return 1
    case "$id" in ''|*[!0-9a-f-]*) return 1 ;; esac
    printf '%s\n' "$id"
}

# Stock identity is a baseline measured from the actual original boot.
# Unlike native acceptance it does not pretend a stripped, zero-filled
# runtime build-ID note establishes the exact loaded kernel.
stock_platform() {
    local compatible="$1" dev found='' owner
    for dev in /sys/bus/platform/devices/*; do
        [ -r "$dev/of_node/compatible" ] || continue
        tr '\000' '\n' < "$dev/of_node/compatible" | grep -Fxq "$compatible" || continue
        [ -z "$found" ] || die 'ambiguous stock platform identity'
        found=$(readlink -f "$dev") || return 1
    done
    [ -n "$found" ] && [ -L "$found/driver/module" ] || die 'stock platform is not bound'
    owner=$(readlink -f "$found/driver/module") || return 1
    [ "$(readlink -f "$found/driver")" = /sys/bus/platform/drivers/ath12k_wifi7_ahb ] ||
        die 'wrong stock platform driver'
    case "$owner" in /sys/module/ath12k|/sys/module/ath12k_wifi7) ;;
        *) die 'wrong stock platform owner' ;;
    esac
    printf 'stock_platform=%s %s %s\n' "$compatible" "$found" "$owner"
}

# Stock rollback must reproduce the exact filesystem, not the
# unrelated erased/padded tail of the dynamic UBI volume.
squashfs_bytes() {
    local file="$1" size
    [ "$(hexdump -v -n 4 -e '1/1 "%02x"' "$file")" = 68737173 ] || return 1
    size=$(hexdump -v -s 40 -n 8 -e '1/1 "%02x\n"' "$file" |
        awk '
        function byte(s) {return 16*(index("0123456789abcdef",substr(s,1,1))-1)+index("0123456789abcdef",substr(s,2,1))-1}
        BEGIN {scale=1}
        {if(NF!=1 || length($1)!=2) bad=1; total+=byte($1)*scale; scale*=256}
        END {if(bad || NR!=8 || total<96 || total>29204480) exit 1; printf "%.0f\n",total}') ||
        return 1
    printf '%s\n' "$size"
}

stock_identity() (
    local path name firmware count=0 report snapshot value release root_size
    board_identity || return 1
    nand_root || return 1
    [ "$(fw_printenv -n bootfail)" = 0 ] || die 'stock boot not committed'
    [ ! -e /rom/etc/wave7/native-radio-policy ] &&
        [ ! -L /rom/etc/wave7/native-radio-policy ] || die 'not a stock image'
    for path in /sys/module/wireless_*; do
        [ ! -e "$path" ] || die 'native module active during stock baseline'
    done
    for name in ath12k ath12k_wifi7 cfg80211 mac80211; do
        [ -d "/sys/module/$name" ] || die "missing stock module: $name"
    done
    stock_platform qcom,ipq5332-wifi || return 1
    stock_platform qcom,qcn6432-wifi || return 1
    snapshot=$(
        for path in /sys/class/remoteproc/*; do
            [ -d "$path" ] || continue
            [ "$(cat "$path/state")" = running ] || die 'stock remoteproc not running'
            name=$(cat "$path/name") || return 1
            firmware=$(cat "$path/firmware") || return 1
            printf '%s %s\n' "$name" "$firmware"
        done
    ) || return 1
    count=$(printf '%s\n' "$snapshot" | wc -l)
    [ "$count" -eq 3 ] || die 'expected original root and both UserPDs'
    printf '%s\n' "$snapshot" | sort | sed 's/^/stock_remoteproc=/'
    [ -z "$(cat /sys/module/firmware_class/parameters/path)" ] ||
        die 'unexpected stock firmware override'
    release=$(uname -r) || return 1
    for path in "updates/$release" updates "$release"; do
        [ ! -e "/lib/firmware/$path/ath12k" ] && [ ! -L "/lib/firmware/$path/ath12k" ] ||
            die 'higher priority stock firmware tree'
    done
    report=$(iw dev) || die 'stock nl80211 unavailable'
    printf '%s\n' "$report" | grep -Eq '^[[:space:]]*type AP$' || die 'stock AP absent'
    printf '%s\n' "$report" | grep -Eq '^[[:space:]]*channel [0-9]+ ' || die 'stock AP channel absent'
    # Record stable AP identities, link topology and RF configuration, not
    # dynamic ifindexes, wdev IDs, counters or station associations.
    printf '%s\n' "$report" | awk '
        $1=="Interface" || $1=="addr" || $1=="ssid" || $1=="type" ||
        $1=="channel" || $1=="Radios:" || ($1=="-" && $2=="link" && $3=="ID") {
            $1=$1; print "stock_radio=" $0
        }'
    printf 'stock_release=%s\n' "$release"
    emit_digest stock_kernel_slot_sha256 /dev/ubi0_1 || return 1
    root_size=$(squashfs_bytes /dev/ubiblock0_2) || die 'invalid original SquashFS size'
    value=$(head -c "$root_size" /dev/ubiblock0_2 | stream_digest) || return 1
    printf 'stock_root_bytes=%s\nstock_root_sha256=%s\n' "$root_size" "$value"
    emit_digest stock_rom_release_sha256 /rom/etc/openwrt_release || return 1
    emit_digest stock_wireless_config_sha256 /etc/config/wireless || return 1
    cd / || return 1
    value=$(tree_manifest "lib/modules/$release" | stream_digest) || return 1
    printf 'stock_modules_sha256=%s\n' "$value"
    value=$(tree_manifest lib/firmware/ath12k | stream_digest) || return 1
    printf 'stock_firmware_sha256=%s\n' "$value"
)

stock_snapshot() {
    local id identity
    id=$(boot_id) || die 'missing boot identity'
    identity=$(stock_identity) || die 'stock identity verification failed'
    [ "$(boot_id)" = "$id" ] || die 'boot changed during observation'
    printf 'boot_id=%s\n%s\n' "$id" "$identity"
    printf 'STOCK_SNAPSHOT_PASS\n'
}

# Each native observation is tied to exact attested files and loaded code.
# All arguments were parsed as data from the local artifact receipt.
image_helper() (
    set +o pipefail
    "$@"
)

native_payload() {
    local mode="$1" release="$2" band="$3" kernel_note="$4" payload="$5"
    local kernel_size="$6" kernel_hash="$7" root_size="$8" root_hash="$9" actual
    board_identity
    [ "$(uname -r)" = "$release" ] || die 'kernel release mismatch'
    [ "$(digest /sys/kernel/notes)" = "$kernel_note" ] || die 'running kernel note mismatch'
    case "$mode" in
        nand)
            nand_root
            lower=/rom
            [ "$(cat /sys/class/ubi/ubi0_1/data_bytes)" = "$kernel_size" ] ||
                die 'NAND kernel slot length mismatch'
            [ "$(digest /dev/ubi0_1)" = "$kernel_hash" ] || die 'NAND kernel FIT mismatch'
            actual=$(head -c "$root_size" /dev/ubiblock0_2 | stream_digest) || return 1
            [ "$actual" = "$root_hash" ] || die 'NAND SquashFS mismatch'
            [ "$(fw_printenv -n bootfail)" = 0 ] || die 'native boot not committed'
            ;;
        ram) ram_root; lower=/ ;;
        *) die 'unknown boot mode' ;;
    esac
    actual=$(payload_manifest "$lower" "$release" | stream_digest) || die 'invalid immutable payload'
    [ "$actual" = "$payload" ] || die 'immutable payload differs from attested image'
    actual=$(payload_manifest / "$release" | stream_digest) || die 'invalid live payload'
    [ "$actual" = "$payload" ] || die 'live payload differs from attested image'
    # The live helper is included in the exact payload digest, so this is
    # the qualified image implementation, not an arbitrary overlay script.
    # shellcheck source=/dev/null
    . /lib/functions/wave7-native-radio.sh
    marker=$(image_helper wave7_native_radio_marker) || return 1
    [ "$(image_helper wave7_native_radio_policy "$marker")" = "$driver separate" ] ||
        die 'wrong immutable native policy'
    image_helper wave7_native_radio_preflight_payload "$marker" /etc "$release" || return 1
    [ "$(image_helper wave7_native_radio_rf_band /sys)" = "$band" ] || die 'live DT RF path differs'
    image_helper wave7_native_radio_firmware_guard "$marker" /sys /lib/firmware "$release" || return 1
    printf 'kernel_note_sha256=%s\npayload_sha256=%s\nrf_band=%s\n' "$kernel_note" "$payload" "$band"
}

native_group_identity() {
    local note="$1"
    image_helper wave7_native_radio_guard "$marker" /sys /etc running || die 'native group not running'
    [ "$(digest "/sys/module/$driver/notes/.note.gnu.build-id")" = "$note" ] ||
        die 'loaded production module note mismatch'
}

native_running() {
    local note="$1" path
    native_group_identity "$note"
    printf 'loaded_module_note_sha256=%s\n' "$note"
    for path in /sys/class/remoteproc/*; do
        [ -d "$path" ] || continue
        printf 'remoteproc=%s %s %s\n' "$(cat "$path/name")" "$(cat "$path/state")" "$(cat "$path/firmware")"
    done
    iw phy
    iw dev
    wired_path
}

# Re-attest the exact boot payload, original paired platform owners and
# the single AP interface used by the shared traffic measurement.
# The shared native-proof functions are supplied in the SSH script stream.
native_ap_identity() (
    local expected_boot="$1" mode="$2" release="$3" band="$4"
    local knote="$5" mnote="$6" payload="$7" ksize="$8" khash="$9"
    shift 9
    local rsize="$1" rhash="$2" ap="$3" id ipq qcn info interface again
    native_iface_valid "$ap" || die 'invalid AP interface'
    id=$(boot_id) || die 'missing boot identity'
    [ "$id" = "$expected_boot" ] || die 'not the verified native boot'
    native_payload "$mode" "$release" "$band" "$knote" "$payload" "$ksize" "$khash" "$rsize" "$rhash" >/dev/null
    native_boot_receipts >/dev/null
    native_group_identity "$mnote"
    ipq=$(image_helper wave7_native_radio_platform /sys qcom,ipq5332-wifi) || die 'missing integrated platform owner'
    qcn=$(image_helper wave7_native_radio_platform /sys qcom,qcn6432-wifi) || die 'missing hybrid platform owner'
    [ "$ipq" != "$qcn" ] || die 'duplicate physical platform owner'
    info=$(iw dev "$ap" info) || die 'cannot observe AP with iw'
    interface=$(native_interface_snapshot /sys "$ap" AP "$info" "$ipq" "$qcn") ||
        die 'AP physical identity rejected'
    again=$(iw dev "$ap" info) || die 'cannot reobserve AP with iw'
    [ "$interface" = "$(native_interface_snapshot /sys "$ap" AP "$again" "$ipq" "$qcn")" ] ||
        die 'AP identity changed during observation'
    native_group_identity "$mnote"
    [ "$(boot_id)" = "$id" ] || die 'boot changed during observation'
    [ "$(digest /sys/kernel/notes)" = "$knote" ] || die 'kernel note changed'
    printf 'boot_id=%s\nkernel_release=%s\nkernel_note_sha256=%s\nmodule_note_sha256=%s\npayload_sha256=%s\n' \
        "$id" "$release" "$knote" "$mnote" "$payload"
    printf 'ipq5332=%s\nqcn6432=%s\n' "$(readlink -f "$ipq")" "$(readlink -f "$qcn")"
    printf '%s\n' "$interface"
    wired_path
)

native_boot_receipts() {
    local path
    for path in wave7-native-preflight-ready wave7-autoprobe-attempted \
        wave7-autoprobe-success wave7-autoprobe-finished wave7-keep-boot; do
        [ -f "/tmp/$path" ] && [ ! -L "/tmp/$path" ] ||
            die "missing original boot-owner receipt: $path"
    done
    # Do not create any success marker or modify bootfail here.
    cat /tmp/wave7-native-start.txt
}

idle_wireless() {
    local report radios name status values value
    report=$(iw dev) || return 1
    if printf '%s\n' "$report" | grep -Eq '^[[:space:]]*Interface '; then
        die 'wireless interfaces still exist; quiesce through normal userspace'
    fi
    [ -z "$(uci changes wireless)" ] || die 'uncommitted wireless configuration'
    radios=$(uci show wireless | sed -n 's/^wireless\.\([^.=]*\)=wifi-device$/\1/p') || return 1
    for name in $radios; do
        [ "$(uci -q get "wireless.$name.disabled")" = 1 ] || die "radio not disabled: $name"
    done
    status=$(ubus call network.wireless status) || return 1
    values=$(printf '%s\n' "$status" | jsonfilter -e '@.*.up' -e '@.*.pending') || return 1
    for value in $values; do
        [ "$value" = false ] || die 'netifd still owns active or pending wireless operation'
    done
    for name in /proc/[0-9]*/exe; do
        [ -L "$name" ] || continue
        value=$(readlink "$name") || continue
        case "$value" in */wireless-dfs-store|*/wireless-dfs-store\ \(deleted\))
            die 'DFS store daemon still active; stop it orderly before group retirement' ;;
        esac
    done
    [ "$(iw dev)" = "$report" ] || die 'wireless inventory changed while checking quiescence'
}

# A normal platform remove callback closes and retires the complete
# shared group while both original devices remain available to its
# physical fence. Detach the second callback only after checking that
# the first remove has actually shut down all firmware and wiphy owners.
# The driver deliberately pins module text on failed retirement.
group_retired() {
    local ipq="$1" qcn="$2" pd1 pd2 root proc node report
    pd1=$(image_helper wave7_native_radio_child /sys "$ipq" qcom,ipq5332-wcss-ahb-mpd) || return 1
    pd2=$(image_helper wave7_native_radio_child /sys "$qcn" qcom,ipq5332-wcss-pcie-mpd) || return 1
    [ "$pd1" != "$pd2" ] || return 1
    root=${pd1%/*}
    [ "$root" = "${pd2%/*}" ] || return 1
    image_helper wave7_native_radio_compatible "$root" qcom,ipq5332-q6-mpd || return 1
    for node in "$root" "$pd1" "$pd2"; do
        proc=$(image_helper wave7_native_radio_of_processor /sys "$node") || return 1
        [ "$(cat "$proc/state")" = offline ] || return 1
        printf 'retired_remoteproc=%s offline\n' "$(cat "$proc/name")"
    done
    # The family is still registered until rmmod; a successful empty
    # wiphy dump is distinct from the absent-family check after rmmod.
    report=$(iw phy) || return 1
    [ -z "$report" ] || return 1
    [ -z "$(iw dev)" ] || return 1
    for node in /sys/class/ieee80211/*; do
        [ ! -e "$node" ] && [ ! -L "$node" ] || return 1
    done
    wired_path
}

unbind_group() {
    local ipq qcn bus first second
    ipq=$(image_helper wave7_native_radio_platform /sys qcom,ipq5332-wifi) || return 1
    qcn=$(image_helper wave7_native_radio_platform /sys qcom,qcn6432-wifi) || return 1
    [ "$ipq" != "$qcn" ] || return 1
    bus=$(readlink -f "$ipq/driver") || return 1
    [ "$(readlink -f "$qcn/driver")" = "$bus" ] || return 1
    [ "$(readlink -f "$bus/module")" = "/sys/module/$driver" ] || return 1
    first=${ipq##*/}
    second=${qcn##*/}
    printf 'ABOUT_TO_RETIRE_NATIVE_GROUP %s %s\n' "$first" "$second"
    printf '%s\n' "$first" > "$bus/unbind" || return 1
    [ ! -L "$ipq/driver" ] && [ "$(readlink -f "$qcn/driver")" = "$bus" ] || return 1
    group_retired "$ipq" "$qcn" || return 1
    printf 'NATIVE_PAIRED_RETIREMENT_PASS\n'
    printf '%s\n' "$second" > "$bus/unbind" || return 1
    [ ! -L "$ipq/driver" ] && [ ! -L "$qcn/driver" ] || return 1
    group_retired "$ipq" "$qcn" || return 1
}

native_offline() {
    local reply
    image_helper wave7_native_radio_guard "$marker" /sys /etc offline || die 'original physical group not offline'
    if reply=$(iw phy 2>&1); then
        die 'nl80211 still registered after group retirement'
    fi
    [ "$reply" = 'nl80211 not found.' ] || die "unexpected nl80211 probe result: $reply"
    wired_path
}

native_action() (
    local action="$1" expected_boot="$2" mode="$3" release="$4" band="$5"
    local knote="$6" mnote="$7" payload="$8" ksize="$9"
    shift 9
    local khash="$1" rsize="$2" rhash="$3" id
    work=''
    # shellcheck disable=SC2154
    trap 'rc=$?; trap - EXIT; dmesg >&2 || :; if [ -n "$work" ]; then rm -rf -- "$work"; fi; exit "$rc"' EXIT
    id=$(boot_id) || die 'missing boot identity'
    case "$action" in
        verify) [ "$id" != "$expected_boot" ] || die 'not a new native boot' ;;
        cycle) [ "$id" = "$expected_boot" ] || die 'not the previously verified native boot' ;;
        *) die 'unknown native action' ;;
    esac
    printf 'boot_id=%s\n' "$id"
    native_payload "$mode" "$release" "$band" "$knote" "$payload" "$ksize" "$khash" "$rsize" "$rhash"
    native_boot_receipts
    native_running "$mnote"
    [ "$(boot_id)" = "$id" ] || die 'boot changed during native observation'
    printf 'NATIVE_INITIAL_RUNNING_PASS\n'
    [ "$action" = cycle ] || return 0

    # Paired devices share firmware, DMA and family ownership. The
    # first explicit unbind retires the whole group; the second detaches
    # the remaining callback. Never force or retry failed retirement.
    idle_wireless
    work=$(mktemp -d /tmp/wave7-native-smoke.XXXXXXXX) || return 1
    trap 'exit 130' INT
    trap 'exit 143' TERM
    unbind_group || die 'paired group retirement failed; preserve retained owners and recover'
    rmmod "$driver" || die 'group unload failed; use qualified recovery path'
    native_offline
    [ "$(boot_id)" = "$id" ] || die 'boot changed during group retirement'
    printf 'NATIVE_GROUP_OFFLINE_PASS\n'

    # Reuse the qualified image's complete offline preflight and one-shot
    # startup; private receipts never overwrite the first-boot owner.
    printf 'ABOUT_TO_REBIND_NATIVE_GROUP\n'
    if ! image_helper wave7_native_radio_start "$marker" /sys /etc "$work/modprobe.log" "$work/attempted"; then
        cat "$work/modprobe.log" 2>/dev/null || :
        die 'group rebind failed; use qualified recovery path'
    fi
    native_running "$mnote"
    [ "$(boot_id)" = "$id" ] || die 'boot changed during group rebind'
    printf 'NATIVE_GROUP_REBIND_PASS\n'
)

# Cold-boot diagnostics deliberately do not consume the production
# startup/retirement receipts. These are read-only runtime observations,
# not a physical reset witness or permission to expose the device.
coldboot_platform() (
    local sys="$1" compatible="$2" dev found=''
    for dev in "$sys/bus/platform/devices/"*; do
        [ -r "$dev/of_node/compatible" ] || continue
        tr '\000' '\n' < "$dev/of_node/compatible" | grep -Fxq "$compatible" || continue
        [ -z "$found" ] || die 'ambiguous cold-boot physical platform'
        found=$(readlink -f "$dev") || return 1
    done
    [ -n "$found" ] || die 'missing cold-boot physical platform'
    printf '%s\n' "$found"
)

coldboot_radio_inventory() (
    local sys="$1" phase="$2" module="$3" ipq qcn dev owner phy parent
    local proc name firmware node count=0 root='' pd1='' pd2='' root_count=0
    local ipq_phys=0 qcn_phys=0 expected
    case "$phase" in unexposed) expected=offline ;; running) expected=running ;; *) die 'unknown cold-boot phase' ;; esac
    ipq=$(coldboot_platform "$sys" qcom,ipq5332-wifi) || return 1
    qcn=$(coldboot_platform "$sys" qcom,qcn6432-wifi) || return 1
    [ "$ipq" != "$qcn" ] || die 'duplicate physical platform'
    for dev in "$ipq" "$qcn"; do
        if [ "$phase" = unexposed ]; then
            [ ! -e "$dev/driver" ] && [ ! -L "$dev/driver" ] ||
                die 'cold-boot radio already bound before manual exposure'
        else
            [ -L "$dev/driver/module" ] || die 'cold-boot platform has no module owner'
            owner=$(readlink -f "$dev/driver/module") || return 1
            [ "$owner" = "$(readlink -f "$sys/module/$module")" ] ||
                die 'cold-boot platform bound to another module'
            [ "$(readlink -f "$dev/driver")" = "$(readlink -f "$sys/bus/platform/drivers/$module")" ] ||
                die 'unexpected cold-boot platform driver'
            for node in "$dev/driver/bind" "$dev/driver/unbind"; do
                [ ! -e "$node" ] && [ ! -L "$node" ] || die 'cold-boot bind/unbind is exposed'
            done
        fi
    done
    if [ "$phase" = unexposed ]; then
        [ ! -e "$sys/module/$module" ] || die 'diagnostic module already loaded'
    else
        [ -d "$sys/module/$module" ] || die 'diagnostic module absent'
    fi
    for phy in "$sys/class/ieee80211/"*; do
        [ -e "$phy" ] || [ -L "$phy" ] || continue
        [ "$phase" = running ] || die 'wireless device exposed before manual start'
        [ -L "$phy/device" ] || die 'wiphy lacks original physical owner'
        parent=$(readlink -f "$phy/device") || return 1
        case "$parent" in
            "$ipq") ipq_phys=$((ipq_phys+1)) ;;
            "$qcn") qcn_phys=$((qcn_phys+1)) ;;
            *) die 'foreign wiphy in cold-boot candidate' ;;
        esac
        printf 'wiphy=%s %s\n' "${phy##*/}" "$parent"
    done
    if [ "$phase" = running ]; then
        [ "$ipq_phys" -eq 1 ] && [ "$qcn_phys" -eq 1 ] ||
            die 'both physical radios must expose exactly one wiphy'
    fi
    # Match the exact DT root and its integrated and hybrid UserPD
    # children, not an arbitrary set of three remoteproc names.
    for proc in "$sys/class/remoteproc/"*; do
        [ -d "$proc" ] || continue
        [ -L "$proc/device/of_node" ] || die 'remoteproc lacks original DT owner'
        node=$(readlink -f "$proc/device/of_node") || return 1
        [ -r "$node/compatible" ] || die 'remoteproc compatible absent'
        name=$(cat "$proc/name") || return 1
        firmware=$(cat "$proc/firmware") || return 1
        [ "$(cat "$proc/state")" = "$expected" ] || die 'unexpected cold-boot remoteproc state'
        if tr '\000' '\n' < "$node/compatible" | grep -Fxq qcom,ipq5332-q6-mpd; then
            [ -z "$root" ] || die 'duplicate cold-boot root'
            root=$node
            root_count=$((root_count+1))
        elif tr '\000' '\n' < "$node/compatible" | grep -Fxq qcom,ipq5332-wcss-ahb-mpd; then
            [ -z "$pd1" ] || die 'duplicate integrated UserPD'
            pd1=$node
        elif tr '\000' '\n' < "$node/compatible" | grep -Fxq qcom,ipq5332-wcss-pcie-mpd; then
            [ -z "$pd2" ] || die 'duplicate hybrid UserPD'
            pd2=$node
        else
            die 'unrecognized remoteproc in cold-boot candidate'
        fi
        count=$((count+1))
        printf 'remoteproc=%s %s %s %s\n' "$name" "$expected" "$firmware" "$node"
    done
    [ "$count" -eq 3 ] && [ "$root_count" -eq 1 ] &&
        [ -n "$pd1" ] && [ -n "$pd2" ] &&
        [ "${pd1%/*}" = "$root" ] && [ "${pd2%/*}" = "$root" ] ||
        die 'incomplete original remoteproc group'
    printf 'ipq5332=%s\nqcn6432=%s\n' "$ipq" "$qcn"
)

coldboot_reboot_policy() (
    local sys="$1" proc="$2" dev="$3" file
    [ "$(cat "$proc/sys/kernel/panic")" = 0 ] || die 'automatic panic reboot enabled'
    if [ -e "$proc/sys/kernel/sysrq" ]; then
        [ "$(cat "$proc/sys/kernel/sysrq")" = 0 ] || die 'SysRq enabled'
    fi
    for file in "$sys/kernel/kexec_loaded" "$sys/kernel/kexec_crash_loaded"; do
        if [ -e "$file" ]; then [ "$(cat "$file")" = 0 ] || die 'kexec image loaded'; fi
    done
    for file in "$sys/class/watchdog/"* "$dev/watchdog"*; do
        [ ! -e "$file" ] && [ ! -L "$file" ] || die 'watchdog interface present'
    done
    # Absence of Linux watchdog interfaces does not establish that the
    # bootloader/secure watchdog is disarmed. That is a separate board
    # qualification, not an inference made by this observation.
    printf 'linux_reboot_policy=observed-disabled\n'
)

# Verify immutable diagnostic intent independently of command line.
coldboot_dt_policy() {
    local property="$1/chosen/wireless-redox,coldboot-diagnostic"
    [ -f "$property" ] && [ ! -L "$property" ] && [ ! -s "$property" ]
}

# Require all sysfs VFS mounts and superblocks to be read-only.
coldboot_mount_policy() {
    awk '
      function readonly(options) {return ("," options ",") ~ /,ro,/}
      {
        separator=0
        for(i=7;i<=NF;i++) if($i=="-") {separator=i; break}
        if(!separator || separator+3!=NF) {bad=1; next}
        type=$(separator+1)
        if(type=="debugfs" || type=="tracefs") bad=1
        if(type=="sysfs" && (!readonly($6) || !readonly($(separator+3)))) bad=1
        if($5=="/sys") {
          root++
          if(type!="sysfs" || $4!="/") bad=1
        }
      }
      END {exit (bad || root!=1)}
    ' "$1"
}

# Match the RAM-only boot policy without accepting a later conflicting key.
coldboot_cmdline() {
    awk '
      {
        for(i=1;i<=NF;i++) {
          split($i,kv,"="); key=kv[1]
          if(key=="root" || key=="rdinit" || key=="panic" ||
             key=="wave7.coldboot" || key=="ubi.no_autoattach" ||
             key=="clk_ignore_unused") {
            count[key]++; value[key]=$i
          } else if (key ~ /^wave7\./) bad=1
        }
      }
      END {
        if(bad || count["root"]!=1 || value["root"]!="root=/dev/ram0" ||
           count["rdinit"]!=1 || value["rdinit"]!="rdinit=/init" ||
           count["panic"]!=1 || value["panic"]!="panic=0" ||
           count["wave7.coldboot"]!=1 || value["wave7.coldboot"]!="wave7.coldboot=1" ||
           count["ubi.no_autoattach"]!=1 || value["ubi.no_autoattach"]!="ubi.no_autoattach=1" ||
           count["clk_ignore_unused"]!=1 || value["clk_ignore_unused"]!="clk_ignore_unused") exit 1
      }' "$1"
}

# Screen the envelope version and length before using its selector. The
# installed digest and the driver's original board checks still apply.
coldboot_ap_record_kind() {
    local file="$1" size header
    [ -f "$file" ] && [ ! -L "$file" ] || return 1
    size=$(stat -c %s "$file") || return 1
    header=$(hexdump -v -n 16 -e '1/1 "%02x"' "$file") || return 1
    case "$size:$header" in
        76:573752460[12]*) printf 'integrated\n' ;;
        84:5737524603022401504c530057370101|84:5737524604032401504c530057370101) printf 'companion\n' ;;
        *) return 1 ;;
    esac
}

# AP selection is atomic. The userspace and firmware trees already cover
# the helper and binary. Include their exact installed selector under /etc
# only for an AP root so that previous diagnostic identities stay intact.
coldboot_rf_manifest() (
    local selector=etc/wave7/native-radio-firmware-ap.sha256
    local helper=lib/functions/wave7-native-ap.sh
    local relative=IPQ5332/hw1.0/wave7-rf-v1.bin path present=0 actual
    local profile="lib/firmware/ath12k/$relative"
    cd "$1" || return 1
    for path in etc etc/wave7 lib lib/functions lib/firmware lib/firmware/ath12k \
        lib/firmware/ath12k/IPQ5332 lib/firmware/ath12k/IPQ5332/hw1.0; do
        [ ! -L "$path" ] || return 1
    done
    for path in "$selector" "$helper" "$profile"; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            [ -f "$path" ] && [ ! -L "$path" ] && [ -s "$path" ] || return 1
            present=$((present+1))
        fi
    done
    [ "$present" -ne 0 ] || return 0
    [ "$present" -eq 3 ] && coldboot_ap_record_kind "$profile" >/dev/null || return 1
    actual=$(digest "$profile") || return 1
    printf '%s  %s\n' "$actual" "$relative" | cmp -s - "$selector" || return 1
    sha256sum "$selector"
)

coldboot_ap_rf_matches() {
    local root="$1" expected="$2" profile=lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin
    [ -n "$expected" ] || return 1
    coldboot_rf_manifest "$root" >/dev/null &&
        [ "$(digest "$root/$profile")" = "$expected" ]
}

# The complete emitted FIT is verified separately by the packaging owner.
# This runtime subset binds shared boot policy, modules, all preinit
# hooks, original firmware bytes and the automatic late-boot policy.
# Record the literal relative symlink target rather than following it;
# the script bytes are already covered by payload_manifest.
coldboot_policy_manifest() (
    local root="$1" policy=etc/sysctl.d/99-wave7-coldboot.conf
    local service=etc/rc.d/S99wave7-firstboot-failsafe target
    cd "$root" || return 1
    [ -f "$policy" ] && [ ! -L "$policy" ] || return 1
    printf '%s\n' 'kernel.panic=0' | cmp -s - "$policy" || return 1
    [ -L "$service" ] || return 1
    target=$(readlink "$service") || return 1
    [ "$target" = ../init.d/wave7-firstboot-failsafe ] &&
        [ -f "$service" ] || return 1
    sha256sum "$policy" || return 1
    printf 'symlink %s -> %s\n' "$service" "$target" || return 1
    coldboot_rf_manifest .
)
# The original verified RAM root is also the source of the live AP
# userspace authority. Bind its immutable program/link/library/script
# inventory, not mutable UCI, /var/run, logs, or package database state.
# Emit root-relative, type-aware entries; do not follow a symlink into
# the host while examining an extracted image.
coldboot_userspace_manifest() (
    local root="$1" path
    cd "$root" || return 1
    # Require real parent directories before traversing any child path.
    for path in bin sbin usr usr/bin usr/sbin usr/lib usr/libexec usr/share lib \
        lib/config lib/functions lib/netifd lib/network lib/wifi \
        usr/lib/ucode usr/share/acl.d usr/share/hostap usr/share/libubox \
        usr/share/schema usr/share/ucode etc etc/init.d etc/capabilities; do
        [ -d "$path" ] && [ ! -L "$path" ] || return 1
    done
    for path in bin/busybox bin/ubus sbin/netifd sbin/uci sbin/wifi \
        usr/bin/ucode usr/bin/jsonfilter usr/sbin/iw usr/sbin/wpad; do
        [ -f "$path" ] && [ ! -L "$path" ] && [ -x "$path" ] || return 1
    done
    for path in etc/rc.common etc/init.d/network etc/init.d/wpad etc/capabilities/wpad.json lib/functions.sh; do
        [ -f "$path" ] && [ ! -L "$path" ] || return 1
    done
    # Include the complete program, library and shared-data trees rather
    # than maintaining a second list of package-level AP dependencies.
    # Exclude only mutable APK state and the separately pinned kernel,
    # firmware and preinit trees. The package verifier remains responsible
    # for signed ownership, ELF dependencies and complete emitted root replay.
    set -- bin sbin usr/bin usr/sbin usr/lib usr/libexec usr/share \
        etc/rc.common etc/init.d/network etc/init.d/wpad etc/capabilities/wpad.json
    for path in lib/*; do
        case "$path" in lib/apk|lib/modules|lib/firmware|lib/preinit) continue ;; esac
        set -- "$@" "$path"
    done
    printf 'coldboot-userspace-manifest-v1\n'
    # Separate canonical passes so host and target xargs batch sizes cannot
    # change the result. NUL-delimited paths prevent whitespace/newline
    # aliases; the restricted emitted alphabet is checked before logging.
    # shellcheck disable=SC2016 # Expanded by the xargs child shell.
    find "$@" -print0 | sort -zu | xargs -0 -r sh -c '
        for path do
            case "$path" in ""|*[!][a-zA-Z0-9_./+-]*) exit 1 ;; esac
            if [ -L "$path" ]; then
                target=$(readlink -n "$path" && printf .) || exit 1
                target=${target%.}
                case "$target" in ""|*[!][a-zA-Z0-9_./+-]*) exit 1 ;; esac
                printf "symlink %s -> %s\n" "$path" "$target"
            elif [ -d "$path" ]; then
                printf "directory %s\n" "$path"
            elif [ -f "$path" ]; then
                printf "file %s\n" "$path"
            else
                exit 1
            fi
        done
    ' sh || return 1
    find "$@" -type f -print0 | sort -zu | xargs -0 -r stat -c 'mode %a %n' || return 1
    find "$@" -type f -print0 | sort -zu | xargs -0 -r sha256sum
)

coldboot_payload_manifest() (
    local root="$1" release="$2"
    payload_manifest "$root" "$release" || return 1
    coldboot_policy_manifest "$root" || return 1
    cd "$root" || return 1
    tree_manifest lib/preinit || return 1
    tree_manifest lib/firmware/ath12k || return 1
    coldboot_userspace_manifest .
)

coldboot_payload_matches() {
    local actual
    actual=$(coldboot_payload_manifest "$1" "$2" | stream_digest) || return 1
    [ "$actual" = "$3" ]
}

coldboot_loaded_artifact() {
    local root="$1" module="$2" original_note="$3" replacement_hash="${4:-}" replacement_note="${5:-}" path note
    [ "$module" = wireless_ath12k_coldboot_native ] || return 1
    note="$original_note"
    if [ -n "$replacement_hash" ] || [ -n "$replacement_note" ]; then
        case "$replacement_hash$replacement_note" in *[!0-9a-f]*) return 1 ;; esac
        [ "${#replacement_hash}" -eq 64 ] && [ "${#replacement_note}" -eq 64 ] || return 1
        path="$root/tmp/wave7-development"
        [ -d "$path" ] && [ ! -L "$path" ] || return 1
        path="$path/$replacement_hash.ko"
        [ -f "$path" ] && [ ! -L "$path" ] && [ "$(digest "$path")" = "$replacement_hash" ] || return 1
        note="$replacement_note"
    fi
    [ "$(digest "$root/sys/module/$module/notes/.note.gnu.build-id")" = "$note" ]
}
coldboot_snapshot() (
    local phase="$1" stock="$2" expected="$3" release="$4" knote="$5"
    local module="$6" modhash="$7" mnote="$8" config="$9" payload="${10}" id path first last marker state
    local replacement_hash="${11:-}" replacement_note="${12:-}"
    [ "$phase" = running ] || { [ -z "$replacement_hash" ] && [ -z "$replacement_note" ]; } ||
        die 'replacement identity requires running observation'
    case "$module" in wireless_ath12k_coldboot_native) ;; *) die 'not the separately named cold-boot module' ;; esac
    id=$(boot_id) || return 1
    [ "$id" != "$stock" ] || die 'still running the original stock boot'
    case "$phase" in
        running) [ "$expected" = "$id" ] || die 'diagnostic boot changed after pre-exposure observation' ;;
        unexposed) [ "$expected" = none ] || [ "$expected" = "$id" ] || die 'diagnostic boot changed before exposure' ;;
        *) die 'invalid diagnostic observation phase' ;;
    esac
    board_identity || return 1
    ram_root || return 1
    coldboot_cmdline /proc/cmdline || die 'not the exact diagnostic RAM boot policy'
    coldboot_dt_policy /sys/firmware/devicetree/base ||
        die 'missing exact diagnostic DT boolean'
    printf 'dt_policy=observed-coldboot\n'
    printf '%s separate\n' "$module" | cmp -s - /etc/wave7/native-radio-policy ||
        die 'wrong diagnostic image marker'
    [ "$(uname -r)" = "$release" ] || die 'cold-boot kernel release mismatch'
    [ "$(digest /sys/kernel/notes)" = "$knote" ] || die 'cold-boot kernel note mismatch'
    [ -r /proc/config.gz ] || die 'running kernel configuration unavailable'
    [ "$(gzip -dc /proc/config.gz | stream_digest)" = "$config" ] ||
        die 'running kernel configuration differs from admitted build'
    path="/lib/modules/$release/$module.ko"
    [ -f "$path" ] && [ ! -L "$path" ] || die 'cold-boot module file missing'
    [ "$(digest "$path")" = "$modhash" ] || die 'cold-boot module bytes differ'
    for path in /sys/module/ath12k /sys/module/ath12k_wifi7 /sys/module/wireless_ath12k_native /sys/module/wireless_ath12k_powered_diagnostic; do
        [ ! -e "$path" ] || die 'production or stock driver loaded in diagnostic boot'
    done
    coldboot_payload_matches / "$release" "$payload" ||
        die 'live diagnostic payload differs'
    [ -f /tmp/wave7-native-preflight-ready ] && [ ! -L /tmp/wave7-native-preflight-ready ] ||
        die 'diagnostic preflight did not finish'
    if [ "$phase" = unexposed ]; then
        [ ! -e /tmp/wave7-coldboot-attempt ] && [ ! -L /tmp/wave7-coldboot-attempt ] ||
            die 'one-shot cold-boot exposure already attempted'
    else
        [ -d /tmp/wave7-coldboot-attempt ] && [ ! -L /tmp/wave7-coldboot-attempt ] ||
            die 'original one-shot exposure marker absent'
    fi
    coldboot_reboot_policy /sys /proc /dev || return 1
    coldboot_mount_policy /proc/self/mountinfo ||
        die 'diagnostic sysfs is not exclusively read-only or debug/tracefs is mounted'
    # The exact verified image owns the original DT phandle, exclusive
    # module, no-autoload, wiphy and RF-pin checks. Do not substitute
    # the diagnostic observer's inventory for that shared guard.
    # shellcheck source=/dev/null
    . /lib/functions/wave7-native-radio.sh
    marker=$(image_helper wave7_native_radio_marker) || return 1
    image_helper wave7_native_coldboot_sysfs_readonly /proc/self/mountinfo ||
        die 'shared image diagnostic mount policy rejected state'
    state=offline
    [ "$phase" != running ] || state=running
    image_helper wave7_native_radio_guard "$marker" /sys /etc "$state" ||
        die 'shared original radio guard rejected diagnostic state'
    image_helper wave7_native_radio_firmware_guard "$marker" /sys /lib/firmware "$release" ||
        die 'original live RF firmware guard rejected diagnostic state'
    first=$(coldboot_radio_inventory /sys "$phase" "$module") || return 1
    if [ "$phase" = running ]; then
        coldboot_loaded_artifact "" "$module" "$mnote" "$replacement_hash" "$replacement_note" ||
            die 'loaded cold-boot artifact mismatch'
        iw phy || return 1
        iw dev || return 1
    fi
    image_helper wave7_native_radio_guard "$marker" /sys /etc "$state" ||
        die 'shared original radio guard changed during observation'
    last=$(coldboot_radio_inventory /sys "$phase" "$module") || return 1
    [ "$first" = "$last" ] || die 'physical identity changed during observation'
    coldboot_mount_policy /proc/self/mountinfo ||
        die 'diagnostic mount policy changed during observation'
    printf 'sysfs_policy=observed-read-only\n'
    [ "$(boot_id)" = "$id" ] || die 'boot changed during observation'
    [ "$(digest /sys/kernel/notes)" = "$knote" ] || die 'kernel note changed'
    printf '%s\n' "$first"
    printf 'boot_id=%s\nstock_boot_id=%s\nphase=%s\nkernel_note_sha256=%s\nmodule_sha256=%s\nconfig_sha256=%s\npayload_sha256=%s\n' \
        "$id" "$stock" "$phase" "$knote" "$modhash" "$config" "$payload"
    if [ "$phase" = running ]; then
        coldboot_loaded_artifact "" "$module" "$mnote" "$replacement_hash" "$replacement_note" ||
            die 'loaded cold-boot artifact changed during observation'
        printf 'loaded_module_note_sha256=%s\n' "${replacement_note:-$mnote}"
        if [ -n "$replacement_hash" ]; then printf 'loaded_development_sha256=%s\n' "$replacement_hash"; fi
    fi
    wired_path || return 1
    printf 'COLD_BOOT_OBSERVATION_PASS\n'
)

# Read the kernel's own per-CPU interrupt counters from the exact boot.
# These are service observations, never a proof of CE descriptor
# consumption, producer exclusion or DMA retirement.
coldboot_irq_snapshot() (
    local expected="$1" phase="$2" proc_root="$3" actual
    case "$phase" in pre-start|post-start|diagnostic) ;; *) return 1 ;; esac
    actual=$(cat "$proc_root/sys/kernel/random/boot_id") || return 1
    [ "$actual" = "$expected" ] || return 1
    printf 'IRQ_SNAPSHOT_BEGIN %s %s\n' "$phase" "$expected"
    printf '%s\n' '--- irq snapshot uptime before ---'
    cat "$proc_root/uptime" || return 1
    printf '%s\n' '--- interrupts ---'
    # Procfs reports zero stat size even for populated counters. Qualify
    # actual rows, not the pseudo-file's inode length.
    awk 'NF {seen=1} {print} END {exit !seen}' "$proc_root/interrupts" || return 1
    printf '%s\n' '--- softirqs ---'
    awk 'NF {seen=1} {print} END {exit !seen}' "$proc_root/softirqs" || return 1
    printf '%s\n' '--- irq snapshot uptime after ---'
    cat "$proc_root/uptime" || return 1
    [ "$(cat "$proc_root/sys/kernel/random/boot_id")" = "$expected" ] || return 1
    printf 'COLD_BOOT_IRQ_SNAPSHOT_PASS %s %s\n' "$phase" "$expected"
)

# Retain logs already emitted before a hard lockup can make a later
# SSH observation impossible. logread writes records directly to its
# output fd. Wait for the first real record from the follow subscription
# before allowing the only module insertion. Both children are readers;
# terminating them never cancels or retries a radio operation.
coldboot_live_log() (
    local directory fifo follower='' relay='' first rc=0
    directory=$(mktemp -d /tmp/wave7-coldboot-log.XXXXXX) || return 1
    fifo="$directory/records"
    # shellcheck disable=SC2329 # Invoked by the EXIT trap.
    stop_readers() {
        if [ -n "$follower" ]; then
            kill "$follower" 2>/dev/null || :
            wait "$follower" 2>/dev/null || :
        fi
        if [ -n "$relay" ]; then wait "$relay" 2>/dev/null || :; fi
        rm -f -- "$fifo"
        rmdir -- "$directory"
    }
    trap stop_readers EXIT
    mkfifo "$fifo" || return 1
    logread -f -l 1 >"$fifo" &
    follower=$!
    exec 3<"$fifo"
    # The logging service has already started in the admitted image.
    # Bound this subscription handshake on the device so a stalled
    # follower cannot unexpectedly trigger a late module insertion.
    # shellcheck disable=SC3045 # OpenWrt BusyBox ash supports read -t.
    if ! IFS= read -r -t 5 first <&3 || [ -z "$first" ]; then
        die 'live log subscription did not deliver an initial record'
    fi
    printf '%s\n%s\n' '--- live boot log ---' "$first" >&2
    cat <&3 >&2 &
    relay=$!
    exec 3<&-
    printf 'COLD_BOOT_LIVE_LOG_READY\n'
    "$@" || rc=$?
    return "$rc"
)

# The host operator has admitted the external whole-board power witness
# and holds the device. Verify the exact unexposed boot again, immediately
# before the shared image's only permitted insertion. Never retry.
coldboot_start() (
    local expected="$2" marker attempt=/tmp/wave7-coldboot-attempt rc=0
    [ "$expected" != none ] || die 'sealed pre-exposure boot required'
    coldboot_snapshot unexposed "$@" || return 1
    [ "$(boot_id)" = "$expected" ] || die 'diagnostic boot changed before start'
    # shellcheck source=/dev/null
    . /lib/functions/wave7-native-radio.sh
    marker=$(image_helper wave7_native_radio_marker) || return 1
    coldboot_irq_snapshot "$expected" pre-start /proc || die 'pre-exposure IRQ snapshot incomplete'
    coldboot_live_log image_helper wave7_native_radio_start "$marker" /sys /etc "$attempt/modprobe.log" "$attempt/started" || rc=$?
    if [ -f "$attempt/modprobe.log" ]; then cat "$attempt/modprobe.log" >&2; fi
    # Attempt this independent capture even when probe fails. A lockup may
    # prevent the final read; the preceding snapshot and live log remain.
    if ! coldboot_irq_snapshot "$expected" post-start /proc; then
        printf '%s\n' 'post-exposure IRQ snapshot incomplete' >&2
        [ "$rc" != 0 ] || rc=1
    fi
    [ "$rc" = 0 ] || die 'diagnostic start failed; retain hold until cold restoration'
    [ "$(boot_id)" = "$expected" ] || die 'diagnostic boot changed during start'
    printf 'start_boot_id=%s\nCOLD_BOOT_START_PASS\n' "$expected"
)

# Development replacements retain the original admitted RAM payload. A
# completed powered experiment is distinct from native discovery and never
# constitutes a DMA-retirement witness. Reuse the same full unexposed
# observation, original one-shot admission, IRQ snapshots and live log.
coldboot_powered_state() {
    local records="$1"
    if printf '%s\n' "$records" | grep -E 'Wave7 live suspend preparation failed:|Wave7 powered diagnostic failed:|monitor (status|poll|refill) fault|Oops:|BUG:' >/dev/null; then
        return 1
    fi
    if printf '%s\n' "$records" | grep -F 'Wave7 powered diagnostic completed; epoch retained' >/dev/null; then
        return 0
    fi
    return 2
}

coldboot_dev_insert() {
    local path="$1" module="$2" attempt="$3" hash="$4" note="$5" rf="$6" remaining state records
    case "$module" in
        wireless_ath12k_coldboot_native) remaining=45 ;;
        wireless_ath12k_powered_diagnostic) remaining=75 ;;
        *) return 1 ;;
    esac
    [ -f "$path" ] && [ ! -L "$path" ] && [ "$(digest "$path")" = "$hash" ] || return 1
    printf 'ABOUT_TO_INSMOD %s\n' "$path"
    insmod "$path" >"$attempt/modprobe.log" 2>&1 || {
        cat "$attempt/modprobe.log" >&2
        return 1
    }
    while [ "$remaining" -gt 0 ]; do
        if [ "$module" = wireless_ath12k_powered_diagnostic ]; then
            state=0
            records=$(dmesg) || return 1
            coldboot_powered_state "$records" || state=$?
            case "$state" in 0) return 0 ;; 1) return 1 ;; 2) ;; *) return 1 ;; esac
        else
            if wave7_native_radio_check /sys "$module" running separate; then
                if [ -n "$rf" ]; then
                    if ! { coldboot_loaded_artifact "" "$module" "" "$hash" "$note" &&
                        coldboot_ap_rf_matches / "$rf"; }; then
                        die 'loaded AP replacement or retained RF profile differs'
                    fi
                    # The exact retained image supplies the country helper.
                    # shellcheck source=/dev/null
                    . /lib/functions/wave7-native-ap.sh
                    wave7_native_ap_country /sys /lib/firmware /etc/wave7/native-radio-firmware-ap.sha256 ||
                        die 'Wave7 integrated AP regulatory selection failed'
                fi
                return 0
            fi
            records=$(dmesg) || return 1
            if printf '%s\n' "$records" | grep -E 'monitor (status|poll|refill) fault|epoch retained until' >/dev/null; then
                return 1
            fi
        fi
        remaining=$((remaining - 1))
        sleep 1
    done
    return 1
}

coldboot_development_start() (
    local stock="$1" expected="$2" release="$3" knote="$4"
    local original="$5" original_hash="$6" original_note="$7" config="$8" payload="$9"
    shift 9
    local profile="$1" hash="$2" note="$3" rf="${4:-}" module marker value rc=0
    local attempt=/tmp/wave7-coldboot-attempt directory=/tmp/wave7-development path
    local selector=/etc/wave7/native-radio-firmware-ap.sha256
    case "$profile" in
        coldboot|coldboot-ap) module=wireless_ath12k_coldboot_native ;;
        powered-reo|powered-idle) module=wireless_ath12k_powered_diagnostic ;;
        *) die 'unknown development profile' ;;
    esac
    for value in "$hash" "$note"; do
        case "$value" in *[!0-9a-f]*) die 'invalid replacement digest' ;; esac
        [ "${#value}" -eq 64 ] || die 'invalid replacement digest length'
    done
    [ "$expected" != none ] || die 'sealed pre-exposure boot required'
    coldboot_snapshot unexposed "$stock" "$expected" "$release" "$knote" \
        "$original" "$original_hash" "$original_note" "$config" "$payload" || return 1
    if [ "$profile" = coldboot-ap ]; then
        case "$rf" in *[!0-9a-f]*) die 'invalid AP profile digest' ;; esac
        if ! { [ "${#rf}" -eq 64 ] && [ "$hash" != "$original_hash" ] && [ "$note" != "$original_note" ] &&
            coldboot_ap_rf_matches / "$rf"; }; then
            die 'AP replacement or retained RF profile differs'
        fi
    else
        [ "$#" -eq 3 ] && [ ! -e "$selector" ] && [ ! -L "$selector" ] ||
            die 'retained AP image requires the coldboot-ap profile for replacement'
    fi
    path="$directory/$hash.ko"
    [ -d "$directory" ] && [ ! -L "$directory" ] &&
        [ -f "$path" ] && [ ! -L "$path" ] && [ "$(digest "$path")" = "$hash" ] ||
        die 'development module digest mismatch'
    # shellcheck source=/dev/null
    . /lib/functions/wave7-native-radio.sh
    marker=$(image_helper wave7_native_radio_marker) || return 1
    wave7_native_radio_preflight "$marker" /sys /etc "$release" || return 1
    wave7_native_coldboot_admit "$marker" "$(cat /proc/cmdline)" /sys \
        /proc/sys/kernel/panic /tmp/wave7-native-preflight-ready \
        /tmp/wave7-firstboot-hard-panic.pid /proc/self/mountinfo "$attempt" || return 1
    printf 'development_profile=%s\ndevelopment_module=%s\ndevelopment_module_sha256=%s\n' "$profile" "$module" "$hash"
    coldboot_irq_snapshot "$expected" pre-start /proc || return 1
    coldboot_live_log coldboot_dev_insert "$path" "$module" "$attempt" "$hash" "$note" "$rf" || rc=$?
    dmesg | tail -160 >&2
    coldboot_irq_snapshot "$expected" post-start /proc || return 1
    [ "$(boot_id)" = "$expected" ] || die 'boot changed during startup'
    [ "$(digest "/sys/module/$module/notes/.note.gnu.build-id")" = "$note" ] ||
        die 'loaded development module differs or insertion failed'
    printf 'development_loaded_note=%s\n' "$note"
    [ "$rc" = 0 ] || die 'development start failed; cold power required before next attempt'
    printf 'development_boot=%s\n' "$expected"
    case "$profile" in
        powered-reo|powered-idle) printf 'POWERED_DIAGNOSTIC_COMPLETED\n' ;;
        coldboot-ap)
            iw phy && iw dev || return 1
            printf 'development_wave7_rf_sha256=%s\nCOLD_BOOT_AP_DEVELOPMENT_START_PASS\n' "$rf"
            ;;
        coldboot)
            iw phy
            iw dev
            printf 'COLD_BOOT_DEVELOPMENT_START_PASS\n'
            ;;
    esac
)

# Read-only evidence from the original boot, including partial/failed
# insertion. Do not require a bound driver or a successful startup, and
# never invoke any image helper that mutates hardware state.
coldboot_diagnose() (
    local expected="$1" release="$2" knote="$3" module="$4" modhash="$5"
    local config="$6" payload="$7" r d f task comm
    [ "$module" = wireless_ath12k_coldboot_native ] || die 'wrong diagnostic module'
    [ "$(boot_id)" = "$expected" ] || die 'diagnostic boot changed'
    if ! { [ "$(uname -r)" = "$release" ] &&
        [ "$(digest /sys/kernel/notes)" = "$knote" ] &&
        [ "$(gzip -dc /proc/config.gz | stream_digest)" = "$config" ] &&
        [ "$(digest "/lib/modules/$release/$module.ko")" = "$modhash" ] &&
        coldboot_payload_matches / "$release" "$payload"; }; then
        die 'diagnostic identity differs'
    fi
    coldboot_cmdline /proc/cmdline || die 'wrong diagnostic cmdline'
    coldboot_dt_policy /sys/firmware/devicetree/base || die 'wrong diagnostic DT'
    printf 'diagnostic_boot_id=%s\n' "$expected"
    printf '%s\n' '--- uptime ---'
    cat /proc/uptime
    printf '%s\n' '--- panic and mounts ---'
    cat /proc/sys/kernel/panic /proc/self/mountinfo
    coldboot_irq_snapshot "$expected" diagnostic /proc || die 'diagnostic IRQ snapshot incomplete'
    printf '%s\n' '--- loaded modules ---'
    cat /proc/modules
    printf '%s\n' '--- remoteproc ---'
    for r in /sys/class/remoteproc/remoteproc*; do
        [ -d "$r" ] || continue
        printf '%s\n' "$r"
        for f in name state firmware; do
            printf '%s=' "$f"; cat "$r/$f"
        done
    done
    printf '%s\n' '--- original platform drivers and wiphys ---'
    for d in "$(coldboot_platform /sys qcom,ipq5332-wifi)" "$(coldboot_platform /sys qcom,qcn6432-wifi)"; do
        [ -d "$d" ] || die 'original platform absent'
        printf 'platform=%s\n' "$d"
        if [ -L "$d/driver" ]; then readlink -f "$d/driver"; else printf '%s\n' unbound; fi
    done
    ls -l /sys/class/ieee80211/ /sys/bus/platform/drivers/"$module"/ 2>&1 || :
    printf '%s\n' '--- one-shot marker and module log ---'
    if [ -d /tmp/wave7-coldboot-attempt ] && [ ! -L /tmp/wave7-coldboot-attempt ]; then
        printf '%s\n' 'attempt=present'
        ls -l /tmp/wave7-coldboot-attempt/
        f=/tmp/wave7-coldboot-attempt/modprobe.log
        if [ -f "$f" ] && [ ! -L "$f" ]; then cat "$f"; fi
    else
        printf '%s\n' 'attempt=absent'
    fi
    printf '%s\n' '--- process list and module insertion waiters ---'
    ps w
    for task in /proc/[0-9]*; do
        [ -r "$task/comm" ] || continue
        comm=$(cat "$task/comm" 2>/dev/null) || continue
        case "$comm" in modprobe|insmod|kmodloader)
            printf 'task=%s %s\n' "$task" "$comm"
            cat "$task/status" "$task/wchan" "$task/stack" 2>&1 || :
            ;;
        esac
    done
    printf '%s\n' '--- full kernel log ---'
    dmesg || die 'kernel log unavailable'
    [ "$(boot_id)" = "$expected" ] &&
        [ "$(digest /sys/kernel/notes)" = "$knote" ] || die 'diagnostic boot changed during capture'
    printf 'COLD_BOOT_DIAGNOSTIC_CAPTURE_PASS\n'
)

# This is a read-only prerequisite for an ordinary 20 MHz single-link
# AP trial, not a regulatory grant. Do not select a DFS/no-IR channel
# or infer AP capability from a generic interface combination.
coldboot_ap_channel() {
    local info="$1" phy="$2" index="$3" freq="$4" scope="${5:-}"
    awk -v phy="$phy" -v idx="$index" -v freq="$freq" -v scope="$scope" '
        $1=="Wiphy" {nw++; if (NF!=2 || $2!=phy) bad=1}
        $1=="wiphy" && $2=="index:" {ni++; if (NF!=3 || $3!=idx) bad=1}
        /^[[:space:]]*Supported interface modes:[[:space:]]*$/ {modes=1; nm++; next}
        modes && $1=="*" {if (NF==2 && $2=="AP") nap++; next}
        {modes=0}
        $1=="*" && $2 ~ /^[0-9]+([.]0+)?$/ && $3=="MHz" {
            available=($4 ~ /^\[[0-9]+\]$/ && $0 ~ /\(-?[0-9]+([.][0-9]+)? dBm\)/ &&
                tolower($0) !~ /disabled|no ir|passive scan|radar detection|no 20[[:space:]]*mhz/)
            if (scope=="companion" && available && $2+0!=freq+0) bad=1
            if ($2+0==freq+0) {
                nc++; line=$0
                if (!available || (scope=="companion" && $4!="[36]")) bad=1
            }
        }
        END {
            if (bad || nw!=1 || ni!=1 || nm!=1 || nap!=1 || nc!=1) exit 1;
            sub(/^[[:space:]]*/, "", line); print line
        }' "$info"
}
# The selected wiphy is self-managed: the global regulatory report
# alone cannot attest its actual country.
coldboot_ap_country() {
    local report="$1" index="$2" country="$3"
    awk -v target="phy#$index" -v country="$country:" '
        /^global[[:space:]]*$/ {selected=0}
        /^phy#/ {
            selected=($1==target);
            if (selected) {n++; if (NF!=2 || $2!="(self-managed)") bad=1}
        }
        selected && $1=="country" {nc++; if ($2!=country) bad=1}
        END {exit (bad || n!=1 || nc!=1)}' "$report"
}
coldboot_ap_preflight() (
    local stock="$1" id="$2" release="$3" knote="$4" module="$5"
    local modhash="$6" mnote="$7" config="$8" payload="$9"
    shift 9
    local phy freq country replacement_hash="" replacement_note="" info reg index parent ipq qcn channel changes scope waveform
    case "$#" in
        3) phy="$1"; freq="$2"; country="$3" ;;
        5) replacement_hash="$1"; replacement_note="$2"; phy="$3"; freq="$4"; country="$5" ;;
        *) die 'invalid AP preflight arguments' ;;
    esac
    case "$phy" in ''|*[!a-zA-Z0-9_.-]*|[!a-zA-Z0-9]*) die 'invalid wiphy name' ;; esac
    case "$freq" in ''|*[!0-9]*|0*) die 'invalid center frequency' ;; esac
    case "$country" in [A-Z][A-Z]) ;; *) die 'explicit country required' ;; esac
    coldboot_snapshot running "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" "$replacement_hash" "$replacement_note" >/dev/null ||
        die 'diagnostic running observation rejected'
    ipq=$(coldboot_platform /sys qcom,ipq5332-wifi) || return 1
    qcn=$(coldboot_platform /sys qcom,qcn6432-wifi) || return 1
    [ -L "/sys/class/ieee80211/$phy/device" ] || die 'selected wiphy lacks physical parent'
    parent=$(readlink -f "/sys/class/ieee80211/$phy/device") || return 1
    scope=$(coldboot_ap_record_kind /lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin) ||
        die 'missing Wave7 AP RF profile'
    case "$scope/$parent" in
        "integrated/$ipq") waveform=HT20 ;;
        "companion/$qcn") waveform=HE20 ;;
        *) die 'selected wiphy differs from the original AP RF owner' ;;
    esac
    coldboot_ap_waveform / "$freq" "$country" "$waveform" || die 'selection differs from the original AP RF profile'
    index=$(cat "/sys/class/ieee80211/$phy/index") || return 1
    case "$index" in ''|*[!0-9]*) die 'invalid wiphy index' ;; esac
    [ "$(cat "/sys/class/ieee80211/$phy/name")" = "$phy" ] || die 'wiphy name mismatch'
    info=$(iw phy "$phy" info) || return 1
    reg=$(iw reg get) || return 1
    printf '%s\n' '--- selected wiphy ---' "$info" '--- live regulatory report ---' "$reg"
    channel=$(printf '%s\n' "$info" | coldboot_ap_channel /dev/stdin "$phy" "$index" "$freq" "$scope") ||
        die 'selected wiphy does not report AP capability and an available non-DFS 20 MHz channel'
    printf '%s\n' "$reg" | coldboot_ap_country /dev/stdin "$index" "$country" ||
        die 'selected self-managed regulatory country mismatch'
    [ -x /usr/sbin/hostapd ] && [ -x /sbin/wifi ] && [ -x /usr/bin/ucode ] ||
        die 'retained AP userspace missing'
    [ "$(ubus list hostapd)" = hostapd ] && [ "$(ubus list network.wireless)" = network.wireless ] ||
        die 'hostapd or netifd wireless service unavailable'
    # Do not log wireless configuration (it can contain the SAE password).
    changes=$(uci changes) || die 'cannot inspect pending UCI changes'
    if printf '%s\n' "$changes" | grep -E '^[-]?wireless[.]' >/dev/null; then
        die 'pending wireless configuration changes'
    fi
    if ! { [ "$(boot_id)" = "$id" ] &&
        [ "$(digest /sys/kernel/notes)" = "$knote" ] &&
        [ "$(readlink -f "/sys/class/ieee80211/$phy/device")" = "$parent" ] &&
        [ "$(cat "/sys/class/ieee80211/$phy/index")" = "$index" ] &&
        coldboot_loaded_artifact "" "$module" "$mnote" "$replacement_hash" "$replacement_note" &&
        coldboot_payload_matches / "$release" "$payload" &&
        coldboot_mount_policy /proc/self/mountinfo; }; then
        die 'diagnostic identity changed during AP preflight'
    fi
    printf 'ap_preflight_boot=%s\nwiphy_name=%s\nwiphy_index=%s\nphysical_parent=%s\nfrequency_mhz=%s\nwidth_mhz=20\ncountry=%s\nchannel_observation=%s\n' \
        "$id" "$phy" "$index" "$parent" "$freq" "$country" "$channel"
    printf 'COLD_BOOT_AP_PREFLIGHT_PASS\n'
)

# Reuse the complete diagnostic observation before attesting the original
# AP owner. Only stable artifact and interface identities enter the
# before/after comparison; iw traffic counters are not identity fields.
coldboot_ap_identity() (
    local stock="$1" id="$2" release="$3" knote="$4" module="$5"
    local modhash="$6" mnote="$7" config="$8" payload="$9"
    shift 9
    local ipq qcn info identity again ap replacement_hash="" replacement_note=""
    case "$#" in
        1) ap="$1" ;;
        3) replacement_hash="$1"; replacement_note="$2"; ap="$3" ;;
        *) die 'invalid AP identity arguments' ;;
    esac
    native_iface_valid "$ap" || die 'invalid diagnostic AP'
    coldboot_snapshot running "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" "$replacement_hash" "$replacement_note" >/dev/null ||
        die 'diagnostic running observation rejected'
    ipq=$(coldboot_platform /sys qcom,ipq5332-wifi) || return 1
    qcn=$(coldboot_platform /sys qcom,qcn6432-wifi) || return 1
    info=$(iw dev "$ap" info) || return 1
    identity=$(native_interface_snapshot /sys "$ap" AP "$info" "$ipq" "$qcn") ||
        die 'diagnostic AP physical owner rejected'
    again=$(iw dev "$ap" info) || return 1
    [ "$identity" = "$(native_interface_snapshot /sys "$ap" AP "$again" "$ipq" "$qcn")" ] ||
        die 'diagnostic AP changed during observation'
    if ! { [ "$(boot_id)" = "$id" ] &&
        [ "$(digest /sys/kernel/notes)" = "$knote" ] &&
        coldboot_loaded_artifact "" "$module" "$mnote" "$replacement_hash" "$replacement_note"; }; then
        die 'diagnostic artifact identity changed'
    fi
    printf 'boot_id=%s\nkernel_release=%s\nkernel_note_sha256=%s\nmodule_note_sha256=%s\npayload_sha256=%s\n' \
        "$id" "$release" "$knote" "${replacement_note:-$mnote}" "$payload"
    if [ -n "$replacement_hash" ]; then printf 'loaded_development_sha256=%s\n' "$replacement_hash"; fi
    printf 'mode=diagnostic-ram\nmodule=%s\nipq5332=%s\nqcn6432=%s\n%s\n' "$module" "$ipq" "$qcn" "$identity"
    wired_path
)

# Stable, sealed selection from the read-only preflight. It includes the
# actual channel observation, not an operator-supplied channel number.
coldboot_ap_preflight_key() {
    awk '
      BEGIN {
        keys[1]="ap_preflight_boot"; keys[2]="wiphy_name"; keys[3]="wiphy_index";
        keys[4]="physical_parent"; keys[5]="frequency_mhz"; keys[6]="width_mhz";
        keys[7]="country"; keys[8]="channel_observation";
      }
      {
        for(i=1;i<=8;i++) if(index($0,keys[i]"=")==1) {
          count[i]++; value[i]=$0
        }
      }
      END {
        for(i=1;i<=8;i++) if(count[i]!=1 || length(value[i])<=length(keys[i])+1) exit 1;
        for(i=1;i<=8;i++) print value[i]
      }' "$1" | stream_digest
}
coldboot_ap_policy() {
    local root="$1" path expected
    # Exact lifecycle owner independently qualified in OpenWrt 9f94355b97.
    for path in lib/netifd/wireless-device.uc lib/netifd/wireless.uc; do
        case "$path" in
            lib/netifd/wireless-device.uc) expected=91ca4a05736fa90c3e91edd3d564b8504cb4e46ef8e90f6eae09f1e6b19b523e ;;
            lib/netifd/wireless.uc) expected=35340a3d19adc6b21c7231816c51cfea746e4df01460fe423d6373104d024546 ;;
        esac
        [ -f "$root/$path" ] && [ ! -L "$root/$path" ] &&
            [ "$(digest "$root/$path")" = "$expected" ] || return 1
        printf '%s  %s\n' "$expected" "$path"
    done
}
# The target BusyBox tr lacks character classes. Only the four JSON
# whitespace bytes may surround or separate the braces of an empty reply.
coldboot_ap_empty_object() {
    local compact
    compact=$(printf '%s' "$1" | tr -d ' \t\r\n') || return 1
    [ "$compact" = '{}' ]
}

# netifd's original config_init merges service-provided device/interface
# data into UCI, so the file alone is not the complete admitted input.
# Keep these checks silent: pending changes or service data may contain keys.
coldboot_ap_sources_clear() {
    local changes data kind
    [ ! -e /var/run/uci/wireless ] && [ ! -L /var/run/uci/wireless ] || return 1
    changes=$(uci changes) || return 1
    printf '%s\n' "$changes" | awk '/^[-]?(wireless|network)[.]/{bad=1} END{exit bad}' || return 1
    for kind in wifi-device wifi-iface; do
        data=$(ubus -t 2 call service get_data "{\"type\":\"$kind\"}") || return 1
        coldboot_ap_empty_object "$data" || return 1
    done
}

coldboot_ap_config_idle() {
    local current
    coldboot_ap_sources_clear || return 1
    [ ! -L /etc/config/wireless ] || return 1
    if [ -e /etc/config/wireless ]; then
        [ -f /etc/config/wireless ] || return 1
        current=$(uci -q show wireless) || return 1
        [ -z "$current" ] || return 1
    fi
    current=$(ubus -t 2 call network.wireless status '{}') || return 1
    coldboot_ap_empty_object "$current" || return 1
    current=$(iw dev) || return 1
    printf '%s\n' "$current" | awk 'NF && $0 !~ /^phy#[0-9]+$/ {bad=1} END{exit bad}'
}

# The one-shot reservation owns the exact published RAM UCI bytes.
# Its seal is private to the original board/boot: neither SSID, key, nor
# a secret-derived digest is emitted into host evidence. A changed file,
# override, or uncommitted input is not the original configuration.
coldboot_ap_config_binding() {
    local attempt=/tmp/wave7-coldboot-ap-configure package file seal expected observed
    [ -d "$attempt" ] && [ ! -L "$attempt" ] &&
        [ "$(stat -c %a "$attempt")" = 700 ] || return 1
    coldboot_ap_sources_clear || return 1
    for package in wireless network; do
        file="/etc/config/$package"
        seal="$attempt/$package.sha256"
        [ -f "$file" ] && [ ! -L "$file" ] &&
            [ -f "$seal" ] && [ ! -L "$seal" ] &&
            [ "$(stat -c %a "$seal")" = 600 ] || return 1
        if [ "$package" = wireless ]; then
            [ "$(stat -c %a "$file")" = 600 ] || return 1
        fi
        expected=$(cat "$seal") || return 1
        observed=$(digest "$file") || return 1
        [ "$expected" = "$observed" ] || return 1
    done
}

# Read-only state of the original configured AP, not merely a visible
# netdev. Used both at setup completion and at each traffic boundary.
coldboot_ap_active_state() (
    local ap="$1" phy="$2" freq="$3" country="$4" identity="$5"
    local status net info parsed expected mac index report reg ssid group_rekey scope=integrated
    [ "$freq" != 5180 ] || scope=companion
    [ "$ap" = wave7-diag-ap0 ] || die 'not the original configured AP'
    [ -d /tmp/wave7-coldboot-ap-configure ] && [ ! -L /tmp/wave7-coldboot-ap-configure ] &&
        [ -d /tmp/wave7-coldboot-ap-attempt ] && [ ! -L /tmp/wave7-coldboot-ap-attempt ] ||
        die 'original AP reservations absent'
    coldboot_ap_policy "" >/dev/null || die 'qualified retained netifd owner absent'
    coldboot_ap_config_binding || die 'original private AP configuration binding changed'
    net=$(ubus -t 2 call network.wireless status '{"device":"diag_radio"}') ||
        die 'original netifd owner unavailable'
    [ "$(printf '%s' "$net" | jsonfilter -e '@.diag_radio.up')" = true ] &&
        [ "$(printf '%s' "$net" | jsonfilter -e '@.diag_radio.coldboot_attempted')" = true ] &&
        [ "$(printf '%s' "$net" | jsonfilter -e '@.diag_radio.pending')" = false ] &&
        [ "$(printf '%s' "$net" | jsonfilter -e '@.diag_radio.retry_setup_failed')" = false ] ||
        die 'original netifd attempt is not active'
    status=$(ubus -t 2 call "hostapd.$ap" get_status) ||
        die 'original hostapd owner unavailable'
    mac=$(printf '%s\n' "$identity" | awk -F= '$1=="mac"{print $2}')
    index=$(printf '%s\n' "$identity" | awk -F= '$1=="wiphy_index"{print $2}')
    ssid=$(uci -q get wireless.diag_bss.ssid) || die 'configured SSID unavailable'
    [ "$(printf '%s' "$status" | jsonfilter -e '@.status')" = ENABLED ] &&
        [ "$(printf '%s' "$status" | jsonfilter -e '@.driver')" = nl80211 ] &&
        [ "$(printf '%s' "$status" | jsonfilter -e '@.phy')" = "$phy" ] &&
        [ "$(printf '%s' "$status" | jsonfilter -e '@.freq')" = "$freq" ] &&
        [ "$(printf '%s' "$status" | jsonfilter -e '@.ssid')" = "$ssid" ] &&
        [ "$(printf '%s' "$status" | jsonfilter -e '@.bssid' | tr 'A-F' 'a-f')" = "$mac" ] &&
        [ "$(printf '%s\n' "$identity" | awk -F= '$1=="wiphy_name"{print $2}')" = "$phy" ] ||
        die 'hostapd does not own original active AP'
    [ "$(uci -q get wireless.diag_radio.phy)" = "$phy" ] &&
        [ "$(uci -q get wireless.diag_radio.country)" = "$country" ] &&
        [ "$(uci -q get wireless.diag_bss.ifname)" = "$ap" ] &&
        [ "$(uci -q get wireless.diag_bss.encryption)" = sae+ccmp ] &&
        [ "$(uci -q get wireless.diag_bss.ieee80211w)" = 2 ] ||
        die 'original AP configuration differs'
    info=$(iw dev "$ap" info) || return 1
    printf '%s\n' "$info" | awk -v freq="$freq" '
        /MLD with links:|^[[:space:]]*(- )?link ID[[:space:]]/ {bad=1}
        $1=="channel" {n++; if($3!="("freq || $4!="MHz)," || $5!="width:" || $6!=20 || $7!~/^MHz[,]?$/) bad=1}
        END{exit(bad || n!=1)}' || die 'unexpected AP channel width or MLD'
    parsed=$(printf '%s\n' "$info" | native_iw_identity "$ap" AP) ||
        die 'ambiguous active AP identity'
    expected=$(printf '%s\n' "$identity" | awk -F= '
        $1=="ifindex"{i=$2;ni++} $1=="wiphy_index"{p=$2;np++}
        $1=="mac"{a=$2;na++} $1=="wdev"{w=$2;nw++}
        END {if(ni!=1||np!=1||na!=1||nw!=1)exit 1;print i,p,a,w}') || return 1
    [ "$parsed" = "$expected" ] || die 'AP owner changed during active-state observation'
    report=$(iw phy "$phy" info) || return 1
    printf '%s\n' "$report" | coldboot_ap_channel /dev/stdin "$phy" "$index" "$freq" "$scope" >/dev/null ||
        die 'active AP channel not admitted'
    reg=$(iw reg get) || return 1
    printf '%s\n' "$reg" | coldboot_ap_country /dev/stdin "$index" "$country" ||
        die 'active AP country changed'
    # Read the sealed option for setup and both traffic observations. The
    # renderer runs only once and cannot report the later AP identities.
    if group_rekey=$(uci -q get wireless.diag_bss.wpa_group_rekey); then
        case "$group_rekey" in
            ''|*[!0-9]*|0*|??????*) die 'invalid AP group rekey interval' ;;
        esac
        [ "$group_rekey" -ge 30 ] && [ "$group_rekey" -le 86400 ] ||
            die 'AP group rekey interval outside range'
        printf 'wpa_group_rekey=%s\n' "$group_rekey"
    fi
    coldboot_ap_config_binding || die 'original private AP configuration binding changed during observation'
)
coldboot_ap_active_identity() (
    local stock="$1" id="$2" release="$3" knote="$4" module="$5"
    local modhash="$6" mnote="$7" config="$8" payload="$9"
    shift 9
    local ap phy freq country result
    case "$#" in
        4)
            ap="$1"; phy="$2"; freq="$3"; country="$4"
            result=$(coldboot_ap_identity "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" "$ap") || return 1
            ;;
        6)
            ap="$3"; phy="$4"; freq="$5"; country="$6"
            result=$(coldboot_ap_identity "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" "$1" "$2" "$ap") || return 1
            ;;
        *) die 'invalid active AP identity arguments' ;;
    esac
    coldboot_ap_active_state "$ap" "$phy" "$freq" "$country" "$result" || return 1
    if ! { [ "$(boot_id)" = "$id" ] && [ "$(digest /sys/kernel/notes)" = "$knote" ] &&
        coldboot_payload_matches / "$release" "$payload"; }; then
        die 'original boot or static payload changed during active-state observation'
    fi
    printf '%s\nap_config_binding=matched\n' "$result"
)
# Check the requested waveform against the same immutable record admitted
# by the module. HE20 includes HT20 rates, never the reverse. The driver
# independently checks board identity, country acknowledgement and power.
coldboot_ap_waveform() (
    local root="$1" freq="$2" country="$3" mode="$4"
    local file=lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin max channel header expected scope
    cd "$root" || return 1
    coldboot_rf_manifest . >/dev/null || return 1
    scope=$(coldboot_ap_record_kind "$file") || return 1
    if [ "$scope" = companion ]; then
        # The legacy one-shot operator only verifies a 20 MHz channel report.
        max=$(hexdump -s 5 -n 1 -e '1/1 "%u"' "$file") || return 1
        [ "$freq/$country/$mode/$max" = 5180/PL/HE20/2 ]
        return
    fi
    case "$country" in [A-Z][A-Z]) ;; *) return 1 ;; esac
    max=$(hexdump -s 5 -n 1 -e '1/1 "%u"' "$file") || return 1
    case "$max/$mode" in 1/HT20|2/HT20|2/HE20) ;; *) return 1 ;; esac
    channel=$(hexdump -s 6 -n 1 -e '1/1 "%u"' "$file") || return 1
    case "$channel" in [1-9]|1[0-3]) ;; *) return 1 ;; esac
    [ "$freq" = "$((2407 + 5 * channel))" ] || return 1
    header=$(hexdump -v -n 12 -e '1/1 "%02x"' "$file") || return 1
    case "$header" in
        5737524601*) expected=$(printf '5737524601%02x%02x00' "$max" "$channel") || return 1 ;;
        5737524602*)
            [ "$country/$channel" = PL/1 ] || return 1
            expected=$(printf '5737524602%02x0100' "$max") || return 1 ;;
        *) return 1 ;;
    esac
    expected="$expected$(printf '%s' "$country" | hexdump -v -e '1/1 "%02x"')0000" || return 1
    [ "$header" = "$expected" ]
)

coldboot_ap_configure() (
    local stock="$1" id="$2" release="$3" knote="$4" module="$5"
    local modhash="$6" mnote="$7" config="$8" payload="$9"
    shift 9
    local phy freq country mode preflight_key replacement_hash="" replacement_note="" replacement_rf=""
    local preflight channel channel_line current_channel wired network_hash compat scope
    local attempt=/tmp/wave7-coldboot-ap-configure
    local ap=wave7-diag-ap0 result index parent host_status _ net_status enabled=0 staged=0
    case "$#" in
        5) phy="$1"; freq="$2"; country="$3"; mode="$4"; preflight_key="$5" ;;
        7) replacement_hash="$1"; replacement_note="$2"; phy="$3"; freq="$4"; country="$5"; mode="$6"; preflight_key="$7" ;;
        8)
            replacement_hash="$1"; replacement_note="$2"; replacement_rf="$3"
            phy="$4"; freq="$5"; country="$6"; mode="$7"; preflight_key="$8"
            [ -n "$replacement_hash" ] && [ -n "$replacement_note" ] && [ -n "$replacement_rf" ] ||
                die 'explicit AP replacement digests required'
            [ "$replacement_hash" != "$modhash" ] && [ "$replacement_note" != "$mnote" ] ||
                die 'AP replacement must differ from the original module'
            ;;
        *) die 'invalid AP configure arguments' ;;
    esac
    case "$mode" in HT20|HE20) ;; *) die 'explicit supported 20 MHz mode required' ;; esac
    [ -n "$preflight_key" ] || die 'missing AP selection'
    # Reuse the complete original admission; a historical receipt does not
    # authorize writing to a new boot or to a different physical radio.
    if [ -n "$replacement_hash" ]; then
        preflight=$(coldboot_ap_preflight "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" \
            "$replacement_hash" "$replacement_note" "$phy" "$freq" "$country") || return 1
    else
        preflight=$(coldboot_ap_preflight "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" \
            "$phy" "$freq" "$country") || return 1
    fi
    [ "$(printf '%s\n' "$preflight" | coldboot_ap_preflight_key /dev/stdin)" = "$preflight_key" ] ||
        die 'live AP selection differs from sealed preflight'
    channel_line=$(printf '%s\n' "$preflight" | sed -n 's/^channel_observation=//p')
    channel=$(printf '%s\n' "$preflight" | awk '/^channel_observation=/ {n++; c=$4; gsub(/[][]/,"",c)} END{if(n!=1 || c!~/^[1-9][0-9]*$/)exit 1;print c}') ||
        die 'invalid observed AP channel'
    index=$(printf '%s\n' "$preflight" | awk -F= '$1=="wiphy_index"{print $2}')
    parent=$(printf '%s\n' "$preflight" | awk -F= '$1=="physical_parent"{print $2}')
    case "$freq" in
        5180) compat=qcom,qcn6432-wifi; scope=companion ;;
        *) compat=qcom,ipq5332-wifi; scope=integrated ;;
    esac
    if ! { { [ -z "$replacement_hash" ] || coldboot_ap_rf_matches / "$replacement_rf"; } &&
        [ "$parent" = "$(coldboot_platform /sys "$compat")" ] &&
        coldboot_ap_waveform / "$freq" "$country" "$mode"; }; then
        die 'AP selection outside the original RF profile'
    fi
    coldboot_ap_policy "" || die 'qualified retained netifd owner absent'
    [ ! -e /tmp/wave7-coldboot-ap-attempt ] && [ ! -L /tmp/wave7-coldboot-ap-attempt ] ||
        die 'original netifd already reserved this boot'
    coldboot_ap_config_idle || die 'existing or uncertain wireless configuration'
    wired=$(wired_path) || return 1
    [ -f /etc/config/network ] && [ ! -L /etc/config/network ] || die 'wired network configuration unavailable'
    network_hash=$(digest /etc/config/network) || return 1
    [ "$(uci -q get network.lan.device)" = br-lan ] || die 'unexpected wired management network'
    ram_root || return 1
    umask 077
    mkdir "$attempt" || die 'AP configuration already attempted'
    # Only private staging is cleaned on exit, never the published RAM
    # config, the physical owner, or either one-shot reservation.
    # shellcheck disable=SC2329 # Invoked by the EXIT trap.
    cleanup_private() {
        local rc=$?
        trap - EXIT
        rm -rf "$attempt/config" || rc=1
        if [ "$staged" = 1 ]; then
            rm -f /etc/config/.wave7-diag-wireless || rc=1
        fi
        exit "$rc"
    }
    trap cleanup_private EXIT
    printf 'AP_CONFIG_RESERVED\n'
    # Both functions are supplied over the original authenticated SSH
    # stdin. Credentials never enter the command argv or evidence output.
    ap_config_program >"$attempt/render.uc" || die 'cannot retain renderer'
    ap_credentials | ucode "$attempt/render.uc" "$attempt/config" "$phy" "$freq" "$channel" "$country" "$mode" \
        2>/dev/null || die 'private AP configuration rejected'
    [ -f "$attempt/config/wireless" ] && [ ! -L "$attempt/config/wireless" ] || die 'private UCI package missing'
    # Seal the renderer's original bytes before publication, not whatever
    # later happens to occupy /etc/config/wireless. The attempt directory
    # is newly reserved under umask 077; seals never leave the target.
    digest "$attempt/config/wireless" >"$attempt/wireless.sha256" ||
        die 'cannot retain private wireless binding'
    printf '%s\n' "$network_hash" >"$attempt/network.sha256" ||
        die 'cannot retain private network binding'
    # Immediately before the one publication, recheck all mutable guards.
    [ "$(boot_id)" = "$id" ] && [ "$(digest /sys/kernel/notes)" = "$knote" ] &&
        coldboot_loaded_artifact "" "$module" "$mnote" "$replacement_hash" "$replacement_note" &&
        coldboot_payload_matches / "$release" "$payload" &&
        coldboot_mount_policy /proc/self/mountinfo && ram_root &&
        [ "$(digest /etc/config/network)" = "$network_hash" ] &&
        [ "$(wired_path)" = "$wired" ] &&
        [ "$(readlink -f "/sys/class/ieee80211/$phy/device")" = "$parent" ] &&
        [ "$(cat "/sys/class/ieee80211/$phy/index")" = "$index" ] &&
        coldboot_ap_config_idle && coldboot_ap_policy "" >/dev/null &&
        [ ! -e /tmp/wave7-coldboot-ap-attempt ] && [ ! -L /tmp/wave7-coldboot-ap-attempt ] ||
        die 'diagnostic AP admission changed before configuration publication'
    current_channel=$(iw phy "$phy" info | coldboot_ap_channel /dev/stdin "$phy" "$index" "$freq" "$scope") ||
        die 'live AP channel no longer admitted'
    if ! { [ "$current_channel" = "$channel_line" ] &&
        { [ -z "$replacement_rf" ] || coldboot_ap_rf_matches / "$replacement_rf"; } &&
        iw reg get | coldboot_ap_country /dev/stdin "$index" "$country"; }; then
        die 'live AP regulatory selection changed'
    fi
    # Move the private package into the RAM root. No network package,
    # NAND, mount, module, or other radio is modified.
    [ ! -e /etc/config/.wave7-diag-wireless ] && [ ! -L /etc/config/.wave7-diag-wireless ] ||
        die 'unexpected RAM configuration staging file'
    staged=1
    cp "$attempt/config/wireless" /etc/config/.wave7-diag-wireless ||
        die 'cannot stage RAM wireless config'
    chmod 600 /etc/config/.wave7-diag-wireless ||
        die 'cannot restrict RAM wireless config'
    mv /etc/config/.wave7-diag-wireless /etc/config/wireless ||
        die 'cannot publish RAM wireless config'
    staged=0
    rm -rf "$attempt/config" || die 'cannot remove private config staging'
    coldboot_ap_config_binding || die 'published AP configuration differs from original private binding'
    printf 'AP_CONFIG_RELOAD_REQUESTED\n'
    # This is deliberately the single ordinary netifd reload. No wifi up,
    # restart, automatic retries or cleanup of a potentially exposed AP.
    wifi reload >/dev/null 2>&1 || die 'one wireless reload failed; retained'
    printf 'AP_CONFIG_RELOAD_RETURNED\n'
    for _ in $(seq 1 40); do
        [ "$(boot_id)" = "$id" ] || die 'diagnostic boot changed during AP setup'
        net_status=$(ubus -t 2 call network.wireless status '{"device":"diag_radio"}' 2>/dev/null) || { sleep 1; continue; }
        if [ "$(printf '%s' "$net_status" | jsonfilter -e '@.diag_radio.retry_setup_failed')" = true ]; then
            die 'netifd retained failed setup'
        fi
        [ "$(printf '%s' "$net_status" | jsonfilter -e '@.diag_radio.up')" = true ] &&
            [ "$(printf '%s' "$net_status" | jsonfilter -e '@.diag_radio.coldboot_attempted')" = true ] &&
            [ "$(printf '%s' "$net_status" | jsonfilter -e '@.diag_radio.pending')" = false ] || { sleep 1; continue; }
        host_status=$(ubus -t 2 call "hostapd.$ap" get_status 2>/dev/null) || { sleep 1; continue; }
        [ "$(printf '%s' "$host_status" | jsonfilter -e '@.status')" = ENABLED ] || { sleep 1; continue; }
        enabled=1
        break
    done
    [ "$enabled" = 1 ] || die 'AP enablement not observed; original attempt retained'
    if [ -n "$replacement_hash" ]; then
        result=$(coldboot_ap_active_identity "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" \
            "$replacement_hash" "$replacement_note" "$ap" "$phy" "$freq" "$country") || return 1
    else
        result=$(coldboot_ap_active_identity "$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$config" "$payload" \
            "$ap" "$phy" "$freq" "$country") || return 1
    fi
    [ "$(printf '%s\n' "$result" | awk -F= '$1=="physical_parent"{print $2}')" = "$parent" ] &&
        [ "$(printf '%s\n' "$result" | awk -F= '$1=="wiphy_index"{print $2}')" = "$index" ] &&
        [ "$(digest /etc/config/network)" = "$network_hash" ] &&
        [ "$(wired_path)" = "$wired" ] || die 'AP or wired management owner differs'
    printf '%s\n' "$result"
    printf 'frequency_mhz=%s\nwidth_mhz=20\ncountry=%s\nchannel=%s\nhtmode=%s\n' "$freq" "$country" "$channel" "$mode"
    printf 'COLD_BOOT_AP_CONFIGURE_PASS\n'
)

case "${1:-}" in
    payload)
        [ "$#" -eq 3 ] || die 'payload ROOT RELEASE'
        payload_manifest "$2" "$3"
        ;;
    fdb-port)
        [ "$#" -eq 3 ] || die 'fdb-port MAC FILE'
        unique_port "$2" "$3"
        ;;
    squashfs-bytes)
        [ "$#" -eq 2 ] || die 'squashfs-bytes FILE'
        squashfs_bytes "$2"
        ;;
    stock)
        [ "$#" -eq 1 ] || die 'stock takes no arguments'
        stock_snapshot
        ;;
    coldboot-observe)
        { [ "$#" -eq 11 ] || [ "$#" -eq 13 ]; } || die 'coldboot-observe requires diagnostic pins and optional replacement digests'
        shift
        coldboot_snapshot "$@"
        ;;
    coldboot-start)
        [ "$#" -eq 10 ] || die 'coldboot-start STOCK_BOOT EXPECTED_BOOT RELEASE KERNEL_NOTE MODULE MODULE_HASH MODULE_NOTE CONFIG_HASH PAYLOAD_HASH'
        shift
        coldboot_start "$@"
        ;;
    coldboot-development-start)
        { [ "$#" -eq 13 ] || [ "$#" -eq 14 ]; } || die 'coldboot-development-start requires original pins and replacement profile/digests'
        shift
        coldboot_development_start "$@"
        ;;
    coldboot-loaded-artifact-test)
        shift
        coldboot_loaded_artifact "$@"
        ;;
    coldboot-powered-state-test)
        [ "$#" -eq 2 ] || die 'coldboot-powered-state-test LOG'
        coldboot_powered_state "$(cat "$2")"
        ;;
    coldboot-diagnose)
        [ "$#" -eq 8 ] || die 'coldboot-diagnose BOOT RELEASE KERNEL_NOTE MODULE MODULE_HASH CONFIG_HASH PAYLOAD_HASH'
        shift
        coldboot_diagnose "$@"
        ;;
    coldboot-ap-preflight)
        { [ "$#" -eq 13 ] || [ "$#" -eq 15 ]; } || die 'coldboot-ap-preflight requires diagnostic identity, wiphy, frequency and country'
        shift
        coldboot_ap_preflight "$@"
        ;;
    coldboot-ap-configure)
        { [ "$#" -eq 15 ] || [ "$#" -eq 17 ] || [ "$#" -eq 18 ]; } || die 'coldboot-ap-configure requires exact diagnostic identity and AP selection'
        shift
        coldboot_ap_configure "$@"
        ;;
    coldboot-ap-preflight-key)
        [ "$#" -eq 2 ] || die 'coldboot-ap-preflight-key REPORT'
        coldboot_ap_preflight_key "$2"
        ;;
    coldboot-ap-policy)
        [ "$#" -eq 2 ] || die 'coldboot-ap-policy ROOT'
        coldboot_ap_policy "$2"
        ;;
    coldboot-ap-waveform)
        [ "$#" -eq 5 ] || die 'coldboot-ap-waveform ROOT FREQ COUNTRY MODE'
        coldboot_ap_waveform "$2" "$3" "$4" "$5"
        ;;
    coldboot-ap-record-kind)
        [ "$#" -eq 2 ] || die 'coldboot-ap-record-kind FILE'
        coldboot_ap_record_kind "$2"
        ;;
    coldboot-ap-channel-test)
        { [ "$#" -eq 5 ] || [ "$#" -eq 6 ]; } || die 'coldboot-ap-channel-test INFO PHY INDEX FREQ [SCOPE]'
        shift
        coldboot_ap_channel "$@"
        ;;
    coldboot-ap-country-test)
        [ "$#" -eq 4 ] || die 'coldboot-ap-country-test REPORT INDEX COUNTRY'
        shift
        coldboot_ap_country "$@"
        ;;
    coldboot-ap-active-identity)
        { [ "$#" -eq 14 ] || [ "$#" -eq 16 ]; } || die 'coldboot-ap-active-identity requires diagnostic artifact and configured AP selection'
        shift
        coldboot_ap_active_identity "$@"
        ;;
    coldboot-ap-identity)
        { [ "$#" -eq 11 ] || [ "$#" -eq 13 ]; } || die 'coldboot-ap-identity requires diagnostic artifact and original AP'
        shift
        coldboot_ap_identity "$@"
        ;;
    coldboot-payload)
        [ "$#" -eq 3 ] || die 'coldboot-payload ROOT RELEASE'
        coldboot_payload_manifest "$2" "$3"
        ;;
    coldboot-userspace-manifest)
        [ "$#" -eq 2 ] || die 'coldboot-userspace-manifest ROOT'
        coldboot_userspace_manifest "$2"
        ;;
    coldboot-policy-manifest)
        [ "$#" -eq 2 ] || die 'coldboot-policy-manifest ROOT'
        coldboot_policy_manifest "$2"
        ;;
    coldboot-cmdline-test)
        [ "$#" -eq 2 ] || die 'coldboot-cmdline-test CMDLINE'
        coldboot_cmdline "$2"
        ;;
    coldboot-inventory-test)
        [ "$#" -eq 4 ] || die 'coldboot-inventory-test SYS PHASE MODULE'
        coldboot_radio_inventory "$2" "$3" "$4"
        ;;
    coldboot-dt-test)
        [ "$#" -eq 2 ] || die 'coldboot-dt-test DT_ROOT'
        coldboot_dt_policy "$2"
        ;;
    coldboot-mount-test)
        [ "$#" -eq 2 ] || die 'coldboot-mount-test MOUNTINFO'
        coldboot_mount_policy "$2"
        ;;
    coldboot-policy-test)
        [ "$#" -eq 4 ] || die 'coldboot-policy-test SYS PROC DEV'
        coldboot_reboot_policy "$2" "$3" "$4"
        ;;
    ap-identity)
        [ "$#" -eq 13 ] || die 'AP identity requires verified boot, artifact and interface'
        shift
        native_ap_identity "$@"
        ;;
    verify|cycle)
        [ "$#" -eq 12 ] || die 'native action requires artifact and boot identity'
        native_action "$@"
        ;;
    *) die 'unknown action' ;;
esac
