#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
# shellcheck disable=SC2119 # The fixed Wave7 observations pass no remote arguments.
usage() {
    die "usage: $0 build MODULE NEW_BUILD_DIRECTORY KERNEL_MAKE_WRAPPER [MAKE_ARGS...] | preflight NEW_RECEIPT_DIRECTORY CANDIDATE_KO EXPECTED_FIT_SHA256 EXPECTED_WIRED_INTERFACE ROUTER_IPV4 | sample NEW_RECEIPT_DIRECTORY LEASE_RECEIPT PHASE"
}
# Match the coordinator's recorded exclusive lease format. A local
# receipt is not a substitute for checking scope with the coordinator.
lease_field() {
    awk -v key="$2=" 'index($0,key)==1 { n++; value=substr($0,length(key)+1) }
        END { if(n!=1 || value=="") exit 1; print value }' "$1"
}
validate_lease() {
    local lease=$1 owner issue devices start_text expiry_text start expiry now
    local iso='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2})$'
    [[ -s $lease && -f $lease ]] || die "explicit physical lease receipt required"
    if rg -q '^released=' "$lease"; then die "physical lease released"; fi
    owner=$(lease_field "$lease" owner) || die "missing/ambiguous lease owner"
    token "$owner" || die "invalid lease owner"
    issue=$(lease_field "$lease" issue) || die "missing/ambiguous lease issue"
    uint "$issue" || die "invalid lease issue"
    devices=$(lease_field "$lease" devices) || die "missing/ambiguous lease devices"
    [[ ,$devices, == *,Wave7,* ]] || die "lease does not include Wave7"
    lease_field "$lease" scope >/dev/null || die "missing/ambiguous lease scope"
    start_text=$(lease_field "$lease" start) || die "missing/ambiguous lease start"
    expiry_text=$(lease_field "$lease" expiry) || die "missing/ambiguous lease expiry"
    [[ $start_text =~ $iso && $expiry_text =~ $iso ]] || die "invalid lease timestamps"
    start=$(date -d "$start_text" +%s) || die "invalid lease start"
    expiry=$(date -d "$expiry_text" +%s) || die "invalid lease expiry"
    now=$(date +%s)
    (( start <= now && now < expiry )) || die "physical lease not currently active"
}
(( $# > 0 )) || usage
case $1 in
build)
    (( $# >= 4 )) || usage
    module=$2
    out=$(realpath -m "$3")
    wrapper=$(realpath "$4")
    [[ -x $wrapper ]] || die "kernel make wrapper is not executable"
    shift 4
    root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
    mkdir -- "$out"
    case $module in
    gcc)
        cp -- "$root/kernel/probe/wave7_fence_capture.Kbuild" "$out/Kbuild"
        cp -- "$root/kernel/probe/"{wave7_fence_capture.c,wave7_dma_fence_helper.c,wave7_dma_fence.h} "$out/"
        name=wireless_wave7_fence_capture
        ;;
    stock-ce)
        cp -- "$root/kernel/probe/wave7_stock_ce_capture.Kbuild" "$out/Kbuild"
        cp -- "$root/kernel/probe/wave7_stock_ce_capture.c" "$out/"
        name=wireless_wave7_stock_ce
        ;;
    *) die "unknown observer module" ;;
    esac
    "$wrapper" "$@" M="$out" modules
    sha256sum "$out/$name.ko"
    ;;
preflight)
    [[ $# == 6 ]] || usage
    out=$(realpath -m "$2")
    candidate=$(realpath "$3")
    expected=$4 iface=$5 router=$6
    if ! token "$iface" || ! ipv4 "$router"; then die "invalid lab target"; fi
    [[ -d /sys/class/net/$iface && ! -e /sys/class/net/$iface/phy80211 && ! -d /sys/class/net/$iface/wireless ]] || die "expected wired interface required"
    route=$(ip -j route get "$router" oif "$iface")
    source_ip=$(jq -er '.[0].prefsrc' <<< "$route")
    ipv4 "$source_ip" || die "missing wired source address"
    jq -e --arg iface "$iface" 'length==1 and .[0].dev==$iface' <<< "$route" >/dev/null || die "unexpected route"
    wave() {
        ssh -b "$source_ip" -o HostName="$router" -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt "sh -s"
    }
    [[ -f $candidate && $expected =~ ^[0-9a-f]{64}$ ]] || die "candidate and archived FIT digest required"
    params=$(modinfo -p "$candidate") || die "cannot inspect candidate parameters"
    if rg -q "^qualify_raw:" <<< "$params"; then die "retired raw-access candidate"; fi
    mkdir -- "$out"
    printf '%s\n' "$route" > "$out/route.json"
    printf 'incomplete\n' > "$out/status"
    scratch=$(mktemp -d "$out/.scratch.XXXXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT
    root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
    cp -- "$candidate" "$scratch/candidate.ko"
    sha256sum "$scratch/candidate.ko" | awk '{print $1}' > "$out/candidate.sha256"
    # Boot identity brackets all reads. Only the currently mounted rootfs
    # volume's corresponding kernel is accepted, not the inactive slot.
    # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
    wave > "$out/live-start.txt" <<'REMOTE'
set -eu
tr '\000' '\n' < /sys/firmware/devicetree/base/compatible | grep -Fxq acer,wave7
cat /proc/sys/kernel/random/boot_id
uname -r
cat /proc/cmdline
grep -q 'root=/dev/ubiblock0_2 ' /proc/cmdline
test "$(cat /sys/class/ubi/ubi0_1/name)" = kernel
test "$(cat /sys/class/ubi/ubi0_2/name)" = ubi_rootfs
test "$(cat /sys/class/ubi/ubi0_1/type)" = static
mtd=$(cat /sys/class/ubi/ubi0/mtd_num)
grep -E "^mtd$mtd: .* \"rootfs\"$" /proc/mtd
cat /sys/class/ubi/ubi0_1/data_bytes
REMOTE
    # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
    wave > "$scratch/kernel.fit" <<'REMOTE'
set -eu
cat /dev/ubi0_1
REMOTE
    printf '%s  %s\n' "$expected" "$scratch/kernel.fit" | sha256sum -c
    test "$(stat -c %s "$scratch/kernel.fit")" = "$(tail -1 "$out/live-start.txt")"
    # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
    wave > "$scratch/stock.ko" <<'REMOTE'
set -eu
cat "/lib/modules/$(uname -r)/ath12k_wifi7.ko"
REMOTE
    # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
    wave > "$scratch/kallsyms" <<'REMOTE'
set -eu
cat /proc/kallsyms
REMOTE
    if [[ $(modinfo -F name "$candidate") == wireless_wave7_stock_ce ]]; then
        # The stock HIF observer deliberately targets one exact compiled
        # driver ABI; do not infer private layout from the kernel vermagic.
        # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
        wave > "$out/stock-ce-core.txt" <<'REMOTE'
set -eu
sha256sum "/lib/modules/$(uname -r)/ath12k.ko"
cat /sys/module/ath12k/sections/.text
REMOTE
        read -r core_sha _ < "$out/stock-ce-core.txt"
        [[ $core_sha == 0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30 ]] || die "unexpected stock ath12k core ABI"
        base=$(tail -1 "$out/stock-ce-core.txt")
        [[ $base =~ ^0x[0-9a-f]{16}$ ]] || die "invalid stock text base"
        while read -r symbol offset; do
            addr=$(awk -v s="$symbol" '$3==s && $4=="[ath12k]" {print $1; n++} END{if(n!=1)exit 1}' "$scratch/kallsyms")
            [[ $addr =~ ^[0-9a-f]{16}$ ]] || die "missing exact stock symbol"
            (( 0x$addr == base + offset )) || die "stock symbol address disagrees: $symbol"
            printf '%s %s %s\n' "$symbol" "$offset" "$addr"
        done > "$out/stock-ce-symbols.txt" <<'SYMBOLS'
ath12k_ahb_probe 0x4b0d8
ath12k_ahb_remove 0x4be08
ath12k_qmi_firmware_stop 0x32168
ath12k_ahb_stop 0x4c308
ath12k_pcic_stop 0x45430
ath12k_ahb_read32 0x4bff8
ath12k_pcic_ipci_read32 0x454b8
ath12k_ahb_write32 0x4a888
ath12k_pcic_ipci_write32 0x45550
ath12k_ce_cleanup_pipes 0x413b0
ath12k_ce_rx_replenish_retry 0x415a8
SYMBOLS
        # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
        wave > "$out/stock-qmi-core.txt" <<'REMOTE'
set -eu
sha256sum "/lib/modules/$(uname -r)/qmi_helpers.ko"
cat /sys/module/qmi_helpers/sections/.text
REMOTE
        read -r qmi_sha _ < "$out/stock-qmi-core.txt"
        [[ $qmi_sha == 4670105958f65fbe4fed38348dcf259cc66b04caa2d26a0608ddd190b8a57be8 ]] || die "unexpected stock QMI ABI"
        qmi_base=$(tail -1 "$out/stock-qmi-core.txt")
        [[ $qmi_base =~ ^0x[0-9a-f]{16}$ ]] || die "invalid stock QMI text base"
        while read -r symbol offset; do
            addr=$(awk -v s="$symbol" '$3==s && $4=="[qmi_helpers]" {print $1; n++} END{if(n!=1)exit 1}' "$scratch/kallsyms")
            [[ $addr =~ ^[0-9a-f]{16}$ ]] || die "missing exact QMI symbol"
            (( 0x$addr == qmi_base + offset )) || die "QMI symbol address disagrees: $symbol"
            printf '%s %s %s\n' "$symbol" "$offset" "$addr"
        done > "$out/stock-qmi-symbols.txt" <<'SYMBOLS'
qmi_send_request 0x1a58
qmi_decode_message 0x1008
SYMBOLS
    fi
    # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
    wave > "$out/live-end.txt" <<'REMOTE'
set -eu
cat /proc/sys/kernel/random/boot_id
uname -r
cat /proc/cmdline
REMOTE
    head -3 "$out/live-start.txt" | cmp - "$out/live-end.txt"
    printf '%s\n' "$expected" > "$out/fit.sha256"
    sha256sum "$scratch/stock.ko" | awk '{print $1}' > "$out/stock.sha256"
    for role in candidate stock; do
        ko="$scratch/$role.ko"
        readelf -h "$ko" > "$out/$role.elf-header"
        rg -q 'Machine:.*AArch64' "$out/$role.elf-header"
        rg -q 'Type:.*REL ' "$out/$role.elf-header"
        modinfo -F vermagic "$ko" > "$out/$role.vermagic"
        readelf -SW "$ko" > "$scratch/$role.sections"
        # This specific stock image has no CONFIG_MODVERSIONS; a different
        # versioned module ABI must be checked with its CRCs, not here.
        if rg -q '\b(__versions|__version_ext_names|__version_ext_crcs)\b' "$scratch/$role.sections"; then die "versioned module unsupported by this preflight"; fi
        awk '{for(i=1;i<=NF;i++) if($i==".gnu.linkonce.this_module") {print $(i+4),$NF; n++}} END {if(n!=1)exit 1}' \
            "$scratch/$role.sections" > "$out/$role.module-layout"
        readelf -rW "$ko" | awk '
            /^Relocation section / { active=($3=="\047.rela.gnu.linkonce.this_module\047") }
            active && $3=="R_AARCH64_ABS64" && ($5=="init_module"||$5=="cleanup_module") {
                if ($6!="+"||$7!="0") exit 1; print $1,$3,$5; n++
            }
            END { if(n!=2)exit 1 }
        ' > "$out/$role.module-relocations"
    done
    cmp "$out/candidate.vermagic" "$out/stock.vermagic"
    cmp "$out/candidate.module-layout" "$out/stock.module-layout"
    cmp "$out/candidate.module-relocations" "$out/stock.module-relocations"
    test -z "$(modinfo -F depends "$scratch/candidate.ko")"
    test "$(modinfo -F license "$scratch/candidate.ko")" = GPL
    llvm-nm -u "$scratch/candidate.ko" > "$out/imports.txt"
    /usr/local/libexec/sccache-client "$(cd "$root" && rustup which rustc)" --edition 2024 -O \
        "$root/scripts/physical-wireless/wave7-fence-abi.rs" -o "$scratch/abi"
    "$scratch/abi" extract "$scratch/kernel.fit" | xz --format=lzma -dc > "$scratch/Image"
    sha256sum "$scratch/Image" | awk '{print $1}' > "$out/Image.sha256"
    "$scratch/abi" exports "$scratch/Image" "$out/imports.txt" "$scratch/kallsyms" > "$out/exports.txt"
    printf 'abi-shape-and-export-preflight-not-loaded\n' > "$out/status"
    printf '%s\n' "$out"
    ;;
sample)
    [[ $# == 4 ]] || usage
    out=$2 lease=$3 phase=$4
    validate_lease "$lease"
    token "$phase" || die "invalid qualification phase"
    mkdir -- "$out"
    cp -- "$lease" "$out/lease.txt"
    validate_lease "$out/lease.txt"
    printf 'incomplete\n' > "$out/status"
    printf '%s\n' "$phase" > "$out/phase"
    # shellcheck disable=SC2119 # Fixed remote command has no positional arguments.
    wave > "$out/snapshot.txt" <<'REMOTE'
set -eu
boot=$(cat /proc/sys/kernel/random/boot_id)
printf 'boot=%s\nkernel=%s\n' "$boot" "$(uname -r)"
tr '\000' '\n' < /sys/firmware/devicetree/base/compatible | grep -Fxq acer,wave7
module=/sys/module/wireless_wave7_fence_capture
test -d "$module"
test ! -e /sys/kernel/debug/wireless_wave7_fence/bridge
test ! -e /sys/kernel/debug/wireless_wave7_fence/pcie
printf 'kind=gcc\n'
cat /sys/kernel/debug/wireless_wave7_fence/gcc
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
printf 'boot-end=%s\n' "$boot"
REMOTE
    cmp -- "$lease" "$out/lease.txt" || die "lease changed during observation"
    validate_lease "$lease"
    printf 'observation-not-fenced\n' > "$out/status"
    printf '%s\n' "$out"
    ;;
*) usage ;;
esac
