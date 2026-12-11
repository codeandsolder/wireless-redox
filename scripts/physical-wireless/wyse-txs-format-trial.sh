#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Root transaction on leased Wyse. Stage a verified complete reference
# module closure and wyse-txs-capture-root.sh in a private trial directory.
# Nothing is installed into the boot module tree.
set -euo pipefail
[[ $# == 7 && $(id -u) == 0 ]]
stage=$(realpath -e "$1")
shift
profile=$1
iface=$2
bundle="$stage/bundle"
capture="$stage/wyse-txs-capture-root.sh"
[[ -d $bundle && -f $capture ]]
modules=(mt76 mt76_connac_lib mt792x_lib mt7925_common mt7925e)
files=(mt76.ko mt76-connac-lib.ko mt792x-lib.ko mt7925-common.ko mt7925e.ko)
declare -a original candidate
(cd "$bundle"; sha256sum -c SHA256SUMS)
[[ $(iw dev "$iface" link) == "Not connected." ]]
connection=$(nmcli -g GENERAL.CONNECTION device show "$iface")
[[ -z $connection || $connection == -- ]]
before_route=$(ip -4 route)
before_address=$(ip -4 -o addr show dev "$iface")
for i in "${!modules[@]}"; do
    m=${modules[i]}
    f=$bundle/${files[i]}
    original[i]=$(cat "/sys/module/$m/srcversion")
    [[ ${original[i]} == "$(modinfo -F srcversion "$m")" ]]
    candidate[i]=$(modinfo -F srcversion "$f")
    [[ -n ${candidate[i]} && $(modinfo -F name "$f") == "$m" ]]
    [[ $(modinfo -F vermagic "$f") == "$(modinfo -F vermagic "$m")" ]]
    printf 'IDENTITY %s stock=%s candidate=%s\n' "$m" "${original[i]}" "${candidate[i]}"
done
clc=$(cat /sys/module/mt7925_common/parameters/disable_clc)
aspm=$(cat /sys/module/mt7925e/parameters/disable_aspm)
[[ $clc =~ ^[YN]$ && $aspm =~ ^[YN]$ ]]
wait_disconnected() {
    local attempt
    for ((attempt=0;attempt<30;attempt++)); do
        if [[ $(nmcli -g GENERAL.STATE device show "$iface" 2>/dev/null) == "30 (disconnected)" &&
              $(iw dev "$iface" link 2>/dev/null) == "Not connected." ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}
unload() {
    local i m
    for ((i=${#modules[@]}-1;i>=0;i--)); do
        m=${modules[i]}
        if [[ -d /sys/module/$m ]]; then
            rmmod "$m" || return 1
        fi
    done
}
verify_modules() {
    local i m expected=$1
    for i in "${!modules[@]}"; do
        m=${modules[i]}
        local version
        if [[ $expected == stock ]]; then version=${original[i]}; else version=${candidate[i]}; fi
        [[ $(cat "/sys/module/$m/srcversion") == "$version" ]] || return 1
    done
}
changed=0
restore() {
    local result=$?
    trap - EXIT
    set +e
    if ((changed)); then
        if unload &&
           modprobe mt7925_common disable_clc="$clc" &&
           modprobe mt7925e disable_aspm="$aspm" &&
           wait_disconnected &&
           verify_modules stock &&
           [[ $(cat /sys/module/mt7925_common/parameters/disable_clc) == "$clc" &&
              $(cat /sys/module/mt7925e/parameters/disable_aspm) == "$aspm" &&
              $(ip -4 route) == "$before_route" &&
              $(ip -4 -o addr show dev "$iface") == "$before_address" ]]; then
            echo STOCK_RESTORED
            iw dev "$iface" link
            ip -4 route
        else
            echo STOCK_RESTORE_FAILED
            result=1
        fi
    fi
    exit "$result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
run_case() {
    local name=$1 format=$2
    shift 2
    changed=1
    unload
    insmod "$bundle/mt76.ko"
    insmod "$bundle/mt76-connac-lib.ko"
    insmod "$bundle/mt792x-lib.ko"
    insmod "$bundle/mt7925-common.ko" disable_clc="$clc" lab_aggregate_txs="$format"
    insmod "$bundle/mt7925e.ko" disable_aspm="$aspm"
    wait_disconnected
    verify_modules candidate
    local expected=N
    if [[ $format == 1 ]]; then expected=Y; fi
    [[ $(cat /sys/module/mt7925_common/parameters/lab_aggregate_txs) == "$expected" ]]
    printf 'BEGIN_CASE %s requested=%s\n' "$name" "$format"
    # The capture owns its temporary connection and trace cleanup.
    bash "$capture" "$@"
    printf 'END_CASE %s\n' "$name"
}
run_case A0 0 "$@"
run_case B1 1 "$@"
run_case A1 0 "$@"
