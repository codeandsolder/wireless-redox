#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Idle lab AP only. Temporary source-level stock probe; no installed files changed.
set -eu
[ "$#" = 5 ]
candidate=$1 boot=$2 sha=$3 ssid=$4 mode=$5
case "$mode" in observe) probe=1 ;; halt) probe=2 ;; tcl) probe=3 ;; sources) probe=4 ;; tcl-block) probe=5 ;; rx-gates) probe=6 ;; mlo) probe=7 ;; mlo-idle) probe=8 ;; tqm-idle) probe=9 ;; fw-observe) probe=10 ;; fw-early) probe=11 ;; fw-tqm) probe=12 ;; fw-tqm-hold) probe=13 ;; fw-tqm-idle) probe=14 ;; fw-rxmlo) probe=15 ;; fw-rxmlo-hold) probe=16 ;; fw-rxmlo-idle) probe=17 ;; fw-tqmmlo-hold) probe=18 ;; fw-peer-idle) probe=19 ;; fw-parser-flush) probe=20 ;; fw-reo-flush) probe=21 ;; fw-sequencer) probe=22 ;; fw-block-request) probe=23 ;; fw-tqm-cache) probe=24 ;; fw-cache-lane) probe=25 ;; fw-cache-trace) probe=26 ;; fw-teardown) probe=27 ;; *) exit 1 ;; esac
modules=/lib/modules/6.18.64
driver=/sys/bus/platform/drivers/ath12k_wifi7_ahb
trace_root=/sys/kernel/tracing
trace="$trace_root/instances/wave7-group-$$"
ap='ap-mld0'
changed=0
tracing=0

die() { echo "$*" >&2; exit 1; }
digest() { sha256sum "$1" | awk '{print $1}'; }
boot_id() { cat /proc/sys/kernel/random/boot_id; }
config_hash() { uci export wireless | sha256sum | awk '{print $1}'; }
ap_shape() {
    iw dev | awk '/^[[:space:]]*(Interface|addr|ssid|type|MLD with links:| - link ID|channel|Radios:)/ {print}'
}
running() {
    [ -L "$driver/c000000.wifi" ] && [ -L "$driver/soc@0:wifi" ] || return 1
    for p in /sys/class/remoteproc/*; do
        [ "$(cat "$p/state")" = running ] || return 1
    done
}
wait_ap() {
    i=0
    while [ "$i" -lt 60 ]; do
        if running && [ "$(ap_shape)" = "$original_ap" ]; then
            [ "$(config_hash)" = "$original_config" ]
            return
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}
down() {
    wifi down || return 1
    i=0
    while iw dev "$ap" info >/dev/null 2>&1; do
        [ "$i" -lt 20 ] || return 1
        sleep 1
        i=$((i + 1))
    done
}
unbind() {
    for d in soc@0:wifi c000000.wifi; do
        if [ -L "$driver/$d" ]; then
            printf '%s\n' "$d" > "$driver/unbind" || return 1
        fi
    done
}
unload() {
    unbind || return 1
    if [ -d /sys/module/ath12k_wifi7 ]; then rmmod ath12k_wifi7 || return 1; fi
    if [ -d /sys/module/ath12k ]; then rmmod ath12k || return 1; fi
}
bind() {
    for d in c000000.wifi soc@0:wifi; do
        if [ ! -L "$driver/$d" ]; then
            printf '%s\n' "$d" > "$driver/bind" || return 1
        fi
    done
}
restore() {
    # Never leave the experimental module in service.
    if [ -e /sys/module/ath12k/parameters/wave7_group_probe ]; then
        down && unload || return 1
    fi
    if [ ! -d /sys/module/ath12k ]; then
        insmod "$modules/ath12k.ko" "$@" || return 1
    fi
    if [ ! -d /sys/module/ath12k_wifi7 ]; then
        insmod "$modules/ath12k_wifi7.ko" || return 1
    fi
    bind && wifi up && wait_ap
}
capture_trace() {
    if [ "$tracing" = 1 ]; then
        echo 0 > "$trace/tracing_on"
        echo '=== trace ==='
        cat "$trace/trace"
        echo '=== trace stats ==='
        for stats in "$trace"/per_cpu/cpu*/stats; do cat "$stats"; done
        tracing=0
        echo nop > "$trace/current_tracer"
        echo 0 > "$trace/events/enable"
    fi
    if [ -d "$trace" ]; then rmdir "$trace"; fi
}
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    set +e
    capture_trace || rc=1
    if [ "$changed" = 1 ]; then
        echo '=== restoration attempt ==='
        restore "$@" || { echo 'RESTORATION FAILED' >&2; rc=1; }
    fi
    [ "$(boot_id)" = "$boot" ] || rc=1
    exit "$rc"
}

[ "$(boot_id)" = "$boot" ] && [ "$(uname -r)" = 6.18.64 ] || die 'wrong boot'
[ "$(digest "$candidate")" = "$sha" ] || die 'candidate digest mismatch'
[ "$(digest "$modules/ath12k.ko")" = 0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30 ] || die 'wrong stock core'
[ "$(digest "$modules/ath12k_wifi7.ko")" = 8d1ba9898861aa194c10f86e9f798effa846c5160ac216c1d0ab22431b3a9bf3 ] || die 'wrong stock wifi7'
[ "$(digest "$modules/qmi_helpers.ko")" = 4670105958f65fbe4fed38348dcf259cc66b04caa2d26a0608ddd190b8a57be8 ] || die 'wrong QMI'
[ ! -e /sys/module/ath12k/parameters/wave7_group_probe ] || die 'candidate already loaded'
[ ! -d /sys/module/wireless_wave7_fence_capture ] && [ ! -d /sys/module/wireless_wave7_stock_ce ] || die 'observer loaded'
[ "$(ls /sys/module/ath12k/holders)" = ath12k_wifi7 ] || die 'unexpected core holders'
running || die 'original group not running'
[ "$(iw dev | awk '/^[[:space:]]*Interface / {print $2}')" = "$ap" ] || die 'wrong interface'
[ "$(iw dev "$ap" info | awk '/^[[:space:]]*ssid / {print $2}')" = "$ssid" ] || die 'wrong SSID'
[ -z "$(iw dev "$ap" station dump)" ] || die 'associated stations'
original_ap=$(ap_shape)
original_config=$(config_hash)
printf 'boot=%s\nconfig hash=%s\noriginal AP:\n%s\n' "$boot" "$original_config" "$original_ap"
set --
for p in debug_mask ftm_mode napi_budget tx_comp_budget tx_tso; do
    set -- "$@" "$p=$(cat "/sys/module/ath12k/parameters/$p")"
done
printf 'stock parameters: %s\n' "$*"
trap 'cleanup "$@"' EXIT
trap 'exit 1' HUP INT TERM
changed=1
if ! down || ! unload; then die 'original unload failed'; fi
insmod "$candidate" "$@" wave7_group_probe="$probe"
insmod "$modules/ath12k_wifi7.ko"
if ! bind || ! wifi up || ! wait_ap; then die 'candidate startup failed'; fi
[ "$(cat /sys/module/ath12k/parameters/wave7_group_probe)" = "$probe" ] || die 'group probe not enabled'
echo 'candidate AP ready'
[ -z "$(iw dev "$ap" station dump)" ] || die 'station appeared'
down || die 'candidate AP did not stop'

mkdir "$trace"
echo 0 > "$trace/tracing_on"
echo 2048 > "$trace/buffer_size_kb"
echo boot > "$trace/trace_clock"
awk '$1 ~ /^(ath12k_wave7_group_(cleanup|observe|ce_join|ce_halt|source_halt|tcl_block_halt|rx_gate_halt|mlo_halt)(\..*)?|ath12k_qmi_firmware_stop|ath12k_core_hw_group_cleanup|ath12k_dp_pdev_free|ath12k_dp_rx_pdev_reo_cleanup|ath12k_ce_cleanup_pipes|ath12k_dp_cmn_device_deinit|ath12k_ahb_remove|rproc_shutdown|qcom_scm_pas_shutdown)$/ {print $1}' "$trace_root/available_filter_functions" | sort -u > "$trace/set_ftrace_filter"
grep -q '^ath12k_wave7_group_observe' "$trace/set_ftrace_filter" || die 'group observer missing'
for event in dma_free dma_free_pages dma_free_sgt dma_unmap_phys dma_unmap_sg; do
    dir="$trace/events/dma/$event"
    printf '%s\n' 'device == "c000000.wifi" || device == "soc@0:wifi"' > "$dir/filter"
    echo 1 > "$dir/enable"
done
echo function > "$trace/current_tracer"
echo 1 > "$trace/tracing_on"
tracing=1
tag="wave7-group-run: $$"
printf '%s\n' "$tag" > /dev/kmsg
echo group-unbind-start > "$trace/trace_marker"
unbind || die 'candidate unbind failed'
echo group-unbind-end > "$trace/trace_marker"
capture_trace
for p in /sys/class/remoteproc/*; do
    [ "$(cat "$p/state")" = offline ] || die 'processor did not stop'
done
echo '=== group logs ==='
dmesg | awk -v tag="$tag" 'index($0, tag) {seen=1;next} seen && /wave7-group:/ {print}'
restore "$@" || die 'stock restoration failed'
changed=0
[ ! -e /sys/module/ath12k/parameters/wave7_group_probe ] || die 'candidate still loaded'
[ "$(boot_id)" = "$boot" ] || die 'boot changed'
printf 'restored AP:\n%s\nconfig hash=%s\n' "$(ap_shape)" "$(config_hash)"
echo 'stock-group-cycle-restored-not-fenced'
