#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Executed on an isolated Wave7 lab AP under the caller's exclusive lease.
# Explicit halt modes request original host CE halts; both-halt retires the hybrid retry timer.
# The separate capture module exposes GCC observations, never raw MMIO.
set -eu
[ "$#" = 7 ]
module=$1
expected_boot=$2
expected_sha=$3
ssid=$4
ce_module=$5
ce_sha=$6
mode=$7
case "$mode" in observe|ahb-halt|both-halt) ;; *) exit 1 ;; esac
ce_capture=/sys/kernel/debug/wireless_wave7_stock_ce/samples
ce_loaded=0
driver=/sys/bus/platform/drivers/ath12k_wifi7_ahb
capture=/sys/kernel/debug/wireless_wave7_fence
trace_root=/sys/kernel/tracing
trace="$trace_root/instances/wave7-fence-$$"
ap="ap-mld0"
loaded=0
tracing=0
changed=0
hybrid_prepared=0

die() { printf '%s\n' "$*" >&2; exit 1; }
marker() { printf '%s\n' "$*" > "$trace/trace_marker"; }
boot_id() { cat /proc/sys/kernel/random/boot_id; }
wireless_hash() { uci export wireless | sha256sum | awk '{print $1}'; }
ap_shape() {
    iw dev | awk '/^[[:space:]]*(Interface|addr|ssid|type|MLD with links:| - link ID|channel|Radios:)/ { print }'
}
running() {
    [ -L "$driver/c000000.wifi" ] && [ -L "$driver/soc@0:wifi" ] || return 1
    for p in /sys/class/remoteproc/*; do
        [ "$(cat "$p/state")" = running ] || return 1
    done
}
snapshot() {
    marker "$1"
    printf '\n=== %s ===\n' "$1"
    printf 'boot=%s\n' "$(boot_id)"
    for p in /sys/class/remoteproc/*; do
        printf '%s %s\n' "$(cat "$p/name")" "$(cat "$p/state")"
    done
    for d in c000000.wifi soc@0:wifi; do
        if [ -L "$driver/$d" ]; then printf '%s bound\n' "$d"; else printf '%s unbound\n' "$d"; fi
    done
    cat "$capture/gcc"
}
restore() {
    # Never initiate a new test during restoration. Bring back both original
    # bindings in normal order, and request the original wireless config.
    result=0
    if [ "$hybrid_prepared" = 1 ]; then
        # The old retry timer cannot be rearmed. Never return an old
        # binding to service, even if prepare/unbind failed partway.
        for d in soc@0:wifi c000000.wifi; do
            if [ -L "$driver/$d" ]; then
                printf '%s\n' "$d" > "$driver/unbind" || return 1
            fi
        done
        hybrid_prepared=0
    fi
    for d in c000000.wifi soc@0:wifi; do
        if [ ! -L "$driver/$d" ]; then
            printf '%s\n' "$d" > "$driver/bind" || result=1
        fi
    done
    wifi up || result=1
    i=0
    while [ "$i" -lt 60 ]; do
        if running && [ "$(ap_shape)" = "$original_ap" ]; then
            [ "$(wireless_hash)" = "$original_config" ] || result=1
            return "$result"
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$changed" = 1 ]; then
        printf '\n=== recovery attempt ===\n'
        restore || { echo "RESTORATION FAILED" >&2; rc=1; }
    fi
    if [ "$tracing" = 1 ]; then
        echo 0 > "$trace/tracing_on"
        printf '\n=== trace ===\n'
        cat "$trace/trace"
        printf '\n=== trace stats ===\n'
        for stats in "$trace"/per_cpu/cpu*/stats; do cat "$stats"; done
        echo nop > "$trace/current_tracer"
        echo 0 > "$trace/events/enable"
    fi
    if [ -d "$trace" ]; then rmdir "$trace" || rc=1; fi
    if [ "$ce_loaded" = 1 ]; then rmmod wireless_wave7_stock_ce || rc=1; fi
    if [ "$loaded" = 1 ]; then rmmod wireless_wave7_fence_capture || rc=1; fi
    [ "$(boot_id)" = "$expected_boot" ] || rc=1
    exit "$rc"
}

# Explicit guards before any state change. A different AP, associated
# station, missing binding, kernel boot, or existing observer is not a
# suitable test target. The operator also verifies the wired host route.
[ "$(boot_id)" = "$expected_boot" ] || die "unexpected boot"
[ "$(uname -r)" = 6.18.64 ] || die "unexpected stock kernel"
[ "$(sha256sum "$module" | awk '{print $1}')" = "$expected_sha" ] || die "candidate hash mismatch"
[ "$(sha256sum "$ce_module" | awk '{print $1}')" = "$ce_sha" ] || die "CE module hash mismatch"
[ "$(sha256sum "/lib/modules/$(uname -r)/ath12k.ko" | awk '{print $1}')" = 0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30 ] || die "stock core changed"
[ "$(sha256sum "/lib/modules/$(uname -r)/qmi_helpers.ko" | awk '{print $1}')" = 4670105958f65fbe4fed38348dcf259cc66b04caa2d26a0608ddd190b8a57be8 ] || die "stock QMI changed"
[ ! -d /sys/module/wireless_wave7_fence_capture ] && [ ! -d /sys/module/wireless_wave7_stock_ce ] || die "observer already loaded"
running || die "both stock devices and remoteprocs must be running"
[ "$(iw dev | awk '/^[[:space:]]*Interface / {print $2}')" = "$ap" ] || die "not the isolated test AP"
[ "$(iw dev "$ap" info | awk '/^[[:space:]]*ssid / {print $2}')" = "$ssid" ] || die "unexpected AP SSID"
[ -z "$(iw dev "$ap" station dump)" ] || die "AP has stations"
original_ap=$(ap_shape)
original_config=$(wireless_hash)
printf 'original AP:\n%s\nconfig hash=%s\n' "$original_ap" "$original_config"
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
insmod "$module"
loaded=1
case "$mode" in
    observe) insmod "$ce_module" qualify_ce_halt=0 ;;
    ahb-halt) insmod "$ce_module" qualify_ce_halt=1 ;;
    both-halt) insmod "$ce_module" qualify_ce_halt=3 ;;
esac
ce_loaded=1
[ -r "$ce_capture" ] || die "missing CE observation endpoint"
[ ! -e "$capture/pcie" ] && [ ! -e "$capture/bridge" ] || die "raw access exposed"

# Private trace instance; do not touch global tracing or other instances.
mkdir "$trace"
echo 0 > "$trace/tracing_on"
echo 2048 > "$trace/buffer_size_kb"
echo boot > "$trace/trace_clock"
awk '$1 ~ /^(ath12k_ahb_remove|ath12k_ahb_power_down|ath12k_core_hw_group_cleanup|ath12k_wifi7_dp_device_free|ath12k_wifi7_arch_deinit|rproc_shutdown|__rproc_shutdown|q6_wcss_stop|wcss_pd_stop|qcom_scm_pas_shutdown|qcom_q6v5_request_stop|qcom_q6v5_unprepare|rproc_boot|q6_wcss_start|wcss_pd_start|qcom_scm_pas_auth_and_reset)$/ {print $1}' "$trace_root/available_filter_functions" | sort -u > "$trace/set_ftrace_filter"
for f in rproc_shutdown q6_wcss_stop wcss_pd_stop qcom_scm_pas_shutdown ath12k_ahb_remove ath12k_wifi7_dp_device_free; do
    awk -v f="$f" '$1==f{found=1} END{exit !found}' "$trace/set_ftrace_filter" || die "missing required trace function $f"
done
for event in dma_free dma_free_pages dma_free_sgt dma_unmap_phys dma_unmap_sg; do
    dir="$trace/events/dma/$event"
    printf '%s\n' 'device == "c000000.wifi" || device == "soc@0:wifi"' > "$dir/filter"
    echo 1 > "$dir/enable"
done
# Capture the original PAS call and result, not just its entry function.
# These are the standard 32/64-bit SIP shutdown and auth/reset calls.
# Restrict trace payloads to those operations.
for event in scm_smc_request scm_smc_done; do
    dir="$trace/events/qcom_scm/$event"
    printf '%s\n' 'smc_id == 0x02000206 || smc_id == 0x42000206 || smc_id == 0x02000205 || smc_id == 0x42000205' > "$dir/filter"
    echo 1 > "$dir/enable"
done
echo function > "$trace/current_tracer"
echo 1 > "$trace/tracing_on"
tracing=1
snapshot before-stop
[ -z "$(iw dev "$ap" station dump)" ] || die "station appeared before test"
changed=1
marker wifi-down
wifi down
i=0
while iw dev "$ap" info >/dev/null 2>&1; do
    [ "$i" -lt 20 ] || die "AP did not go down"
    sleep 1
    i=$((i + 1))
done
snapshot ap-down
if [ "$mode" = both-halt ]; then
    hybrid_prepared=1
    marker prepare-hybrid-timer
    echo 1 > /sys/kernel/debug/wireless_wave7_stock_ce/prepare_hybrid
fi
marker unbind-hybrid
printf '%s\n' soc@0:wifi > "$driver/unbind"
snapshot hybrid-unbound
marker unbind-ahb
printf '%s\n' c000000.wifi > "$driver/unbind"
snapshot group-unbound
hybrid_prepared=0
for p in /sys/class/remoteproc/*; do
    [ "$(cat "$p/state")" = offline ] || die "remoteproc not offline after stock removal"
done
printf '\n=== CE shutdown observations ===\n'
ce_samples=$(cat "$ce_capture")
printf '%s\n' "$ce_samples"
# Complete original-boot evidence is required for every CE on both radios.
printf '%s\n' "$ce_samples" | awk '
    /^member=/ {
        if (group && (count != 12 || umac != 19 || wbm != 22 || mlo != 4)) exit 1
        if ($3 != "state=2" || seen[$1 FS $2]++) exit 1
        if ($1 != "member=c000000.wifi" && $1 != "member=soc@0:wifi") exit 1
        if ($2 != "phase=before-off" && $2 != "phase=after-off") exit 1
        group++; count=0; umac=0; wbm=0; mlo=0
    }
    /^ce=/ {
        if (!group || $1 != "ce=" count || NF != 9) exit 1
        count++
    }
    /^umac=/ {
        if (!group || NF != 5 || ring[$1 FS group]++) exit 1
        umac++
    }
    /^wbm=/ {
        if (!group || NF != 2 || status[$1 FS group]++) exit 1
        wbm++
    }
    /^wbm_mlo=/ {
        if (!group || NF != 8 || mlo_ring[$1 FS group]++) exit 1
        mlo++
    }
    END { if (group != 4 || count != 12 || umac != 19 || wbm != 22 || mlo != 4) exit 1 }
' || die "incomplete CE observations"
# Do not call an absent response a successful OFF; both members must
# report a decoded response and reach the original cleanup callsite.
# The integrated active experiment additionally requires actual ACKs.
printf '%s\n' "$ce_samples" | awk -v mode="$mode" '
    /^join_member=/ {
        if (seen[$1]++ || $2 != "off=3") exit 1
        if ($1 == "join_member=c000000.wifi") {
            if ($3 != (mode == "observe" ? "halt=1" : "halt=2")) exit 1
        } else if ($1 == "join_member=soc@0:wifi") {
            if ($3 != (mode == "both-halt" ? "halt=2" : "halt=1")) exit 1
            if ($4 != (mode == "both-halt" ? "timer_closed=1" : "timer_closed=0")) exit 1
        } else exit 1
        joins++
    }
    END { if (joins != 2) exit 1 }
' || die "OFF response or host CE qualification failed"
rmmod wireless_wave7_stock_ce
ce_loaded=0
marker restore-start
restore || die "stock restoration failed"
changed=0
snapshot restored
marker restore-complete
printf 'restored AP:\n%s\n' "$(ap_shape)"
printf 'config hash=%s\n' "$(wireless_hash)"
printf 'stock-cycle-restored-not-fenced\n'
