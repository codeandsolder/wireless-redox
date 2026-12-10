#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Isolated stock-kernel ordering trace. A trace of calls and DMA frees
# is not a hardware quiescence proof. Never changes the root tracer.
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
usage() {
    die "usage: $0 inventory NEW_RECEIPT_DIRECTORY | record PHYSICAL_EVIDENCE_ROOT LEASE_RECEIPT -- COMMAND [ARGUMENTS...]"
}
(( $# > 0 )) || usage

# The same plan is validated read-only against the running kernel and
# installed under the exclusive lease. The remote shell is BusyBox sh.
trace_setup() {
    wave "$@" <<'REMOTE'
set -eu
mode=$1
name=$2
root=/sys/kernel/tracing
boot=$(cat /proc/sys/kernel/random/boot_id)
tr '\000' '\n' < /sys/firmware/devicetree/base/compatible | grep -Fxq acer,wave7
printf 'boot=%s\nkernel=%s\n' "$boot" "$(uname -r)"
grep -qw function "$root/available_tracers"
grep -Eq '(^|[[:space:]])(boot|\[boot\])([[:space:]]|$)' "$root/trace_clock"
functions='rproc_shutdown __rproc_shutdown rproc_stop q6_wcss_stop wcss_pd_stop qcom_scm_pas_shutdown qcom_q6v5_request_stop qcom_q6v5_unprepare qcom_reset_assert qcom_reset_deassert rproc_boot rproc_start q6_wcss_start wcss_pd_start qcom_scm_pas_auth_and_reset ath12k_wifi7_dp_device_free ath12k_wifi7_arch_deinit'
dma_events='dma_alloc dma_free dma_alloc_pages dma_free_pages dma_alloc_sgt dma_free_sgt dma_map_phys dma_unmap_phys dma_map_sg dma_unmap_sg'
clock_events='clk_prepare clk_prepare_complete clk_unprepare clk_unprepare_complete clk_enable clk_enable_complete clk_disable clk_disable_complete'
regmap_events='regmap_reg_read regmap_reg_write'
for f in $functions; do
    awk -v f="$f" '$1==f{found=1} END{exit !found}' "$root/available_filter_functions"
    printf 'function=%s\n' "$f"
done
for e in $dma_events; do
    grep -Fq 'char[] device;' "$root/events/dma/$e/format"
    printf 'event=dma:%s\n' "$e"
done
for e in $clock_events; do
    grep -Fq 'char[] name;' "$root/events/clk/$e/format"
    printf 'event=clk:%s\n' "$e"
done
for e in $regmap_events; do
    grep -Fq 'char[] name;' "$root/events/regmap/$e/format"
    grep -Fq 'unsigned int reg;' "$root/events/regmap/$e/format"
    printf 'event=regmap:%s\n' "$e"
done
if test "$mode" = inventory; then
    test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
    exit 0
fi
test "$mode" = record
# A private instance has its own filters, clock, buffer and enable bits.
instance="$root/instances/$name"
mkdir "$instance"
cleanup() {
    printf '0\n' > "$instance/tracing_on" 2>/dev/null || true
    printf 'nop\n' > "$instance/current_tracer" 2>/dev/null || true
    printf '0\n' > "$instance/events/enable" 2>/dev/null || true
    rmdir "$instance" || true
}
trap cleanup EXIT
printf '0\n' > "$instance/tracing_on"
printf 'boot\n' > "$instance/trace_clock"
printf '4096\n' > "$instance/buffer_size_kb"
printf '0\n' > "$instance/options/overwrite"
for f in $functions; do printf '%s\n' "$f"; done > "$instance/set_ftrace_filter"
for f in $functions; do
    awk -v f="$f" '$1==f{found=1} END{exit !found}' "$instance/set_ftrace_filter"
done
# Keep DMA attribution in event payloads, not an unqualified function
# call named dma_free. All target radio and remoteproc device names.
dma_filter='device == "c000000.wifi" || device == "soc@0:wifi" || device == "d100000.remoteproc" || device == "remoteproc-pd1" || device == "remoteproc-pd2"'
clock_filter='name ~ "*wcss*" || name ~ "*q6*" || name ~ "*pcie3x2*"'
# Exact GCC offsets also used by the independent snapshot helper.
reg_filter='name == "1800000.clock-controller" && (reg == 0x18000 || reg == 0x18004 || reg == 0x18008 || reg == 0x2505c || reg == 0x25060 || reg == 0x25068 || reg == 0x25074 || reg == 0x25098 || reg == 0x2509c || reg == 0x2e0b0 || reg == 0x2e0b4 || reg == 0x28000 || reg == 0x28030 || reg == 0x28038 || reg == 0x28040 || reg == 0x28048 || reg == 0x28054 || reg == 0x28058 || reg == 0x28070)'
enable_events() {
    group=$1
    filter=$2
    shift 2
    for e do
        dir="$instance/events/$group/$e"
        printf '%s\n' "$filter" > "$dir/filter"
        printf '1\n' > "$dir/enable"
        test "$(cat "$dir/enable")" = 1
        printf 'filter=%s:%s ' "$group" "$e"
        cat "$dir/filter"
    done
}
# The lists above consist only of fixed, literal event names.
enable_events dma "$dma_filter" $dma_events
enable_events clk "$clock_filter" $clock_events
enable_events regmap "$reg_filter" $regmap_events
printf 'function\n' > "$instance/current_tracer"
test "$(cat "$instance/current_tracer")" = function
grep -Fq '[boot]' "$instance/trace_clock"
printf 'clock='
cat "$instance/trace_clock"
printf 'buffer_kb_per_cpu='
cat "$instance/buffer_size_kb"
printf '\n' > "$instance/trace"
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
printf '1\n' > "$instance/tracing_on"
printf 'wave7-fence begin %s\n' "$boot" > "$instance/trace_marker"
trap - EXIT
REMOTE
}

case $1 in
inventory)
    [[ $# == 2 ]] || usage
    out=$2
    mkdir -- "$out"
    printf 'incomplete\n' > "$out/status"
    trace_setup inventory unused > "$out/plan.txt"
    printf 'trace-capabilities-observed-not-recorded\n' > "$out/status"
    printf '%s\n' "$out"
    ;;
record)
    (( $# >= 5 )) && [[ $4 == -- ]] || usage
    root=$(realpath "$2")
    lease=$(realpath "$3")
    [[ -d $root && -s $lease && -f $lease ]] || die "physical evidence directory and exclusive lease required"
    shift 4
    # The operator owns the lease check and the supplied command's
    # hardware restoration. This lock serializes local physical harnesses.
    exec 9>"$root/physical-test.lock"
    flock -n 9 || die "Another harness run holds the physical test lock"
    out=$(mktemp -d "$root/fence-trace-XXXXXXXX")
    name="wr-$(basename "$out")"
    cp -- "$lease" "$out/lease.txt"
    printf '%s\n' "$name" > "$out/instance"
    printf 'incomplete\n' > "$out/status"
    trace_setup record "$name" > "$out/plan.txt"
    boot=$(sed -n 's/^boot=//p' "$out/plan.txt")
    token "$boot" || die "invalid initial boot receipt"
    finish() {
        local command_status=$?
        trap - EXIT INT TERM
        printf '%s\n' "$command_status" > "$out/command-status"
        # Always stop and remove only our trace instance on the same
        # boot, even when the caller's command failed.
        if wave "$name" "$boot" > "$out/trace.txt" <<'REMOTE'
set -eu
name=$1
boot=$2
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
instance="/sys/kernel/tracing/instances/$name"
test -d "$instance"
cleanup() {
    printf '0\n' > "$instance/tracing_on" 2>/dev/null || true
    printf 'nop\n' > "$instance/current_tracer" 2>/dev/null || true
    printf '0\n' > "$instance/events/enable" 2>/dev/null || true
    rmdir "$instance"
}
trap cleanup EXIT
printf 'wave7-fence end %s\n' "$boot" > "$instance/trace_marker"
printf '0\n' > "$instance/tracing_on"
cat "$instance/trace"
printf '\n--- per-CPU buffer statistics ---\n'
for cpu in "$instance"/per_cpu/cpu*; do
    printf 'cpu=%s\n' "${cpu##*/}"
    cat "$cpu/stats"
done
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
REMOTE
        then
            if ! awk '
                /^overrun:|^commit overrun:|^dropped events:|^read events:/ {
                    if ($NF !~ /^[0-9]+$/ || $NF != 0) bad=1
                    seen++
                }
                END { exit bad || !seen }
            ' "$out/trace.txt" ||
                ! rg -Fq "wave7-fence begin $boot" "$out/trace.txt" ||
                ! rg -Fq "wave7-fence end $boot" "$out/trace.txt"; then
                printf 'trace-loss-or-missing-markers\n' > "$out/status"
                exit 1
            fi
            if (( command_status == 0 )); then
                printf 'ordering-observed-not-fenced\n' > "$out/status"
            else
                printf 'command-failed-trace-collected\n' > "$out/status"
            fi
        else
            printf 'trace-collection-or-cleanup-failed\n' > "$out/status"
            exit 1
        fi
        printf '%s\n' "$out"
        exit "$command_status"
    }
    trap finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    "$@"
    ;;
*) usage ;;
esac
