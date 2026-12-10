#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Offline native read-only calibration echo evidence. Never acquires a
# hardware lease, inserts a module, changes RF state or establishes a fence.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./lib.sh
source "$here/lib.sh"

usage() {
    printf '%s\n' 'wave7-calibration-echo.sh PINS STOCK UNEXPOSED START RUNNING DIAGNOSE REPLAY_SOURCE NEW_RECEIPT' >&2
    exit 2
}

digest() { local result; result=$(sha256sum "$1") || return 1; printf '%s\n' "${result%% *}"; }
field() {
    awk -v key="$2=" 'index($0,key)==1 {n++; value=substr($0,length(key)+1)}
        END {if(n!=1 || value=="") exit 1; print value}' "$1"
}

# Match the exact existing #404 seals, never trust arbitrary paths listed
# by a supplied sha256sum file. Canonical archived receipts can be checked
# after their lease expires or the original stock boot is restored.
sealed() (
    local root=$1 seal=$2 file actual
    shift 2
    [[ -d $root && ! -L $root ]] || die 'receipt directory missing'
    cd -- "$root"
    for file in "$seal" "$@"; do
        [[ -f $file && ! -L $file ]] || die "missing original receipt file: $file"
    done
    actual=$(sha256sum "$@")
    [[ $(cat "$seal") == "$actual" ]] || die "receipt seal mismatch: $root/$seal"
)

status_is() {
    [[ -f $1/status && ! -L $1/status && $(cat "$1/status") == "$2" ]] ||
        die "expected $2 receipt: $1"
}

once() {
    [[ $(rg -Fxc -- "$2" "$1") == 1 ]] || die "missing or repeated observation: $2"
}

same_field() {
    [[ $(field "$1" "$2") == "$3" ]] || die "mismatched observation: $2"
}

artifact() {
    local obs=$1 pins=$2 key
    for key in kernel_note_sha256 module_sha256 config_sha256 payload_sha256; do
        same_field "$obs" "$key" "$(field "$pins" "$key")"
    done
}

policy() {
    once "$1" sysfs_policy=observed-read-only
    once "$1" dt_policy=observed-coldboot
    once "$1" linux_reboot_policy=observed-disabled
}

# Check the original issue-owned lease scope, not its present-day expiry.
# Different workers may recover a held device; only the original campaign
# and issue scope have to agree throughout the historical receipt chain.
historical_scope() {
    local receipt=$1 campaign devices revision
    campaign=$(field "$receipt/lease.txt" campaign) || return 1
    devices=$(field "$receipt/lease.txt" devices) || return 1
    revision=$(cat "$receipt/harness-revision")
    [[ $(field "$receipt/lease.txt" issue) == 404 &&
       -n $(field "$receipt/lease.txt" owner) &&
       ,$devices, == *,Wave7,* &&
       $revision =~ ^[0-9a-f]{40}$ ]] || return 1
    jq -e --arg campaign "$campaign" '
        type=="object" and .device=="Wave7" and .issue=="404" and
        .campaign==$campaign and .cleared_at==null
    ' "$receipt/hold.json" >/dev/null
}

# Exclude all other sections (including modprobe.log or process text).
# A missing, repeated or unterminated full kernel log is not accepted.
kernel_log() {
    awk '
      $0=="--- full kernel log ---" { if (state!=0) exit 1; state=1; next }
      $0=="COLD_BOOT_DIAGNOSTIC_CAPTURE_PASS" { if(state!=1) exit 1; state=2; next }
      state==1 {print; lines++}
      state==2 && length($0) {exit 1}
      END {if(state!=2 || !lines) exit 1}
    ' "$1"
}

[[ $# == 8 ]] || usage
pins=$1 stock=$2 before=$3 start=$4 running=$5 diagnostic=$6 source=$7 out=$8
status_is "$stock" stock-snapshot
status_is "$before" observed-unexposed
status_is "$start" started-diagnostic
status_is "$running" observed-running
status_is "$diagnostic" diagnostic-captured

# The existing admission verifier checks the original artifact, running
# module note and the complete observation seal, not a second inventory.
pin_values=$("$here/wave7-cold-boot.sh" measurement-pins "$pins" "$running") ||
    die 'running diagnostic admission rejected'
read -r stock_boot boot release knote module modhash mnote config payload <<<"$pin_values"
[[ -n $payload && $module == wireless_ath12k_coldboot_native ]] ||
    die 'invalid running diagnostic pins'

obs_files=(pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision start-evidence.sha256 observation.txt observation.stderr)
base_files=(pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision unexposed.sha256 observation-seconds)
sealed "$before" observation.sha256 "${obs_files[@]}"
sealed "$running" observation.sha256 "${obs_files[@]}"
sealed "$start" start.sha256 "${base_files[@]}" power-evidence start.rc start.stdout start.stderr
sealed "$diagnostic" diagnostic.sha256 "${base_files[@]}" diagnostic.rc diagnostic.stdout diagnostic.stderr

# Every step must be bound to the same original hold and artifact. The
# receipt identity of the pre-exposure observation is never reconstructed.
[[ -f $stock/stock.txt && ! -L $stock/stock.txt ]] || die 'missing stock observation'
same_field "$stock/stock.txt" boot_id "$stock_boot"
stock_hash=$(digest "$stock/stock.txt")
before_hash=$(digest "$before/observation.sha256")
for receipt in "$before" "$start" "$running" "$diagnostic"; do
    cmp -s "$receipt/pins.txt" "$pins/pins.txt" &&
        cmp -s "$receipt/pins.sha256" "$pins/pins.sha256" &&
        cmp -s "$receipt/hold.json" "$before/hold.json" &&
        [[ $(cat "$receipt/stock.sha256") == "$stock_hash" ]] ||
        die 'receipt chain has different original artifact, stock or hold'
    historical_scope "$receipt" || die 'invalid historical Wave7 coldboot lease scope'
done
[[ $(cat "$before/start-evidence.sha256") == none &&
   $(cat "$start/unexposed.sha256") == "$before_hash" &&
   $(cat "$diagnostic/unexposed.sha256") == "$before_hash" &&
   $(cat "$running/start-evidence.sha256") == "$(digest "$start/start.sha256")" ]] ||
    die 'receipt chain does not bind the original pre-exposure/start observation'

for obs in "$before/observation.txt" "$start/start.stdout"; do
    policy "$obs"
    artifact "$obs" "$pins/pins.txt"
    same_field "$obs" boot_id "$boot"
    same_field "$obs" stock_boot_id "$stock_boot"
    same_field "$obs" phase unexposed
    once "$obs" COLD_BOOT_OBSERVATION_PASS
done
[[ $(cat "$start/start.rc") == 0 && -s $start/power-evidence ]] ||
    die 'supervised original start did not succeed'
for receipt in "$start" "$diagnostic"; do
    [[ $(cat "$receipt/observation-seconds") =~ ^[1-9][0-9]{0,5}$ ]] ||
        die 'invalid original observation budget'
done
same_field "$start/start.stdout" start_boot_id "$boot"
once "$start/start.stdout" COLD_BOOT_LIVE_LOG_READY
once "$start/start.stdout" "ABOUT_TO_MODPROBE $module"
once "$start/start.stdout" COLD_BOOT_START_PASS
awk -v module="$module" '
  $0=="COLD_BOOT_LIVE_LOG_READY" {ready=NR}
  $0=="ABOUT_TO_MODPROBE " module {attempt=NR}
  $0=="COLD_BOOT_START_PASS" {done=NR}
  END {exit !(ready && attempt>ready && done>attempt)}
' "$start/start.stdout" || die 'original live log was not subscribed before insertion'
[[ $(cat "$diagnostic/diagnostic.rc") == 0 ]] || die 'original diagnostic read failed'
same_field "$diagnostic/diagnostic.stdout" diagnostic_boot_id "$boot"
once "$diagnostic/diagnostic.stdout" COLD_BOOT_DIAGNOSTIC_CAPTURE_PASS

# Replay the exact source of the installed image, never an externally
# supplied parser executable or whatever happens to be on main.
source=$(realpath -e "$source")
revision=$(field "$pins/pins.txt" wireless_revision)
[[ $revision =~ ^[0-9a-f]{40}$ && $(git -C "$source" rev-parse HEAD) == "$revision" &&
   $(git -C "$source" rev-parse --show-toplevel) == "$source" &&
   -z $(git -C "$source" status --porcelain --untracked-files=all) &&
   -f $source/crates/ath12k/examples/calibration_native_capture.rs ]] ||
    die 'clean exact diagnostic source revision required for replay'

mkdir -- "$out"
out=$(realpath -e "$out")
printf 'incomplete\n' >"$out/status"
kernel_log "$diagnostic/diagnostic.stdout" >"$out/kernel.log" ||
    die 'missing original full kernel log'
{
    printf 'kind=native-read-only-calibration-echo\n'
    printf 'boot_id=%s\nstock_boot_id=%s\nrelease=%s\nmodule=%s\n' "$boot" "$stock_boot" "$release" "$module"
    printf 'kernel_note_sha256=%s\nmodule_sha256=%s\nmodule_note_sha256=%s\nconfig_sha256=%s\npayload_sha256=%s\n' \
        "$knote" "$modhash" "$mnote" "$config" "$payload"
    printf 'fit_sha256=%s\nopenwrt_revision=%s\nwireless_revision=%s\n' \
        "$(field "$pins/pins.txt" boot_image_sha256)" "$(field "$pins/pins.txt" openwrt_revision)" "$revision"
    printf 'pins_seal_sha256=%s\nstock_sha256=%s\nunexposed_seal_sha256=%s\nstart_seal_sha256=%s\nrunning_seal_sha256=%s\ndiagnostic_seal_sha256=%s\n' \
        "$(digest "$pins/pins.sha256")" "$stock_hash" "$before_hash" "$(digest "$start/start.sha256")" \
        "$(digest "$running/observation.sha256")" "$(digest "$diagnostic/diagnostic.sha256")"
    printf 'verifier_revision=%s\n' "$(git -C "$here" rev-parse HEAD)"
} >"$out/evidence.txt"
# The campaign provides the original managed compiler and pinned toolchain.
# No target or local build-tree substitution, no fallback compiler.
rc=0
(cd "$source"; cargo +nightly-2026-12-03 run --locked -p wireless-ath12k --example calibration_native_capture -- "$out/kernel.log") \
    >"$out/replay.stdout" 2>"$out/replay.stderr" || rc=$?
printf '%s\n' "$rc" >"$out/replay.rc"
seal_evidence() (
    cd -- "$out"
    sha256sum status evidence.txt kernel.log replay.stdout replay.stderr replay.rc >evidence.sha256
)
if [[ $rc != 0 ]]; then
    seal_evidence
    die 'native calibration content replay rejected'
fi
if [[ $(git -C "$source" rev-parse HEAD) != "$revision" ||
      -n $(git -C "$source" status --porcelain --untracked-files=all) ]]; then
    seal_evidence
    die 'replay source changed'
fi
printf 'native-read-only-echo-replayed\n' >"$out/status"
seal_evidence
printf 'WAVE7 NATIVE READ-ONLY CALIBRATION ECHO REPLAY: %s\n' "$out"
