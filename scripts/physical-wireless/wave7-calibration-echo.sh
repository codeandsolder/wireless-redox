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
# One authoritative validator for both live and archived coldboot receipts.
pin_values=$("$here/wave7-cold-boot.sh" measurement-chain "$pins" "$stock" "$before" "$start" "$running" "$diagnostic") ||
    die 'original diagnostic receipt chain rejected'
read -r stock_boot boot release knote module modhash mnote config payload <<<"$pin_values"
[[ -n $payload && $module == wireless_ath12k_coldboot_native ]] ||
    die 'invalid running diagnostic pins'
stock_hash=$(digest "$stock/stock.txt")
before_hash=$(digest "$before/observation.sha256")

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
