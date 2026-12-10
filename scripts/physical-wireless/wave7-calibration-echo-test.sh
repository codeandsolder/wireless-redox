#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Synthetic receipt chain with the original captured WBE report TLVs.
# Exercises the real coldboot admission verifier and exact Rust replay.
# Does not constitute physical evidence.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
[[ $# == 2 ]] || { echo 'usage: wave7-calibration-echo-test.sh REPLAY_SOURCE SCRATCH_DIRECTORY' >&2; exit 2; }
source_tree=$(realpath -e "$1")
tmp=$(mktemp -d "$2/echo-test.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
replay="$here/wave7-calibration-echo.sh"
digest() { local result; result=$(sha256sum "$1"); printf '%s\n' "${result%% *}"; }
field() { sed -n "s/^$2=//p" "$1"; }
pin_seal() (
    cd pins
    sha256sum pins.txt config kernel.note module.note payload.sha256 inputs.sha256 layout.txt notes/kernel-notes.txt notes/module-notes.txt >pins.sha256
)
obs_seal() (
    cd "$1"
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision start-evidence.sha256 observation.txt observation.stderr >observation.sha256
)
start_seal() (
    cd start
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision unexposed.sha256 power-evidence observation-seconds start.rc start.stdout start.stderr >start.sha256
)
diagnose_seal() (
    cd diagnostic
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision unexposed.sha256 observation-seconds diagnostic.rc diagnostic.stdout diagnostic.stderr >diagnostic.sha256
)

mkdir -p pins/notes stock before start running diagnostic
boot=11111111-2222-3333-4444-555555555555
stock_boot=66666666-7777-8888-9999-aaaaaaaaaaaa
module=wireless_ath12k_coldboot_native
rev=$(git -C "$source_tree" rev-parse HEAD)
for name in kernel.note module.note payload.sha256 inputs.sha256 notes/kernel-notes.txt notes/module-notes.txt; do
    printf 'synthetic %s\n' "$name" >"pins/$name"
done
printf 'CONFIG_IKCONFIG=y\nCONFIG_IKCONFIG_PROC=y\nCONFIG_MODULES=y\nCONFIG_PANIC_TIMEOUT=0\n' >pins/config
cat >pins/layout.txt <<LAYOUT
fit_sha256=$(digest pins/inputs.sha256)
flat_sha256=$(digest pins/kernel.note)
WAVE7 FIT LAYOUT PASS (not image admission)
LAYOUT
cat >pins/pins.txt <<PINS
mode=diagnostic-ram
release=6.18.64
module=$module
kernel_note_sha256=$(digest pins/kernel.note)
module_sha256=$(digest pins/module.note)
module_note_sha256=$(digest pins/module.note)
config_sha256=$(digest pins/config)
payload_sha256=$(digest pins/payload.sha256)
boot_image_sha256=$(digest pins/inputs.sha256)
flat_kernel_sha256=$(digest pins/kernel.note)
openwrt_revision=1111111111111111111111111111111111111111
wireless_revision=$rev
PINS
printf 'observation-pins\n' >pins/status
pin_seal
printf 'stock-snapshot\n' >stock/status
printf 'boot_id=%s\n' "$stock_boot" >stock/stock.txt

for dir in before start running diagnostic; do
    cp pins/pins.txt pins/pins.sha256 "$dir/"
    digest stock/stock.txt >"$dir/stock.sha256"
    printf 'owner=fixture\nissue=404\ndevices=Wave7\ncampaign=/fixture\n' >"$dir/lease.txt"
    printf '{"device":"Wave7","campaign":"/fixture","issue":"404"}\n' >"$dir/hold.json"
    printf '%s\n' "$rev" >"$dir/harness-revision"
done
observation() {
    local phase=$1
    printf 'boot_id=%s\nstock_boot_id=%s\nphase=%s\n' "$boot" "$stock_boot" "$phase"
    printf 'sysfs_policy=observed-read-only\ndt_policy=observed-coldboot\nlinux_reboot_policy=observed-disabled\n'
    for k in kernel_note_sha256 module_sha256 config_sha256 payload_sha256; do
        printf '%s=%s\n' "$k" "$(field pins/pins.txt "$k")"
    done
    if [[ $phase == running ]]; then
        printf 'loaded_module_note_sha256=%s\n' "$(field pins/pins.txt module_note_sha256)"
    fi
    printf 'COLD_BOOT_OBSERVATION_PASS\n'
}
observation unexposed >before/observation.txt
: >before/observation.stderr
printf 'none\n' >before/start-evidence.sha256
printf 'observed-unexposed\n' >before/status
obs_seal before

for dir in start diagnostic; do
    digest before/observation.sha256 >"$dir/unexposed.sha256"
    printf '30\n' >"$dir/observation-seconds"
done
printf 'synthetic cold power witness\n' >start/power-evidence
printf '0\n' >start/start.rc
{
    observation unexposed
    printf 'COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start %s\nCOLD_BOOT_LIVE_LOG_READY\nABOUT_TO_MODPROBE %s\nCOLD_BOOT_IRQ_SNAPSHOT_PASS post-start %s\nstart_boot_id=%s\nCOLD_BOOT_START_PASS\n' "$boot" "$module" "$boot" "$boot"
} >start/start.stdout
: >start/start.stderr
printf 'started-diagnostic\n' >start/status
start_seal

observation running >running/observation.txt
: >running/observation.stderr
digest start/start.sha256 >running/start-evidence.sha256
printf 'observed-running\n' >running/status
obs_seal running

# Use actual report payloads, with synthetic native timestamps and keys.
# The same cookie/pdev on distinct members is intentional.
emit() {
    local dev=$1 chip=$2 len=$3 mdt=$4 payload=$5 fixture=$6 offset=0 line
    printf '[ 1.0] WR_CAL1 request %s 1 1 1 %s 100 3000000100 1 %s %s %s\n' "$dev" "$chip" "$len" "$mdt" "$payload"
    printf '[ 1.1] WR_CAL1 report %s 1 1 1 200 1820\n' "$dev"
    while IFS= read -r line; do
        printf '[ 1.1] WR_CAL1 raw %s 1 1 1 %s %s\n' "$dev" "$offset" "$line"
        offset=$((offset+${#line}/2))
    done < <(xxd -p -c64 -s16 "$fixture")
    [[ $offset == 1820 ]]
    printf '[ 1.2] WR_CAL1 end %s 1 1 1\n' "$dev"
}
{
    printf 'diagnostic_boot_id=%s\nCOLD_BOOT_IRQ_SNAPSHOT_PASS diagnostic %s\n--- one-shot marker and module log ---\n' "$boot" "$boot"
    printf 'WR_CAL1 this record is outside the kernel log and must be ignored\n'
    printf '%s\n' '--- full kernel log ---'
    emit 1 ipq5332 5760288 \
        e1b51d636d3bec8e4e78b4f2cf28739c0a7c07c60dff11a382a15520e5eaac23 \
        e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c \
        "$source_tree/crates/ath12k/tests/support/calibration-wbe-ipq5332.bin"
    emit 2 qcn6432 6281200 \
        33b224ad0821ca4b23581d080e800124fa335df5a814673cdf2adcc347a632f1 \
        5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1 \
        "$source_tree/crates/ath12k/tests/support/calibration-wbe-qcn6432.bin"
    printf 'COLD_BOOT_DIAGNOSTIC_CAPTURE_PASS\n'
} >diagnostic/diagnostic.stdout
: >diagnostic/diagnostic.stderr
printf '0\n' >diagnostic/diagnostic.rc
printf 'diagnostic-captured\n' >diagnostic/status
diagnose_seal
cp diagnostic/diagnostic.stdout diagnostic.good
cp diagnostic/unexposed.sha256 unexposed.good

invoke() {
    "$replay" pins stock before start running diagnostic "$source_tree" "$1"
}
reject() {
    local out=$1 expected=$2
    if invoke "$out" >"$out.stdout" 2>"$out.stderr"; then
        echo "accepted negative control: $out" >&2
        exit 1
    fi
    rg -Fq -- "$expected" "$out.stderr" || { cat "$out.stderr" >&2; return 1; }
}
# Missing/tampered receipts reject before any compiler invocation.
printf 'extra\n' >>diagnostic/diagnostic.stdout
reject tampered 'archived diagnostic seal mismatch'
cp diagnostic.good diagnostic/diagnostic.stdout
diagnose_seal
sed -i "s/^diagnostic_boot_id=.*/diagnostic_boot_id=$stock_boot/" diagnostic/diagnostic.stdout
diagnose_seal
reject wrong-boot 'original diagnostic capture rejected'
cp diagnostic.good diagnostic/diagnostic.stdout
printf '%064d\n' 0 >diagnostic/unexposed.sha256
diagnose_seal
reject wrong-chain 'receipt chain does not bind'
cp unexposed.good diagnostic/unexposed.sha256
sed -i '/^--- full kernel log ---$/d' diagnostic/diagnostic.stdout
diagnose_seal
reject no-kernel-log 'missing original full kernel log'
cp diagnostic.good diagnostic/diagnostic.stdout
diagnose_seal
cp diagnostic/lease.txt lease.good
sed -i 's/^issue=404$/issue=412/' diagnostic/lease.txt
diagnose_seal
reject wrong-lease 'invalid historical Wave7 coldboot lease scope'
cp lease.good diagnostic/lease.txt
diagnose_seal
cp running/observation.txt running.good
sed -i "s/^loaded_module_note_sha256=.*/loaded_module_note_sha256=$(digest pins/kernel.note)/" running/observation.txt
obs_seal running
reject wrong-module 'running diagnostic admission rejected'
cp running.good running/observation.txt
obs_seal running
cp running/start-evidence.sha256 start-link.good
printf '%064d\n' 0 >running/start-evidence.sha256
obs_seal running
reject wrong-start 'running diagnostic admission rejected'
cp start-link.good running/start-evidence.sha256
obs_seal running
sed -i '/^--- full kernel log ---$/a --- full kernel log ---' diagnostic/diagnostic.stdout
diagnose_seal
reject repeated-kernel-log 'missing original full kernel log'
cp diagnostic.good diagnostic/diagnostic.stdout
diagnose_seal

# Even correctly resealed receipts must preserve original IRQ evidence.
cp start/start.stdout start.good
for phase in pre-start post-start; do
    sed "/^COLD_BOOT_IRQ_SNAPSHOT_PASS $phase /d" start.good >start/start.stdout
    start_seal
    digest start/start.sha256 >running/start-evidence.sha256
    obs_seal running
    reject "missing-$phase" 'IRQ snapshots and live log did not bracket'
done
sed '/^COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start /p' start.good >start/start.stdout
start_seal
digest start/start.sha256 >running/start-evidence.sha256
obs_seal running
reject repeated-pre-start 'IRQ snapshots and live log did not bracket'
sed "s/^COLD_BOOT_IRQ_SNAPSHOT_PASS post-start .*/COLD_BOOT_IRQ_SNAPSHOT_PASS post-start $stock_boot/" start.good >start/start.stdout
start_seal
digest start/start.sha256 >running/start-evidence.sha256
obs_seal running
reject foreign-post-start 'IRQ snapshots and live log did not bracket'
cp start.good start/start.stdout
start_seal
digest start/start.sha256 >running/start-evidence.sha256
obs_seal running
sed -i '/^COLD_BOOT_IRQ_SNAPSHOT_PASS diagnostic /d' diagnostic/diagnostic.stdout
diagnose_seal
reject missing-diagnostic-irq 'original diagnostic capture rejected'
cp diagnostic.good diagnostic/diagnostic.stdout
diagnose_seal

# Real replay rejects a missing radio even when every surrounding receipt
# was correctly sealed. Preserve the parser failure, not a false pass.
sed -i '/WR_CAL1 .* 2 1 1 1 /d; /WR_CAL1 end 2 1 1 1$/d' diagnostic/diagnostic.stdout
diagnose_seal
reject one-radio 'native calibration content replay rejected'
[[ $(cat one-radio/status) == incomplete && $(cat one-radio/replay.rc) != 0 ]]
(cd one-radio && sha256sum --strict -c evidence.sha256)
cp diagnostic.good diagnostic/diagnostic.stdout
diagnose_seal
invoke positive
[[ $(cat positive/status) == native-read-only-echo-replayed ]]
(cd positive && sha256sum --strict -c evidence.sha256)
rg -q '  status$' positive/evidence.sha256
[[ $(rg -c 'raw_bytes=1820' positive/replay.stdout) == 2 ]]
if rg -q 'outside the kernel log' positive/kernel.log; then exit 1; fi
printf 'WAVE7 CALIBRATION ECHO RECEIPT SELF-TEST PASS (synthetic receipts, original TLVs)\n'
