#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Artifact-bound diagnostic evidence and explicit supervised one-shot start.
# Never unbind, reboot, reset or automatically retry an exposed radio.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./lib.sh
source "$here/lib.sh"
remote="$here/wave7-smoke-remote.sh"
usage() {
    cat >&2 <<'HELP'
wave7-cold-boot.sh stock CAMPAIGN WORKER LEASE NEW_RECEIPT
wave7-cold-boot.sh prepare FIT VERIFIED_RAM_ROOT LINKED_ELF FLAT_KERNEL CONFIG RELEASE OPENWRT_REV WIRELESS_REV NEW_RECEIPT
wave7-cold-boot.sh observe unexposed|running CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT START_OR_none NEW_RECEIPT
wave7-cold-boot.sh start CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT UNEXPOSED_RECEIPT EXTERNAL_POWER_EVIDENCE OBSERVATION_SECONDS NEW_RECEIPT
wave7-cold-boot.sh diagnose CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT UNEXPOSED_RECEIPT OBSERVATION_SECONDS NEW_RECEIPT
wave7-cold-boot.sh restored CAMPAIGN WORKER LEASE STOCK_RECEIPT DIAGNOSTIC_RECEIPT_OR_none EXTERNAL_POWER_EVIDENCE NEW_RECEIPT
wave7-cold-boot.sh measurement-pins PINS_RECEIPT RUNNING_RECEIPT
wave7-cold-boot.sh hold-check LEASE
wave7-cold-boot.sh self-test [SCRATCH]

Prepare consumes the exact #272-verified RAM FIT, root, linked kernel
and config. It enforces the recovered UART-free memory layout and
extracts observation pins; it does not independently admit an image. Observe reuses those sealed pins and only reads the target.
Neither operation is a cold-reset witness or permission to start.
Only the supervised physical operator may invoke start after independently
qualifying complete board power loss and a cold restoration path. The
supplied evidence is retained verbatim; this harness cannot attest power
loss from software. An uncertain or failed attempt leaves the hold intact. The observation
budget limits the host SSH session, not the physical lifetime; a timeout
is never a cancellation or permission to retry. Diagnose collects
read-only same-boot evidence independently of the start receipt.
HELP
    exit 2
}
field() {
    awk -v key="$2=" 'index($0,key)==1 {n++; value=substr($0,length(key)+1)}
        END {if(n!=1 || value=="") exit 1; print value}' "$1"
}
digest() { local result; result=$(sha256sum "$1") || return 1; printf '%s\n' "${result%% *}"; }
hash_value() { [[ $1 =~ ^[0-9a-f]{64}$ && $1 != "$(printf '%064d' 0)" ]]; }
boot_value() { [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }

lease_check() {
    local worker=$1 lease=$2 devices expiry
    [[ -f $lease && ! -L $lease ]] || die 'canonical lease required'
    [[ $(field "$lease" owner) == "$worker" && $(field "$lease" issue) == 404 ]] ||
        die 'cold-boot observations require the #404 issue lease'
    devices=$(field "$lease" devices)
    [[ ,$devices, == *,Wave7,* ]] || die 'Wave7 not reserved'
    ! rg -q '^released=' "$lease" || die 'lease already released'
    expiry=$(date -d "$(field "$lease" expiry)" +%s)
    ((expiry>$(date +%s))) || die 'lease expired'
}
# The coordinator atomically replaces this audit registry. Reading it
# inside hardware-run does not acquire another operation lock.
hold_check() {
    local lease=$1 canonical root
    lease_check "$(field "$lease" owner)" "$lease"
    canonical=$(realpath -e "$lease")
    root=$(dirname "$(dirname "$canonical")")
    [[ $(basename "$root") == hardware-leases &&
       $(basename "$(dirname "$canonical")") =~ ^lease\.[A-Za-z0-9]+$ &&
       $(basename "$canonical") == lease.txt ]] || die 'canonical lease required'
    jq -ceS --arg campaign "$(field "$lease" campaign)" '
        [.[]|select(.cleared_at==null and .device=="Wave7" and
            .campaign==$campaign and .issue=="404")] |
        select(length==1) | .[0]
    ' "$root/holds.json" || die 'persistent Wave7 recovery hold required'
}
config_check() {
    local cfg=$1 name
    for name in MODULE_UNLOAD MODULE_FORCE_UNLOAD KEXEC KEXEC_CORE KEXEC_FILE KEXEC_HANDOVER CRASH_DUMP OF_DYNAMIC OF_OVERLAY WATCHDOG QCOM_WDT MAGIC_SYSRQ DEBUG_FS; do
        # A dependency-disabled Kconfig option may be absent entirely.
        # Reject any enabled/module value, duplicate or unrecognized assignment.
        awk -v k="CONFIG_$name" '
          $0=="# " k " is not set" {n++}
          index($0,k "=")==1 {n++; if($0!=k "=n") bad=1}
          END {exit (n>1 || bad)}' "$cfg" || die "unsafe kernel option: CONFIG_$name"
    done
    for name in IKCONFIG IKCONFIG_PROC MODULES; do
        awk -v k="CONFIG_$name" '
          index($0,k "=")==1 || $0=="# " k " is not set" {n++; if($0!=k "=y") bad=1}
          END {exit (n!=1 || bad)}' "$cfg" || die "missing required kernel option: CONFIG_$name"
    done
    awk 'index($0,"CONFIG_PANIC_TIMEOUT=")==1 {n++; if($0!="CONFIG_PANIC_TIMEOUT=0") bad=1}
         END {exit (n!=1 || bad)}' "$cfg" || die 'kernel panic timeout is not zero'
}
receipt_sealed() {
    local generator=$1 root=$2 filename=$3 expected actual
    expected=$(cat "$root/$filename") || return 1
    actual=$("$generator" "$root") || return 1
    [[ -n $expected && $actual == "$expected" ]]
}
pin_seal() (
    cd "$1"
    sha256sum pins.txt config kernel.note module.note payload.sha256 inputs.sha256 layout.txt \
        notes/kernel-notes.txt notes/module-notes.txt
)
read_pins() {
    local root=$1 pins="$1/pins.txt" cfg="$1/config" value
    local release module knote modhash mnote confighash payload
    [[ $(cat "$root/status") == observation-pins ]] || die 'observation pins not sealed'
    receipt_sealed pin_seal "$root" pins.sha256 || die 'observation pin seal mismatch'
    [[ $(field "$pins" mode) == diagnostic-ram ]] || die 'not a diagnostic RAM artifact'
    release=$(field "$pins" release)
    module=$(field "$pins" module)
    knote=$(field "$pins" kernel_note_sha256)
    modhash=$(field "$pins" module_sha256)
    mnote=$(field "$pins" module_note_sha256)
    confighash=$(field "$pins" config_sha256)
    payload=$(field "$pins" payload_sha256)
    [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $module == wireless_ath12k_coldboot_native ]] ||
        die 'wrong diagnostic release or module name'
    for value in "$knote" "$modhash" "$mnote" "$confighash" "$payload" "$(field "$pins" boot_image_sha256)"; do
        hash_value "$value" || die 'invalid artifact hash'
    done
    [[ $(field "$pins" openwrt_revision) =~ ^[0-9a-f]{40}$ &&
       $(field "$pins" wireless_revision) =~ ^[0-9a-f]{40}$ ]] || die 'invalid source revision'
    [[ $(digest "$cfg") == "$confighash" && $(digest "$root/kernel.note") == "$knote" &&
       $(digest "$root/module.note") == "$mnote" && $(digest "$root/payload.sha256") == "$payload" ]] ||
        die 'diagnostic observation pin digest mismatch'
    [[ $(rg -Fxc "WAVE7 FIT LAYOUT PASS (not image admission)" "$root/layout.txt") == 1 &&
       $(field "$root/layout.txt" fit_sha256) == "$(field "$pins" boot_image_sha256)" &&
       $(field "$root/layout.txt" flat_sha256) == "$(field "$pins" flat_kernel_sha256)" ]] ||
        die 'layout receipt does not identify the pinned FIT and flat kernel'
    hash_value "$(field "$pins" flat_kernel_sha256)" || die 'invalid flat kernel hash'
    config_check "$cfg"
    printf '%s\n' "$release $module $knote $modhash $mnote $confighash $payload"
}
prepare() (
    [[ $# == 9 ]] || usage
    local fit root elf flat cfg release=$6 owrt=$7 source=$8 out=$9
    local module=wireless_ath12k_coldboot_native ko
    fit=$(realpath -e "$1"); root=$(realpath -e "$2"); elf=$(realpath -e "$3")
    flat=$(realpath -e "$4"); cfg=$(realpath -e "$5")
    [[ $release =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $owrt =~ ^[0-9a-f]{40}$ && $source =~ ^[0-9a-f]{40}$ ]] ||
        die 'invalid artifact release or source revision'
    config_check "$cfg"
    ko="$root/lib/modules/$release/$module.ko"
    [[ -f $ko && ! -L $ko && $(modinfo -F name "$ko") == "$module" ]] || die 'wrong diagnostic module'
    printf '%s separate\n' "$module" | cmp -s - "$root/etc/wave7/native-radio-policy" ||
        die 'wrong diagnostic marker in verified RAM root'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$cfg" "$out/config"
    sha256sum "$fit" "$elf" "$flat" "$cfg" "$ko" >"$out/inputs.sha256"
    "$here/wave7-bootenv.sh" fit-layout "$fit" "$flat" >"$out/layout.txt"
    "$here/wave7-smoke.sh" artifact-notes "$elf" "$flat" "$ko" "$out/notes"
    cp "$out/notes/kernel.note" "$out/notes/module.note" "$out/"
    bash "$remote" coldboot-payload "$root" "$release" >"$out/payload.sha256"
    cat >"$out/pins.txt" <<PINS
mode=diagnostic-ram
release=$release
module=$module
kernel_note_sha256=$(digest "$out/kernel.note")
module_sha256=$(digest "$ko")
module_note_sha256=$(digest "$out/module.note")
config_sha256=$(digest "$out/config")
payload_sha256=$(digest "$out/payload.sha256")
boot_image_sha256=$(digest "$fit")
flat_kernel_sha256=$(digest "$flat")
openwrt_revision=$owrt
wireless_revision=$source
PINS
    sha256sum -c --status "$out/inputs.sha256"
    bash "$remote" coldboot-payload "$root" "$release" | cmp -s - "$out/payload.sha256" ||
        die 'verified RAM payload changed while extracting pins'
    pin_seal "$out" >"$out/pins.sha256"
    printf 'observation-pins\n' >"$out/status"
    read_pins "$out" >/dev/null
    printf 'COLD BOOT OBSERVATION PINS: %s\n' "$out"
)
observation_seal() (
    cd "$1"
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision start-evidence.sha256 observation.txt observation.stderr
)
observation_policy() {
    [[ $(rg -Fxc 'sysfs_policy=observed-read-only' "$1") == 1 &&
       $(rg -Fxc 'dt_policy=observed-coldboot' "$1") == 1 &&
       $(rg -Fxc 'linux_reboot_policy=observed-disabled' "$1") == 1 ]]
}
observation_artifact() {
    local obs=$1 pins=$2 phase=$3 key expected actual
    for key in kernel_note_sha256 module_sha256 config_sha256 payload_sha256; do
        expected=$(field "$pins" "$key") || return 1
        actual=$(field "$obs" "$key") || return 1
        [[ $expected == "$actual" ]] || return 1
    done
    if [[ $phase == running ]]; then
        expected=$(field "$pins" module_note_sha256) || return 1
        actual=$(field "$obs" loaded_module_note_sha256) || return 1
        [[ $expected == "$actual" ]] || return 1
    fi
}
bound_inputs() {
    local pins=$1 stock=$2 hold=$3 previous=$4
    if ! cmp -s "$pins/pins.txt" "$previous/pins.txt" ||
       ! cmp -s "$pins/pins.sha256" "$previous/pins.sha256"; then
        die 'diagnostic artifact changed'
    fi
    [[ $(digest "$stock/stock.txt") == "$(cat "$previous/stock.sha256")" ]] ||
        die 'stock baseline changed'
    [[ $hold == "$(cat "$previous/hold.json")" ]] || die 'recovery hold changed'
}
verify_unexposed() {
    local pins=$1 stock=$2 hold=$3 previous=$4 id
    [[ $(cat "$previous/status") == observed-unexposed ]] || die 'original unexposed observation required'
    receipt_sealed observation_seal "$previous" observation.sha256 ||
        die 'original observation seal mismatch'
    bound_inputs "$pins" "$stock" "$hold" "$previous"
    observation_policy "$previous/observation.txt" || die 'original admission policy missing'
    observation_artifact "$previous/observation.txt" "$pins/pins.txt" unexposed ||
        die 'original unexposed artifact differs'
    [[ $(cat "$previous/start-evidence.sha256") == none &&
       $(field "$previous/observation.txt" phase) == unexposed &&
       $(field "$previous/observation.txt" stock_boot_id) == "$(field "$stock/stock.txt" boot_id)" &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$previous/observation.txt") == 1 ]] ||
        die 'original unexposed receipt is incomplete'
    id=$(field "$previous/observation.txt" boot_id)
    boot_value "$id" && [[ $id != "$(field "$stock/stock.txt" boot_id)" ]] ||
        die 'invalid original diagnostic boot'
    printf '%s\n' "$id"
}
# Bound the host's observation only. The remote insertion may continue
# after SSH disconnects; hardware must remain held through cold recovery.
observation_budget() {
    [[ $1 =~ ^[1-9][0-9]{0,5}$ ]] || die 'positive integer observation seconds required'
}
diagnostic_seal() (
    cd "$1"
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision \
        unexposed.sha256 observation-seconds diagnostic.rc diagnostic.stdout diagnostic.stderr
)
diagnose() (
    [[ $# == 8 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 stock=$5 previous=$6 seconds=$7 out=$8
    local pin_values release module knote modhash mnote confighash payload hold prior rc=0
    observation_budget "$seconds"
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    pin_values=$(read_pins "$pins") || die 'invalid observation pins'
    read -r release module knote modhash mnote confighash payload <<<"$pin_values"
    [[ $(cat "$stock/status") == stock-snapshot ]] || die 'original stock snapshot required'
    prior=$(verify_unexposed "$pins" "$stock" "$hold" "$previous") || die 'invalid original observation'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$pins/pins.txt" "$pins/pins.sha256" "$out/"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    digest "$stock/stock.txt" >"$out/stock.sha256"
    digest "$previous/observation.sha256" >"$out/unexposed.sha256"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    printf '%s\n' "$seconds" >"$out/observation-seconds"
    safe_args coldboot-diagnose "$prior" "$release" "$knote" "$module" "$modhash" "$confighash" "$payload"
    "$campaign" hardware-run "$worker" "$lease" timeout --foreground --kill-after=5s "${seconds}s" \
        ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- coldboot-diagnose $prior $release $knote $module $modhash $confighash $payload" \
        <"$remote" >"$out/diagnostic.stdout" 2>"$out/diagnostic.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/diagnostic.rc"
    diagnostic_seal "$out" >"$out/diagnostic.sha256"
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    [[ $rc == 0 && $(field "$out/diagnostic.stdout" diagnostic_boot_id) == "$prior" &&
       $(rg -Fxc COLD_BOOT_DIAGNOSTIC_CAPTURE_PASS "$out/diagnostic.stdout") == 1 ]] ||
        die 'diagnostic capture incomplete; retain hold'
    printf 'diagnostic-captured\n' >"$out/status"
    printf 'COLD BOOT READ-ONLY DIAGNOSTIC: %s\n' "$out"
)
start_seal() (
    cd "$1"
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision \
        unexposed.sha256 power-evidence observation-seconds start.rc start.stdout start.stderr
)
start_result() {
    local out=$1 stock_boot=$2 id
    [[ -s "$out/power-evidence" && -f "$out/power-evidence" && ! -L "$out/power-evidence" ]] ||
        die 'external cold-power evidence missing'
    hash_value "$(cat "$out/unexposed.sha256")" || die 'original unexposed seal missing'
    observation_budget "$(cat "$out/observation-seconds")" || return 1
    [[ $(cat "$out/start.rc") == 0 ]] || die 'original one-shot start did not succeed'
    observation_policy "$out/start.stdout" || die 'one-shot admission policy missing'
    observation_artifact "$out/start.stdout" "$out/pins.txt" unexposed ||
        die 'one-shot artifact differs'
    [[ $(field "$out/start.stdout" stock_boot_id) == "$stock_boot" &&
       $(field "$out/start.stdout" phase) == unexposed &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$out/start.stdout") == 1 &&
       $(rg -Fxc "ABOUT_TO_MODPROBE $(field "$out/pins.txt" module)" "$out/start.stdout") == 1 &&
       $(rg -Fxc COLD_BOOT_START_PASS "$out/start.stdout") == 1 ]] ||
        die 'one-shot start evidence incomplete'
    id=$(field "$out/start.stdout" start_boot_id)
    boot_value "$id" && [[ $id != "$stock_boot" && $id == "$(field "$out/start.stdout" boot_id)" ]] ||
        die 'one-shot boot identity changed'
    printf '%s\n' "$id"
}
verify_started() {
    local pins=$1 stock=$2 hold=$3 previous=$4
    [[ $(cat "$previous/status") == started-diagnostic ]] || die 'successful one-shot receipt required'
    receipt_sealed start_seal "$previous" start.sha256 ||
        die 'one-shot start seal mismatch'
    bound_inputs "$pins" "$stock" "$hold" "$previous"
    start_result "$previous" "$(field "$stock/stock.txt" boot_id)"
}
start() (
    [[ $# == 9 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 stock=$5 previous=$6 evidence=$7 seconds=$8 out=$9
    local release module knote modhash mnote confighash payload pin_values hold stock_boot prior rc=0
    observation_budget "$seconds"
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    pin_values=$(read_pins "$pins") || die 'invalid observation pins'
    read -r release module knote modhash mnote confighash payload <<<"$pin_values"
    [[ $(cat "$stock/status") == stock-snapshot ]] || die 'original stock snapshot required'
    stock_boot=$(field "$stock/stock.txt" boot_id)
    boot_value "$stock_boot" || die 'invalid original stock boot'
    prior=$(verify_unexposed "$pins" "$stock" "$hold" "$previous") || die 'invalid pre-exposure observation'
    [[ -f $evidence && ! -L $evidence && -s $evidence ]] || die 'external cold-power evidence file required'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$pins/pins.txt" "$pins/pins.sha256" "$out/"
    cp "$lease" "$out/lease.txt"
    cp -- "$evidence" "$out/power-evidence"
    [[ -s "$out/power-evidence" ]] || die 'empty external cold-power evidence'
    printf '%s\n' "$hold" >"$out/hold.json"
    digest "$stock/stock.txt" >"$out/stock.sha256"
    digest "$previous/observation.sha256" >"$out/unexposed.sha256"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    printf '%s\n' "$seconds" >"$out/observation-seconds"
    safe_args coldboot-start "$stock_boot" "$prior" "$release" "$knote" "$module" "$modhash" "$mnote" "$confighash" "$payload"
    "$campaign" hardware-run "$worker" "$lease" timeout --foreground --kill-after=5s "${seconds}s" \
        ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- coldboot-start $stock_boot $prior $release $knote $module $modhash $mnote $confighash $payload" \
        <"$remote" >"$out/start.stdout" 2>"$out/start.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/start.rc"
    start_seal "$out" >"$out/start.sha256"
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    if [[ $(start_result "$out" "$stock_boot") != "$prior" ]]; then
        # Independently capture a same-boot failure, even after SSH timed
        # out. This is diagnostic evidence, not proof of retirement.
        "$here/wave7-cold-boot.sh" diagnose "$campaign" "$worker" "$lease" "$pins" "$stock" "$previous" "$seconds" "$out/diagnostic" ||
            printf 'Read-only diagnostic incomplete; original hold retained\n' >&2
        die 'one-shot start incomplete; retain hold until cold restoration'
    fi
    printf 'started-diagnostic\n' >"$out/status"
    printf 'COLD BOOT ONE-SHOT START: %s\n' "$out"
)
observe() (
    [[ $# == 8 ]] || usage
    local phase=$1 campaign=$2 worker=$3 lease=$4 pins=$5 stock=$6 previous=$7 out=$8
    local release module knote modhash mnote confighash payload stock_boot prior=none actual pin_values hold
    [[ $phase == unexposed || $phase == running ]] || usage
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    pin_values=$(read_pins "$pins") || die 'invalid observation pins'
    read -r release module knote modhash mnote confighash payload <<<"$pin_values"
    [[ $(cat "$stock/status") == stock-snapshot ]] || die 'original stock snapshot required'
    stock_boot=$(field "$stock/stock.txt" boot_id)
    boot_value "$stock_boot" || die 'invalid original stock boot'
    local start_evidence=none
    if [[ $phase == running ]]; then
        prior=$(verify_started "$pins" "$stock" "$hold" "$previous") || die 'invalid one-shot start receipt'
        start_evidence=$(digest "$previous/start.sha256")
    else
        [[ $previous == none ]] || usage
    fi
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$pins/pins.txt" "$pins/pins.sha256" "$out/"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    digest "$stock/stock.txt" >"$out/stock.sha256"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    printf '%s\n' "$start_evidence" >"$out/start-evidence.sha256"
    safe_args coldboot-observe "$phase" "$stock_boot" "$prior" "$release" "$knote" "$module" "$modhash" "$mnote" "$confighash" "$payload"
    "$campaign" hardware-run "$worker" "$lease" ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- coldboot-observe $phase $stock_boot $prior $release $knote $module $modhash $mnote $confighash $payload" \
        <"$remote" >"$out/observation.txt" 2>"$out/observation.stderr"
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    observation_policy "$out/observation.txt" || die 'incomplete diagnostic admission policy'
    actual=$(field "$out/observation.txt" boot_id)
    boot_value "$actual" && [[ $actual != "$stock_boot" ]] || die 'wrong observed boot'
    [[ $(field "$out/observation.txt" phase) == "$phase" &&
       $(field "$out/observation.txt" stock_boot_id) == "$stock_boot" &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$out/observation.txt") == 1 ]] || die 'incomplete diagnostic observation'
    observation_artifact "$out/observation.txt" "$pins/pins.txt" "$phase" ||
        die 'diagnostic observation artifact differs'
    if [[ $phase == running ]]; then
        [[ $actual == "$prior" ]] || die 'running diagnostic owner differs'
    fi
    # Deliberately never write native-verified, retirement, or cold-reset
    # completion. Those require the separate physical and artifact gates.
    observation_seal "$out" >"$out/observation.sha256"
    printf 'observed-%s\n' "$phase" >"$out/status"
    printf 'COLD BOOT %s OBSERVATION: %s\n' "$phase" "$out"
)
measurement_pins() (
    local pins=$1 running=$2 id stock release module knote modhash mnote confighash payload pin_values
    pin_values=$(read_pins "$pins") || die 'invalid diagnostic pins'
    read -r release module knote modhash mnote confighash payload <<<"$pin_values"
    [[ $(cat "$running/status") == observed-running ]] || die 'completed diagnostic running observation required'
    receipt_sealed observation_seal "$running" observation.sha256 ||
        die 'diagnostic observation seal mismatch'
    if ! cmp -s "$pins/pins.txt" "$running/pins.txt" || ! cmp -s "$pins/pins.sha256" "$running/pins.sha256"; then
        die 'diagnostic artifact differs from running observation'
    fi
    observation_policy "$running/observation.txt" || die 'running diagnostic admission policy missing'
    hash_value "$(cat "$running/start-evidence.sha256")" || die 'original one-shot start evidence missing'
    id=$(field "$running/observation.txt" boot_id)
    stock=$(field "$running/observation.txt" stock_boot_id)
    boot_value "$id" && boot_value "$stock" && [[ $id != "$stock" ]] || die 'invalid original diagnostic boot'
    [[ $(field "$running/observation.txt" phase) == running &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$running/observation.txt") == 1 ]] ||
        die 'incomplete diagnostic running observation'
    observation_artifact "$running/observation.txt" "$pins/pins.txt" running ||
        die 'diagnostic observation does not bind actual artifact'
    printf '%s\n' "$stock $id $release $knote $module $modhash $mnote $confighash $payload"
)
# Restoration reuses the exact stock identity comparison. The operator's
# external evidence is preserved, not inferred from a changed boot ID.
# Only the supervising operator may subsequently clear the hardware hold.
restore_inputs() {
    local stock=$1 diagnostic=$2 hold=$3 diagnostic_boot=none
    [[ $(cat "$stock/status") == stock-snapshot ]] || die 'original stock snapshot required'
    boot_value "$(field "$stock/stock.txt" boot_id)" || die 'invalid original stock boot'
    grep '^stock_' "$stock/stock.txt" | cmp -s - "$stock/stock-identity.txt" ||
        die 'stock identity does not match original observation'
    if [[ $diagnostic != none ]]; then
        [[ $(cat "$diagnostic/status") == observed-unexposed || $(cat "$diagnostic/status") == observed-running ]] ||
            die 'original diagnostic observation required'
        receipt_sealed observation_seal "$diagnostic" observation.sha256 ||
            die 'original diagnostic observation seal mismatch'
        [[ $(digest "$stock/stock.txt") == "$(cat "$diagnostic/stock.sha256")" ]] ||
            die 'original stock baseline differs'
        [[ $hold == "$(cat "$diagnostic/hold.json")" ]] || die 'recovery hold changed'
        diagnostic_boot=$(field "$diagnostic/observation.txt" boot_id)
        boot_value "$diagnostic_boot" || die 'invalid original diagnostic boot'
    fi
    printf '%s\n' "$diagnostic_boot"
}
restore_result() {
    local stock=$1 diagnostic_boot=$2 out=$3 id
    [[ $(cat "$out/stock/status") == stock-restored ]] || die 'exact stock restoration required'
    id=$(field "$out/stock/stock.txt" boot_id)
    boot_value "$id" && [[ $id != "$(field "$stock/stock.txt" boot_id)" && $id != "$diagnostic_boot" ]] ||
        die 'restored stock boot did not change'
    cmp -s "$stock/stock-identity.txt" "$out/stock/stock-identity.txt" ||
        die 'restored stock identity differs'
    grep '^stock_' "$out/stock/stock.txt" | cmp -s - "$out/stock/stock-identity.txt" ||
        die 'restored stock identity does not match observation'
    [[ -f "$out/power-evidence" && ! -L "$out/power-evidence" && -s "$out/power-evidence" ]] ||
        die 'external restoration power evidence missing'
}
restore_seal() (
    cd "$1"
    sha256sum original-stock.sha256 diagnostic.sha256 diagnostic-boot.txt lease.txt hold.json \
        harness-revision power-evidence stock/status stock/stock.txt stock/stock-identity.txt stock/stock.stderr
)
restored() (
    [[ $# == 7 ]] || usage
    local campaign=$1 worker=$2 lease=$3 stock=$4 diagnostic=$5 evidence=$6 out=$7 hold diagnostic_boot
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    diagnostic_boot=$(restore_inputs "$stock" "$diagnostic" "$hold") || die 'invalid restoration baseline'
    [[ -f $evidence && ! -L $evidence && -s $evidence ]] || die 'external restoration power evidence file required'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$lease" "$out/lease.txt"
    cp -- "$evidence" "$out/power-evidence"
    printf '%s\n' "$hold" >"$out/hold.json"
    digest "$stock/stock.txt" >"$out/original-stock.sha256"
    printf '%s\n' "$diagnostic_boot" >"$out/diagnostic-boot.txt"
    if [[ $diagnostic == none ]]; then
        printf 'none\n' >"$out/diagnostic.sha256"
    else
        digest "$diagnostic/observation.sha256" >"$out/diagnostic.sha256"
    fi
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    "$here/wave7-smoke.sh" verify-restored "$campaign" "$worker" "$lease" "$stock" "$out/stock"
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    restore_result "$stock" "$diagnostic_boot" "$out" || die 'restoration receipt incomplete'
    restore_seal "$out" >"$out/restoration.sha256"
    printf 'diagnostic-restored\n' >"$out/status"
    printf 'COLD BOOT RESTORATION OBSERVATION: %s (hold remains active)\n' "$out"
)
self_test() (
    local tmp cfg sys proc dev ipq qcn node x role
    tmp=$(mktemp -d "$1/wave7-coldboot-test.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    reject() { if ( "$@" ) >"$tmp/rejected" 2>&1; then die "accepted invalid observation: $*"; fi; }
    mkdir -p "$tmp/hardware-leases/lease.fixture"
    local lease="$tmp/hardware-leases/lease.fixture/lease.txt" holds="$tmp/hardware-leases/holds.json"
    printf 'owner=fixture\nissue=404\ncampaign=/fixture\ndevices=Wave7\nexpiry=%s\n' \
        "$(date -u -d '+5 minutes' +%FT%TZ)" >"$lease"
    printf '[]\n' >"$holds"
    reject hold_check "$lease"
    printf '[{"device":"Wave7","campaign":"/other","issue":"404"}]\n' >"$holds"
    reject hold_check "$lease"
    printf '[{"device":"Wave7","campaign":"/fixture","issue":"404"}]\n' >"$holds"
    hold_check "$lease" >/dev/null
    printf '[{"device":"Wave7","campaign":"/fixture","issue":"404","cleared_at":"now"}]\n' >"$holds"
    reject hold_check "$lease"
    cfg="$tmp/config"
    cat >"$cfg" <<'CONFIG'
CONFIG_MODULES=y
# CONFIG_MODULE_UNLOAD is not set
# CONFIG_KEXEC is not set
# CONFIG_WATCHDOG is not set
# CONFIG_MAGIC_SYSRQ is not set
CONFIG_IKCONFIG=y
CONFIG_IKCONFIG_PROC=y
CONFIG_PANIC_TIMEOUT=0
CONFIG
    config_check "$cfg"
    for x in MODULE_UNLOAD KEXEC_CORE KEXEC_FILE CRASH_DUMP OF_DYNAMIC OF_OVERLAY WATCHDOG QCOM_WDT MAGIC_SYSRQ DEBUG_FS; do
        printf 'CONFIG_%s=y\n' "$x" >>"$cfg"
        reject config_check "$cfg"
        sed -i '$d' "$cfg"
    done
    sed -i 's/CONFIG_PANIC_TIMEOUT=0/CONFIG_PANIC_TIMEOUT=1/' "$cfg"
    reject config_check "$cfg"
    sed -i 's/CONFIG_PANIC_TIMEOUT=1/CONFIG_PANIC_TIMEOUT=0/' "$cfg"
    sed -i '/CONFIG_IKCONFIG_PROC=y/d' "$cfg"
    reject config_check "$cfg"
    printf 'CONFIG_IKCONFIG_PROC=y\n' >>"$cfg"
    mkdir -p "$tmp/pins/notes"
    cp "$cfg" "$tmp/pins/config"
    printf 'kernel note fixture\n' >"$tmp/pins/kernel.note"
    printf 'module note fixture\n' >"$tmp/pins/module.note"
    printf 'payload fixture\n' >"$tmp/pins/payload.sha256"
    printf 'input fixture\n' >"$tmp/pins/inputs.sha256"
    printf 'kernel note report\n' >"$tmp/pins/notes/kernel-notes.txt"
    printf 'module note report\n' >"$tmp/pins/notes/module-notes.txt"
    cat >"$tmp/pins/layout.txt" <<LAYOUT
fit_sha256=$(digest "$tmp/pins/inputs.sha256")
flat_sha256=$(digest "$tmp/pins/kernel.note")
WAVE7 FIT LAYOUT PASS (not image admission)
LAYOUT
    cat >"$tmp/pins/pins.txt" <<PINS
mode=diagnostic-ram
release=6.18.64
module=wireless_ath12k_coldboot_native
kernel_note_sha256=$(digest "$tmp/pins/kernel.note")
module_sha256=$(digest "$tmp/pins/module.note")
module_note_sha256=$(digest "$tmp/pins/module.note")
config_sha256=$(digest "$tmp/pins/config")
payload_sha256=$(digest "$tmp/pins/payload.sha256")
boot_image_sha256=$(digest "$tmp/pins/inputs.sha256")
flat_kernel_sha256=$(digest "$tmp/pins/kernel.note")
openwrt_revision=1111111111111111111111111111111111111111
wireless_revision=2222222222222222222222222222222222222222
PINS
    printf 'observation-pins\n' >"$tmp/pins/status"
    pin_seal "$tmp/pins" >"$tmp/pins/pins.sha256"
    read_pins "$tmp/pins" >/dev/null
    cp "$tmp/pins/layout.txt" "$tmp/layout.good"
    sed -i "s/^fit_sha256=.*/fit_sha256=$(digest "$tmp/pins/config")/" "$tmp/pins/layout.txt"
    pin_seal "$tmp/pins" >"$tmp/pins/pins.sha256"
    reject read_pins "$tmp/pins"
    cp "$tmp/layout.good" "$tmp/pins/layout.txt"
    pin_seal "$tmp/pins" >"$tmp/pins/pins.sha256"
    read_pins "$tmp/pins" >/dev/null
    mkdir "$tmp/running"
    cp "$tmp/pins/pins.txt" "$tmp/pins/pins.sha256" "$tmp/running/"
    for x in stock.sha256 lease.txt hold.json harness-revision observation.stderr; do printf 'fixture\n' >"$tmp/running/$x"; done
    printf '%s\n' "$(digest "$tmp/pins/pins.sha256")" >"$tmp/running/start-evidence.sha256"
    cat >"$tmp/running/observation.txt" <<OBS
boot_id=11111111-2222-3333-4444-555555555555
stock_boot_id=66666666-7777-8888-9999-aaaaaaaaaaaa
phase=running
sysfs_policy=observed-read-only
dt_policy=observed-coldboot
linux_reboot_policy=observed-disabled
kernel_note_sha256=$(field "$tmp/pins/pins.txt" kernel_note_sha256)
module_sha256=$(field "$tmp/pins/pins.txt" module_sha256)
loaded_module_note_sha256=$(field "$tmp/pins/pins.txt" module_note_sha256)
config_sha256=$(field "$tmp/pins/pins.txt" config_sha256)
payload_sha256=$(field "$tmp/pins/pins.txt" payload_sha256)
COLD_BOOT_OBSERVATION_PASS
OBS
    observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
    printf 'observed-running\n' >"$tmp/running/status"
    measurement_pins "$tmp/pins" "$tmp/running" >/dev/null
    # Exercise the supervised start transaction's host receipts without
    # touching hardware. The synthetic witness and transport are fixtures.
    local fixture_hold fixture_boot
    printf '[{"device":"Wave7","campaign":"/fixture","issue":"404"}]\n' >"$holds"
    fixture_hold=$(hold_check "$lease")
    fixture_boot=$(field "$tmp/running/observation.txt" boot_id)
    mkdir "$tmp/stock"
    printf 'boot_id=%s\n' "$(field "$tmp/running/observation.txt" stock_boot_id)" >"$tmp/stock/stock.txt"
    printf 'stock-snapshot\n' >"$tmp/stock/status"
    cp -a "$tmp/running" "$tmp/unexposed-receipt"
    sed -i 's/^phase=running$/phase=unexposed/; /^loaded_module_note_sha256=/d' "$tmp/unexposed-receipt/observation.txt"
    printf 'observed-unexposed\n' >"$tmp/unexposed-receipt/status"
    printf 'none\n' >"$tmp/unexposed-receipt/start-evidence.sha256"
    digest "$tmp/stock/stock.txt" >"$tmp/unexposed-receipt/stock.sha256"
    printf '%s\n' "$fixture_hold" >"$tmp/unexposed-receipt/hold.json"
    cp "$lease" "$tmp/unexposed-receipt/lease.txt"
    observation_seal "$tmp/unexposed-receipt" >"$tmp/unexposed-receipt/observation.sha256"
    [[ $(verify_unexposed "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/unexposed-receipt") == "$fixture_boot" ]] ||
        die 'fixture unexposed receipt rejected'
    reject verify_unexposed "$tmp/pins" "$tmp/stock" changed-hold "$tmp/unexposed-receipt"

    cat >"$tmp/failing-campaign" <<'FIXTURE'
#!/bin/sh
[ "$1" = hardware-run ] || exit 99
cat >/dev/null
printf 'fixture transport failed\n' >&2
exit 9
FIXTURE
    chmod +x "$tmp/failing-campaign"
    reject start "$tmp/failing-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/missing-witness" 30 "$tmp/not-started"
    [[ ! -e "$tmp/not-started" ]] || die 'missing witness attempted exposure'
    printf 'fixture external power evidence (not physical)\n' >"$tmp/witness"
    reject start "$tmp/failing-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/witness" 30 "$tmp/failed-start"
    [[ $(cat "$tmp/failed-start/status") == incomplete && $(cat "$tmp/failed-start/start.rc") == 9 &&
       $(hold_check "$lease") == "$fixture_hold" ]] || die 'failed start did not retain incomplete evidence and hold'
    receipt_sealed start_seal "$tmp/failed-start" start.sha256 || die 'failed receipt was not sealed'
    cmp -s "$tmp/witness" "$tmp/failed-start/power-evidence" || die 'external evidence lost'
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/failed-start"

    [[ $(cat "$tmp/failed-start/diagnostic/status") == incomplete &&
       $(cat "$tmp/failed-start/diagnostic/diagnostic.rc") == 9 ]] ||
        die 'transport failure did not preserve independent capture'
    receipt_sealed diagnostic_seal "$tmp/failed-start/diagnostic" diagnostic.sha256 ||
        die 'incomplete diagnostic not sealed'
    cat >"$tmp/diagnostic-campaign" <<'FIXTURE'
#!/bin/sh
[ "$1" = hardware-run ] && [ "$4" = timeout ] || exit 99
cat >/dev/null
case "$*" in *coldboot-diagnose*)
    printf 'diagnostic_boot_id=11111111-2222-3333-4444-555555555555\n'
    printf 'attempt=present\nCOLD_BOOT_DIAGNOSTIC_CAPTURE_PASS\n'
    ;;
*) exit 99 ;;
esac
FIXTURE
    chmod +x "$tmp/diagnostic-campaign"
    diagnose "$tmp/diagnostic-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" 30 "$tmp/diagnostic"
    [[ $(cat "$tmp/diagnostic/status") == diagnostic-captured ]] ||
        die 'same-boot diagnostic not retained'
    receipt_sealed diagnostic_seal "$tmp/diagnostic" diagnostic.sha256
    printf 'modified\n' >>"$tmp/diagnostic/diagnostic.stdout"
    reject receipt_sealed diagnostic_seal "$tmp/diagnostic" diagnostic.sha256
    reject diagnose "$tmp/diagnostic-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" 0 "$tmp/invalid-budget"

    sed 's/11111111-2222-3333-4444-555555555555/66666666-7777-8888-9999-aaaaaaaaaaaa/' "$tmp/diagnostic-campaign" >"$tmp/wrong-boot-campaign"
    chmod +x "$tmp/wrong-boot-campaign"
    reject diagnose "$tmp/wrong-boot-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" 30 "$tmp/wrong-boot"
    [[ $(cat "$tmp/wrong-boot/status") == incomplete ]] || die 'foreign boot admitted'
    receipt_sealed diagnostic_seal "$tmp/wrong-boot" diagnostic.sha256
    # A timeout is not a successful start, even if the remote insertion
    # continues and a later same-boot read-only capture is available.
    sed 's/\*) exit 99/\*) printf "fixture observation expired\\n" >\&2; exit 124/' "$tmp/diagnostic-campaign" >"$tmp/timeout-campaign"
    chmod +x "$tmp/timeout-campaign"
    reject start "$tmp/timeout-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/witness" 30 "$tmp/timeout-start"
    [[ $(cat "$tmp/timeout-start/start.rc") == 124 &&
       $(cat "$tmp/timeout-start/status") == incomplete &&
       $(cat "$tmp/timeout-start/diagnostic/status") == diagnostic-captured &&
       $(hold_check "$lease") == "$fixture_hold" ]] ||
        die 'observation expiry did not retain the hold and capture'
    receipt_sealed start_seal "$tmp/timeout-start" start.sha256
    receipt_sealed diagnostic_seal "$tmp/timeout-start/diagnostic" diagnostic.sha256
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/timeout-start"

    cp -a "$tmp/failed-start" "$tmp/start-fixture"
    cp "$tmp/unexposed-receipt/observation.txt" "$tmp/start-fixture/start.stdout"
    printf 'ABOUT_TO_MODPROBE wireless_ath12k_coldboot_native\nstart_boot_id=%s\nCOLD_BOOT_START_PASS\n' "$fixture_boot" >>"$tmp/start-fixture/start.stdout"
    printf '0\n' >"$tmp/start-fixture/start.rc"
    printf 'started-diagnostic\n' >"$tmp/start-fixture/status"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    [[ $(verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture") == "$fixture_boot" ]] ||
        die 'valid start fixture rejected'
    reject verify_started "$tmp/pins" "$tmp/stock" changed-hold "$tmp/start-fixture"

    cp "$tmp/start-fixture/start.stdout" "$tmp/start.good"
    for x in start_boot_id module_sha256; do
        sed "s/^$x=.*/$x=wrong/" "$tmp/start.good" >"$tmp/start-fixture/start.stdout"
        start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
        reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    done
    cp "$tmp/start.good" "$tmp/start-fixture/start.stdout"
    printf '9\n' >"$tmp/start-fixture/start.rc"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    printf '0\n' >"$tmp/start-fixture/start.rc"
    : >"$tmp/start-fixture/power-evidence"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    cp "$tmp/witness" "$tmp/start-fixture/power-evidence"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    printf 'tampered\n' >>"$tmp/start-fixture/power-evidence"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    cp "$tmp/witness" "$tmp/start-fixture/power-evidence"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    digest "$tmp/start-fixture/start.sha256" >"$tmp/running/start-evidence.sha256"
    observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
    measurement_pins "$tmp/pins" "$tmp/running" >/dev/null
    printf 'none\n' >"$tmp/running/start-evidence.sha256"
    observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
    reject measurement_pins "$tmp/pins" "$tmp/running"
    digest "$tmp/start-fixture/start.sha256" >"$tmp/running/start-evidence.sha256"
    observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
    # Restoration must retain the original hold and independent witness,
    # and compare the actual stock identity, not merely a changed boot ID.
    printf 'stock_kernel_slot_sha256=fixture\n' >>"$tmp/stock/stock.txt"
    grep '^stock_' "$tmp/stock/stock.txt" >"$tmp/stock/stock-identity.txt"
    digest "$tmp/stock/stock.txt" >"$tmp/unexposed-receipt/stock.sha256"
    observation_seal "$tmp/unexposed-receipt" >"$tmp/unexposed-receipt/observation.sha256"
    [[ $(restore_inputs "$tmp/stock" "$tmp/unexposed-receipt" "$fixture_hold") == "$fixture_boot" ]] ||
        die 'valid restoration baseline rejected'
    reject restore_inputs "$tmp/stock" "$tmp/unexposed-receipt" changed-hold
    [[ $(restore_inputs "$tmp/stock" none "$fixture_hold") == none ]] ||
        die 'unknown diagnostic boot recovery rejected'
    reject restored "$tmp/failing-campaign" fixture "$lease" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/missing-witness" "$tmp/no-restoration"
    [[ ! -e "$tmp/no-restoration" ]] || die 'restoration without witness started'
    mkdir -p "$tmp/restored-fixture/stock"
    local recovery="$tmp/restored-fixture"
    cp "$tmp/stock/stock-identity.txt" "$recovery/stock/"
    printf 'stock-restored\n' >"$recovery/stock/status"
    cp "$tmp/witness" "$recovery/power-evidence"
    cp "$tmp/stock/stock.txt" "$recovery/stock/stock.txt"
    reject restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    sed -i "s/^boot_id=.*/boot_id=$fixture_boot/" "$recovery/stock/stock.txt"
    reject restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    sed -i 's/^boot_id=.*/boot_id=33333333-4444-5555-6666-777777777777/' "$recovery/stock/stock.txt"
    restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    printf 'stock_extra=modified\n' >>"$recovery/stock/stock.txt"
    reject restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    sed -i '$d' "$recovery/stock/stock.txt"
    : >"$recovery/power-evidence"
    reject restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    cp "$tmp/witness" "$recovery/power-evidence"
    printf 'foreign\n' >"$recovery/stock/stock-identity.txt"
    reject restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    cp "$tmp/stock/stock-identity.txt" "$recovery/stock/"
    restore_result "$tmp/stock" "$fixture_boot" "$recovery"
    for x in original-stock.sha256 diagnostic.sha256 diagnostic-boot.txt lease.txt hold.json harness-revision stock/stock.stderr; do
        printf 'fixture\n' >"$recovery/$x"
    done
    restore_seal "$recovery" >"$recovery/restoration.sha256"
    receipt_sealed restore_seal "$recovery" restoration.sha256 || die 'restoration seal rejected'
    printf 'changed\n' >>"$recovery/power-evidence"
    reject receipt_sealed restore_seal "$recovery" restoration.sha256
    cp "$tmp/running/observation.txt" "$tmp/observation.good"
    for x in sysfs_policy dt_policy linux_reboot_policy; do
        sed "/^$x=/d" "$tmp/observation.good" >"$tmp/running/observation.txt"
        observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
        reject measurement_pins "$tmp/pins" "$tmp/running"
    done
    cp "$tmp/observation.good" "$tmp/running/observation.txt"
    observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
    printf 'native-verified\n' >"$tmp/running/status"
    reject measurement_pins "$tmp/pins" "$tmp/running"
    printf 'observed-running\n' >"$tmp/running/status"
    sed -i 's/^phase=running$/phase=unexposed/' "$tmp/running/observation.txt"
    observation_seal "$tmp/running" >"$tmp/running/observation.sha256"
    reject measurement_pins "$tmp/pins" "$tmp/running"

    printf 'tampered\n' >>"$tmp/pins/payload.sha256"
    reject read_pins "$tmp/pins"
    # Re-sealing an inconsistent payload does not repair the pinned digest.
    pin_seal "$tmp/pins" >"$tmp/pins/pins.sha256"
    reject read_pins "$tmp/pins"

    printf '%s\n' 'console=ttyMSM0 root=/dev/ram0 rdinit=/init panic=0 wave7.coldboot=1 clk_ignore_unused ubi.no_autoattach=1' >"$tmp/cmdline"
    cp "$tmp/cmdline" "$tmp/original-cmdline"
    bash "$remote" coldboot-cmdline-test "$tmp/cmdline"
    for x in root=/dev/ubiblock0_2 panic=1 wave7.coldboot=0 wave7.autoprobe=1 clk_ignore_unused=0; do
        printf '%s %s\n' "$(cat "$tmp/original-cmdline")" "$x" >"$tmp/cmdline"
        reject bash "$remote" coldboot-cmdline-test "$tmp/cmdline"
    done
    sed 's/ubi.no_autoattach=1//' "$tmp/original-cmdline" >"$tmp/cmdline"
    reject bash "$remote" coldboot-cmdline-test "$tmp/cmdline"

    sys="$tmp/sys"; proc="$tmp/proc"; dev="$tmp/dev"
    mkdir -p "$sys/bus/platform/devices" "$sys/class/remoteproc" "$sys/class/ieee80211" "$sys/module" "$sys/class/watchdog" "$sys/kernel" "$proc/sys/kernel" "$dev"
    printf '0\n' >"$proc/sys/kernel/panic"
    printf '0\n' >"$proc/sys/kernel/sysrq"
    bash "$remote" coldboot-policy-test "$sys" "$proc" "$dev" >/dev/null
    printf '1\n' >"$proc/sys/kernel/panic"
    reject bash "$remote" coldboot-policy-test "$sys" "$proc" "$dev"
    printf '0\n' >"$proc/sys/kernel/panic"
    touch "$dev/watchdog0"
    reject bash "$remote" coldboot-policy-test "$sys" "$proc" "$dev"
    rm "$dev/watchdog0"
    printf '1\n' >"$sys/kernel/kexec_loaded"
    reject bash "$remote" coldboot-policy-test "$sys" "$proc" "$dev"
    printf '0\n' >"$sys/kernel/kexec_loaded"

    mkdir -p "$tmp/dt/chosen"
    reject bash "$remote" coldboot-dt-test "$tmp/dt"
    touch "$tmp/dt/chosen/wireless-redox,coldboot-diagnostic"
    bash "$remote" coldboot-dt-test "$tmp/dt"
    printf 'not-a-boolean' >"$tmp/dt/chosen/wireless-redox,coldboot-diagnostic"
    reject bash "$remote" coldboot-dt-test "$tmp/dt"

    cat >"$tmp/mountinfo" <<'MOUNTS'
10 1 0:4 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
11 1 0:4 /devices /alias ro,nosuid shared:2 - sysfs sysfs ro
12 10 0:5 / /sys/fs/cgroup rw - cgroup2 cgroup rw
MOUNTS
    bash "$remote" coldboot-mount-test "$tmp/mountinfo"
    cp "$tmp/mountinfo" "$tmp/mountinfo.good"
    for x in '13 1 0:4 /devices /other rw - sysfs sysfs ro' \
        '13 1 0:4 /devices /other ro - sysfs sysfs rw' \
        '13 1 0:6 / /elsewhere ro - tracefs tracefs ro' \
        '13 1 0:4 /devices /sys ro - sysfs sysfs ro' \
        '13 1 0:6 / /elsewhere ro - debugfs debugfs rw' \
        '13 1 0:6 / /sys ro - tmpfs tmpfs ro'; do
        cp "$tmp/mountinfo.good" "$tmp/mountinfo"
        printf '%s\n' "$x" >>"$tmp/mountinfo"
        reject bash "$remote" coldboot-mount-test "$tmp/mountinfo"
    done
    sed 's@/sys ro,@/sys rw,@' "$tmp/mountinfo.good" >"$tmp/mountinfo"
    reject bash "$remote" coldboot-mount-test "$tmp/mountinfo"
    sed '\@ /sys @d' "$tmp/mountinfo.good" >"$tmp/mountinfo"
    reject bash "$remote" coldboot-mount-test "$tmp/mountinfo"

    ipq="$sys/bus/platform/devices/ipq"; qcn="$sys/bus/platform/devices/qcn"
    mkdir -p "$ipq/of_node" "$qcn/of_node"
    printf 'qcom,ipq5332-wifi\0' >"$ipq/of_node/compatible"
    printf 'qcom,qcn6432-wifi\0' >"$qcn/of_node/compatible"
    mkdir -p "$sys/dt/q6/pd1" "$sys/dt/q6/pd2"
    for x in 0 1 2; do
        mkdir -p "$sys/class/remoteproc/remoteproc$x/device"
        case "$x" in
            0) node="$sys/dt/q6"; role=qcom,ipq5332-q6-mpd ;;
            1) node="$sys/dt/q6/pd1"; role=qcom,ipq5332-wcss-ahb-mpd ;;
            2) node="$sys/dt/q6/pd2"; role=qcom,ipq5332-wcss-pcie-mpd ;;
        esac
        printf '%s\0' "$role" >"$node/compatible"
        ln -s "$node" "$sys/class/remoteproc/remoteproc$x/device/of_node"
        printf 'rproc%s\n' "$x" >"$sys/class/remoteproc/remoteproc$x/name"
        printf 'q6-fw%s\n' "$x" >"$sys/class/remoteproc/remoteproc$x/firmware"
        printf 'offline\n' >"$sys/class/remoteproc/remoteproc$x/state"
    done
    inventory() { bash "$remote" coldboot-inventory-test "$sys" "$1" wireless_ath12k_coldboot_native; }
    inventory unexposed >"$tmp/unexposed"
    mkdir "$sys/module/wireless_ath12k_coldboot_native"
    reject inventory unexposed
    mkdir -p "$sys/bus/platform/drivers/wireless_ath12k_coldboot_native"
    ln -s "$sys/module/wireless_ath12k_coldboot_native" "$sys/bus/platform/drivers/wireless_ath12k_coldboot_native/module"
    for x in "$ipq" "$qcn"; do
        ln -s "$sys/bus/platform/drivers/wireless_ath12k_coldboot_native" "$x/driver"
    done
    for x in "$sys/class/remoteproc/"*; do printf 'running\n' >"$x/state"; done
    mkdir "$sys/class/ieee80211/phy0" "$sys/class/ieee80211/phy1"
    ln -s "$ipq" "$sys/class/ieee80211/phy0/device"
    ln -s "$qcn" "$sys/class/ieee80211/phy1/device"
    inventory running >"$tmp/running-inventory"
    touch "$ipq/driver/unbind"
    reject inventory running
    rm "$ipq/driver/unbind"
    ln -sfn "$ipq" "$sys/class/ieee80211/phy1/device"
    reject inventory running
    ln -sfn "$qcn" "$sys/class/ieee80211/phy1/device"
    printf 'offline\n' >"$sys/class/remoteproc/remoteproc2/state"
    reject inventory running
    printf 'running\n' >"$sys/class/remoteproc/remoteproc2/state"
    mkdir "$sys/module/foreign"
    ln -sfn "$sys/module/foreign" "$qcn/driver/module"
    reject inventory running
    ln -sfn "$sys/module/wireless_ath12k_coldboot_native" "$qcn/driver/module"
    mkdir -p "$sys/dt/foreign"
    printf 'qcom,ipq5332-wcss-pcie-mpd\0' >"$sys/dt/foreign/compatible"
    ln -sfn "$sys/dt/foreign" "$sys/class/remoteproc/remoteproc2/device/of_node"
    reject inventory running
    echo 'WAVE7 COLD BOOT OBSERVATION SELF-TEST PASS'
)
case "${1:-}" in
    stock)
        [[ $# == 5 ]] || usage
        lease_check "$3" "$4"
        exec "$here/wave7-smoke.sh" stock-snapshot "$2" "$3" "$4" "$5"
        ;;
    restored) shift; restored "$@" ;;
    prepare) shift; prepare "$@" ;;
    observe) shift; observe "$@" ;;
    start) shift; start "$@" ;;
    diagnose) shift; diagnose "$@" ;;
    hold-check)
        [[ $# == 2 ]] || usage
        hold_check "$2"
        ;;
    measurement-pins)
        [[ $# == 3 ]] || usage
        measurement_pins "$2" "$3"
        ;;
    self-test)
        [[ $# -le 2 ]] || usage
        self_test "${2:-${TMPDIR:-/tmp}}"
        ;;
    *) usage ;;
esac
