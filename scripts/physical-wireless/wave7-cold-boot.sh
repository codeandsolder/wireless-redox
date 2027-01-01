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
wave7-cold-boot.sh nand-stage CAMPAIGN WORKER LEASE PINS_RECEIPT FIT FLASH_ERASE NEW_RECEIPT [DIAGNOSTIC_BOOTS]
wave7-cold-boot.sh nand-arm CAMPAIGN WORKER LEASE STAGE_RECEIPT NEW_RECEIPT [RESTORATION_RECEIPT]
wave7-cold-boot.sh nand-arm-verify CAMPAIGN WORKER LEASE STAGE_RECEIPT INTERRUPTED_ARM_RECEIPT NEW_RECEIPT [RESTORATION_RECEIPT]
wave7-cold-boot.sh nand-cleanup CAMPAIGN WORKER LEASE STAGE_RECEIPT RESTORATION_RECEIPT NEW_RECEIPT
wave7-cold-boot.sh nand-batch-state CAMPAIGN WORKER LEASE PINS_RECEIPT STAGE_RECEIPT UNEXPOSED_RECEIPT COMPLETED_BOOTS NEW_RECEIPT
wave7-cold-boot.sh prepare [--ap PACKAGE_EVIDENCE] FIT VERIFIED_RAM_ROOT LINKED_ELF FLAT_KERNEL CONFIG RELEASE OPENWRT_REV WIRELESS_REV NEW_RECEIPT
wave7-cold-boot.sh observe unexposed|running CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT PREVIOUS_RECEIPT_OR_none NEW_RECEIPT
wave7-cold-boot.sh start CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT UNEXPOSED_RECEIPT EXTERNAL_POWER_EVIDENCE OBSERVATION_SECONDS NEW_RECEIPT
wave7-cold-boot.sh development-start CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT UNEXPOSED_RECEIPT EXTERNAL_POWER_EVIDENCE OBSERVATION_SECONDS NEW_RECEIPT DEVELOPMENT_MODULE_RECEIPT
wave7-cold-boot.sh development-pins PINS_RECEIPT DEVELOPMENT_MODULE_RECEIPT
wave7-cold-boot.sh diagnose CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT UNEXPOSED_RECEIPT OBSERVATION_SECONDS NEW_RECEIPT
wave7-cold-boot.sh restored CAMPAIGN WORKER LEASE STOCK_RECEIPT DIAGNOSTIC_RECEIPT_OR_none EXTERNAL_POWER_EVIDENCE NEW_RECEIPT
wave7-cold-boot.sh ap-preflight CAMPAIGN WORKER LEASE PINS_RECEIPT RUNNING_RECEIPT PHY FREQ_MHZ COUNTRY NEW_RECEIPT
wave7-cold-boot.sh ap-configure CAMPAIGN WORKER LEASE PINS_RECEIPT RUNNING_RECEIPT PREFLIGHT_RECEIPT HT20_OR_HE20 CREDENTIALS_JSON NEW_RECEIPT
wave7-cold-boot.sh measurement-pins PINS_RECEIPT RUNNING_RECEIPT
wave7-cold-boot.sh ap-configured-identity PINS RUNNING PREFLIGHT CONFIGURED
wave7-cold-boot.sh ap-identity-key REPORT
wave7-cold-boot.sh measurement-chain PINS STOCK UNEXPOSED START RUNNING DIAGNOSE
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
read-only same-boot evidence independently of the start receipt. NAND
operations require an existing issue-owned hold and the exact previously
qualified unused acerdata partition. Stage and arm are separate; neither
reboots. Cleanup requires the exact cold stock restoration.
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
    if [[ $(field "$lease" owner) != "$worker" ]] ||
        ! wave7_coldboot_issue "$(field "$lease" issue)"; then
        die 'cold-boot observations require a Wave7 cold-boot lease'
    fi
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
    jq -ceS --arg campaign "$(field "$lease" campaign)" --arg issue "$(field "$lease" issue)" '
        [.[]|select(.cleared_at==null and .device=="Wave7" and
            .campaign==$campaign and .issue==$issue)] |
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
# Archived measurements are self-contained regular files. Check paths from
# the known seal generator, never from the receipt's untrusted manifest.
archived_receipt() {
    local generator=$1 root=$2 filename=$3 expected_status=$4 actual line path
    [[ -d $root && ! -L $root && -f $root/status && ! -L $root/status &&
       $(cat "$root/status") == "$expected_status" &&
       -f $root/$filename && ! -L $root/$filename ]] || return 1
    actual=$("$generator" "$root") || return 1
    [[ -n $actual && $actual == "$(cat "$root/$filename")" ]] || return 1
    while IFS= read -r line; do
        [[ ${line:64:2} == '  ' ]] || return 1
        path=${line:66}
        [[ -f $root/$path && ! -L $root/$path ]] || return 1
    done <<<"$actual"
}
pin_seal() (
    cd "$1" || return 1
    sha256sum pins.txt config kernel.note module.note payload.sha256 inputs.sha256 layout.txt \
        notes/kernel-notes.txt notes/module-notes.txt || return 1
    if [[ -e ap-package.sha256 || -L ap-package.sha256 ]]; then
        [[ -f ap-package.sha256 && ! -L ap-package.sha256 ]] || return 1
        sha256sum ap-package.sha256
    fi
)
# A coldboot module may select exactly one board envelope. A diagnostic
# image without AP support must have neither the binary nor the ELF field.
module_rf_pin() {
    local root=$1 ko=$2 file hash
    file="$root/lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin"
    if [[ -e $file || -L $file ]]; then
        bash "$remote" coldboot-ap-record-kind "$file" >/dev/null || return 1
        hash=$(digest "$file") || return 1
        hash_value "$hash" || return 1
        modinfo -F wave7_rf_sha256 "$ko" | cmp -s - <(printf '%s\n' "$hash") || return 1
        printf 'wave7_rf_sha256=%s\n' "$hash"
    else
        modinfo -F wave7_rf_sha256 "$ko" | cmp -s - /dev/null
    fi
}
rf_pins() {
    local root=$1 receipt="$1/payload.sha256" pin
    local binary=lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin
    local selector=etc/wave7/native-radio-firmware-ap.sha256 helper=lib/functions/wave7-native-ap.sh
    if grep -Fq 'wave7_rf_sha256=' "$root/pins.txt"; then
        [[ -s $root/ap-package.sha256 && ! -L $root/ap-package.sha256 ]] || return 1
        [[ $(field "$root/pins.txt" ap_package_sha256) == "$(digest "$root/ap-package.sha256")" ]] || return 1
        pin=$(field "$root/pins.txt" wave7_rf_sha256) || return 1
        hash_value "$pin" || return 1
        awk -v file="$binary" -v hash="$pin" -v selector="$selector" -v helper="$helper" '
            NF == 2 && length($1)==64 && $1 ~ /^[0-9a-f]+$/ {
                if ($2==file) { blobs++; if ($1!=hash) bad=1 }
                if ($2==selector) sel++
                if ($2==helper) hooks++
            }
            END { exit (bad || blobs!=1 || sel!=1 || hooks!=1) }
        ' "$receipt"
    else
        [[ ! -e $root/ap-package.sha256 && ! -L $root/ap-package.sha256 ]] || return 1
        ! grep -Fq 'ap_package_sha256=' "$root/pins.txt" || return 1
        awk -v file="$binary" -v selector="$selector" -v helper="$helper" '
            index($0,file) || index($0,selector) || index($0,helper) { exit 1 }
        ' "$receipt"
    fi
}
read_pins() {
    local root=$1 pins="$1/pins.txt" cfg="$1/config" value
    local release module knote modhash mnote confighash payload
    [[ $(cat "$root/status") == observation-pins ]] || die 'observation pins not sealed'
    receipt_sealed pin_seal "$root" pins.sha256 || die 'observation pin seal mismatch'
    [[ $(field "$pins" mode) == diagnostic-ram ]] || die 'not a diagnostic RAM artifact'
    [[ $(rg -Fxc coldboot-userspace-manifest-v1 "$root/payload.sha256") == 1 ]] ||
        die 'static userspace payload missing; extract fresh pins from the exact verified RAM root'
    rf_pins "$root" || die 'inconsistent AP profile in sealed radio payload'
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
    if [[ ${1:-} == --ap ]]; then
        [[ $# == 11 ]] || usage
        # shellcheck source=../wave7-coldboot-ap-receipt.sh
        source "$here/../wave7-coldboot-ap-receipt.sh"
    fi
    local evidence='' scratch
    if [[ ${1:-} == --ap ]]; then
        evidence=$(realpath -e "$2")
        shift 2
    fi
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
    module_rf_pin "$root" "$ko" >>"$out/pins.txt" || die 'RF profile and actual module pin differ'
    if grep -Fq 'wave7_rf_sha256=' "$out/pins.txt"; then
        [[ -n $evidence ]] || die 'AP observation requires --ap with original package evidence'
        scratch=$(mktemp -d "$out/check.XXXXXXXX")
        trap 'rm -rf -- "$scratch"' EXIT
        wave7_ap_receipt_check "$evidence" "$root" "$release" "$owrt" "$source" \
            "$out/ap-package.sha256" "$scratch" "$fit" "$elf" "$flat" "$cfg" "$ko" ||
            die 'AP image, linked root or package evidence mismatch'
        printf 'ap_package_sha256=%s\n' "$(digest "$out/ap-package.sha256")" >>"$out/pins.txt"
    else
        [[ -z $evidence ]] || die 'expected original AP module and RF binary'
    fi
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
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision start-evidence.sha256 observation.txt observation.stderr || return 1
    if [[ -e development-pins.txt || -L development-pins.txt ]]; then
        sha256sum development-pins.txt
    fi
    if [[ -e previous-observation.sha256 || -L previous-observation.sha256 ]]; then
        sha256sum previous-observation.sha256 previous-boot.txt
    fi
)
observation_policy() {
    [[ $(rg -Fxc 'sysfs_policy=observed-read-only' "$1") == 1 &&
       $(rg -Fxc 'dt_policy=observed-coldboot' "$1") == 1 &&
       $(rg -Fxc 'linux_reboot_policy=observed-disabled' "$1") == 1 ]]
}
observation_artifact() {
    local obs=$1 pins=$2 phase=$3 dev=${4:-} key expected actual
    for key in kernel_note_sha256 module_sha256 config_sha256 payload_sha256; do
        expected=$(field "$pins" "$key") || return 1
        actual=$(field "$obs" "$key") || return 1
        [[ $expected == "$actual" ]] || return 1
    done
    if [[ $phase == running ]]; then
        expected=$(field "$pins" module_note_sha256) || return 1
        if [[ -n $dev ]]; then
            coldboot_development_identity "$dev" "$pins" || return 1
            expected=$(field "$dev" module_note_sha256) || return 1
            [[ $(field "$obs" loaded_development_sha256) == "$(field "$dev" module_sha256)" ]] || return 1
        elif rg -q '^loaded_development_sha256=' "$obs"; then
            return 1
        fi
        actual=$(field "$obs" loaded_module_note_sha256) || return 1
        [[ $expected == "$actual" ]] || return 1
    elif [[ -n $dev ]]; then
        return 1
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
    if [[ -e $previous/previous-boot.txt || -e $previous/previous-observation.sha256 ]]; then
        if ! boot_value "$(cat "$previous/previous-boot.txt")" ||
           [[ $id == "$(cat "$previous/previous-boot.txt")" ]] ||
           ! hash_value "$(cat "$previous/previous-observation.sha256")"; then
            die 'invalid consecutive boot binding'
        fi
    fi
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
diagnostic_result() {
    local receipt=$1 prior=$2
    observation_budget "$(cat "$receipt/observation-seconds")" || return 1
    [[ $(cat "$receipt/diagnostic.rc") == 0 &&
       $(field "$receipt/diagnostic.stdout" diagnostic_boot_id) == "$prior" &&
       $(rg -Fxc "COLD_BOOT_IRQ_SNAPSHOT_PASS diagnostic $prior" "$receipt/diagnostic.stdout") == 1 &&
       $(rg -Fxc COLD_BOOT_DIAGNOSTIC_CAPTURE_PASS "$receipt/diagnostic.stdout") == 1 ]]
}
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
    diagnostic_result "$out" "$prior" || die 'diagnostic capture incomplete; retain hold'
    printf 'diagnostic-captured\n' >"$out/status"
    printf 'COLD BOOT READ-ONLY DIAGNOSTIC: %s\n' "$out"
)
# Bind the disposable replacement to the retained image's actual ABI
# admission. The module builder is the authority for Kbuild/modpost,
# stack and closure qualification; never infer that from a .ko alone.
manifest_input() {
    awk -v suffix="/$2" '
        NF==2 && substr($2,length($2)-length(suffix)+1)==suffix {n++; hash=$1}
        END {if(n!=1) exit 1; print hash}' "$1"
}
development_ap_inputs() {
    local pins=$1 admission=$2 rf expected file line
    for file in ap-package.sha256 ap-inputs.sha256 wave7-rf.sha256 live-config.txt; do
        [[ -s $admission/$file && -f $admission/$file && ! -L $admission/$file ]] || return 1
    done
    cmp -s "$pins/ap-package.sha256" "$admission/ap-package.sha256" || return 1
    rf=$(field "$pins/pins.txt" wave7_rf_sha256) || return 1
    printf '%s\n' "$rf" | cmp -s - "$admission/wave7-rf.sha256" || return 1
    for file in abi-inputs.sha256 wave7-rf.sha256 ap-inputs.sha256; do
        expected=${file#ap-}
        [[ $(rg -Fxc "$(digest "$admission/$file")  $expected" "$admission/ap-package.sha256") == 1 ]] || return 1
    done
    [[ $(manifest_input "$admission/admitted-inputs.sha256" wireless_ath12k_coldboot_native.ko) == "$(field "$pins/pins.txt" module_sha256)" &&
       $(manifest_input "$admission/admitted-inputs.sha256" vmlinux-initramfs.config) == "$(field "$pins/pins.txt" config_sha256)" &&
       $(manifest_input "$admission/admitted-inputs.sha256" wave7-rf-v1.bin) == "$rf" ]] || return 1
    while IFS= read -r line; do
        [[ $(rg -Fxc -- "$line" "$admission/ap-inputs.sha256") == 1 ]] || return 1
    done < "$admission/admitted-inputs.sha256"
    printf 'live_umac_recovery=0\nlive_umac_test=0\n' | cmp -s - "$admission/live-config.txt"
}
development_pins() (
    local pins=$1 admission=$2 profile module source hash note bytes expected record name
    local -a ap_files=()
    read_pins "$pins" >/dev/null || die 'invalid retained image pins'
    [[ -d $admission && ! -L $admission ]] || die 'development admission directory required'
    for name in status module-profile.txt module-source.txt module-config.txt openwrt-revision \
        original-module.sha256 admitted-inputs.sha256 abi-inputs.sha256 admission-receipt.sha256 \
        module-closure.json stack.log module.sha256 module.elf modinfo.txt build.log module.note; do
        [[ -s $admission/$name && -f $admission/$name && ! -L $admission/$name ]] || die "missing qualified input: $name"
    done
    [[ $(cat "$admission/status") == development-module ]] || die 'development module qualification incomplete'
    profile=$(cat "$admission/module-profile.txt")
    case "$profile" in
        coldboot) module=wireless_ath12k_coldboot_native; expected=$'cold_boot=1\npowered_diagnostic=0\npowered_idle_trial=0' ;;
        coldboot-ap)
            module=wireless_ath12k_coldboot_native
            expected=$'cold_boot=1\npowered_diagnostic=0\npowered_idle_trial=0\nwave7_ap=1'
            ap_files=(ap-package.sha256 ap-inputs.sha256 wave7-rf.sha256 live-config.txt)
            development_ap_inputs "$pins" "$admission" || die 'development AP admission differs from the original AP image'
            ;;
        powered-reo) module=wireless_ath12k_powered_diagnostic; expected=$'cold_boot=1\npowered_diagnostic=1\npowered_idle_trial=0' ;;
        powered-idle) module=wireless_ath12k_powered_diagnostic; expected=$'cold_boot=1\npowered_diagnostic=1\npowered_idle_trial=1' ;;
        *) die 'unknown development profile' ;;
    esac
    if [[ $profile != coldboot-ap ]] && rg -q '^wave7_rf_sha256=' "$pins/pins.txt"; then
        die 'a board-pinned AP image requires the coldboot-ap profile for replacement'
    fi
    [[ $(cat "$admission/module-config.txt") == "$expected" ]] || die 'actual development configuration differs'
    source=$(cat "$admission/module-source.txt")
    [[ $source =~ ^[0-9a-f]{40}$ && $(cat "$admission/openwrt-revision") == "$(field "$pins/pins.txt" openwrt_revision)" ]] ||
        die 'development source or retained OpenWrt revision differs'
    [[ $(manifest_input "$admission/original-module.sha256" wireless_ath12k_coldboot_native.ko) == "$(field "$pins/pins.txt" module_sha256)" &&
       $(manifest_input "$admission/admitted-inputs.sha256" vmlinux-initramfs) == "$(field "$pins/pins.txt" flat_kernel_sha256)" ]] ||
        die 'development admission does not identify retained image'
    if [[ $profile != coldboot-ap ]]; then
        [[ $(manifest_input "$admission/abi-inputs.sha256" .config) == "$(field "$pins/pins.txt" config_sha256)" ]] ||
            die 'development ABI configuration does not identify retained image'
    fi
    [[ -f $admission/$module.ko && ! -L $admission/$module.ko ]] || die 'qualified module missing'
    receipt_sealed development_module_seal "$admission" module.sha256 || die 'development module seal differs'
    jq -e --arg old wireless_ath12k_coldboot_native --arg new "$module" \
        '.modules | has($new) and ($old == $new or (has($old) | not))' "$admission/module-closure.json" >/dev/null ||
        die 'development module closure has conflicting owners'
    hash=$(digest "$admission/$module.ko") || return 1
    note=$(digest "$admission/module.note") || return 1
    if [[ $profile == coldboot-ap ]]; then
        if ! { [[ $hash != "$(field "$pins/pins.txt" module_sha256)" &&
           $note != "$(field "$pins/pins.txt" module_note_sha256)" &&
           $(modinfo -F name "$admission/$module.ko") == "$module" &&
           -z $(modinfo -F alias "$admission/$module.ko") ]] &&
            modinfo -F wave7_rf_sha256 "$admission/$module.ko" | cmp -s - "$admission/wave7-rf.sha256" &&
            llvm-objcopy --dump-section .note.gnu.build-id=/dev/stdout "$admission/$module.ko" /dev/null |
                cmp -s - "$admission/module.note"; }; then
            die 'development AP module RF pin or linked build note differs'
        fi
    fi
    bytes=$(stat -c %s "$admission/$module.ko") || return 1
    [[ $bytes =~ ^[1-9][0-9]{0,8}$ ]] || die 'invalid replacement module size'
    record=$(cd "$admission" || return 1; sha256sum status module-profile.txt module-source.txt module-config.txt openwrt-revision \
        original-module.sha256 admitted-inputs.sha256 abi-inputs.sha256 admission-receipt.sha256 \
        module-closure.json stack.log module.sha256 module.elf modinfo.txt build.log "${ap_files[@]}" | sha256sum) || return 1
    printf 'profile=%s\nmodule=%s\nsource=%s\nmodule_sha256=%s\nmodule_note_sha256=%s\nmodule_bytes=%s\nqualification_sha256=%s\n' \
        "$profile" "$module" "$source" "$hash" "$note" "$bytes" "${record%% *}"
    if [[ $profile == coldboot-ap ]]; then
        printf 'wave7_rf_sha256=%s\nap_package_sha256=%s\n' \
            "$(field "$pins/pins.txt" wave7_rf_sha256)" "$(field "$pins/pins.txt" ap_package_sha256)"
    fi
)
development_module_seal() (
    cd "$1" || return 1
    case "$(cat module-profile.txt)" in
        coldboot|coldboot-ap) sha256sum wireless_ath12k_coldboot_native.ko module.note ;;
        powered-reo|powered-idle) sha256sum wireless_ath12k_powered_diagnostic.ko module.note ;;
        *) return 1 ;;
    esac
)
# Receive the raw module as stdin, never as shell text. No write outside the
# exact boot's tmpfs is allowed. The complete unexposed snapshot is checked
# again by the insertion program; staging is deliberately not exposure.
development_stage_program() {
    cat <<'REMOTE'
set -eu
umask 077
expected=$1
knote=$2
hash=$3
bytes=$4
root=${5%/}
fail() { printf '%s\n' "$*" >&2; exit 1; }
digest() {
    local output
    output=$(sha256sum "$1") || return 1
    printf '%s\n' "${output%% *}"
}
case "$bytes" in ''|*[!0-9]*|0*) fail 'invalid module size' ;; esac
[ "${#bytes}" -le 9 ] || fail 'module size out of range'
for value in "$knote" "$hash"; do
    case "$value" in *[!0-9a-f]*) fail 'invalid module digest' ;; esac
    [ "${#value}" -eq 64 ] || fail 'invalid digest length'
done
dir="$root/tmp/wave7-development"
target="$dir/$hash.ko"
guard() {
    [ "$(cat "$root/proc/sys/kernel/random/boot_id")" = "$expected" ] &&
        [ "$(digest "$root/sys/kernel/notes")" = "$knote" ] ||
        fail 'wrong diagnostic boot or kernel'
    [ -d "$root/tmp" ] && [ ! -L "$root/tmp" ] ||
        fail 'missing original tmp directory'
    awk '
      $5=="/tmp" {
        count++; for(i=7;i<=NF;i++) if($i=="-") { sep=i; break }
        if(!sep || $4!="/" || $(sep+1)!="tmpfs" ||
           ("," $6 ",") !~ /,rw,/ || ("," $(sep+3) ",") !~ /,rw,/) bad=1
      }
      $5=="/tmp/wave7-development" || index($5,"/tmp/wave7-development/")==1 {bad=1}
      END {exit (count!=1 || bad)}' "$root/proc/self/mountinfo" ||
        fail 'replacement destination is not the original writable tmpfs'
    [ -f "$root/tmp/wave7-native-preflight-ready" ] &&
        [ ! -L "$root/tmp/wave7-native-preflight-ready" ] &&
        [ ! -e "$root/tmp/wave7-coldboot-attempt" ] &&
        [ ! -L "$root/tmp/wave7-coldboot-attempt" ] ||
        fail 'diagnostic boot already exposed or not preflighted'
    for name in ath12k ath12k_wifi7 wireless_ath12k_native wireless_ath12k_coldboot_native wireless_ath12k_powered_diagnostic; do
        [ ! -e "$root/sys/module/$name" ] || fail 'radio owner already loaded'
    done
}
guard
if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then mkdir -m 700 -- "$dir"; fi
[ -d "$dir" ] && [ ! -L "$dir" ] || fail 'invalid replacement directory'
incoming=$(mktemp "$dir/.incoming.XXXXXXXX")
trap 'rm -f -- "$incoming"' EXIT
trap 'exit 1' HUP INT TERM
# Bound the transfer and verify both byte count and hash before publishing
# a regular filename. An interrupted or oversized stream is never used.
head -c "$((bytes + 1))" >"$incoming"
[ "$(wc -c <"$incoming")" -eq "$bytes" ] &&
    [ "$(digest "$incoming")" = "$hash" ] || fail 'replacement stream differs'
guard
if [ ! -e "$target" ] && [ ! -L "$target" ]; then
    ln -- "$incoming" "$target" || fail 'cannot publish replacement'
fi
[ -f "$target" ] && [ ! -L "$target" ] &&
    [ "$(wc -c <"$target")" -eq "$bytes" ] &&
    [ "$(digest "$target")" = "$hash" ] || fail 'existing replacement differs'
guard
printf 'staged_boot=%s\nstaged_sha256=%s\nstaged_bytes=%s\nDEVELOPMENT_STAGE_PASS\n' "$expected" "$hash" "$bytes"
REMOTE
}
# Both the NAND and RAM binary transports pass an exact program as a shell
# argument, leaving stdin available for raw data. Tokens are literal.
wave_binary_program() {
    local campaign=$1 worker=$2 lease=$3 seconds=$4 program=$5 quoted
    shift 5
    local -a timeout_args=()
    if [[ -n $seconds ]]; then
        observation_budget "$seconds"
        timeout_args=(timeout --foreground --kill-after=5s "${seconds}s")
    fi
    safe_args "$@"
    quoted=${program//\'/\'\\\'\'}
    "$campaign" hardware-run "$worker" "$lease" "${timeout_args[@]}" \
        ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt "sh -c '$quoted' sh $* /"
}
development_stage_seal() (
    cd "$1" || return 1
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision \
        unexposed.sha256 power-evidence observation-seconds development-pins.txt \
        stage.rc stage.stdout stage.stderr
)
development_stage_result() {
    local out=$1 boot=$2 dev="$1/development-pins.txt"
    receipt_sealed development_stage_seal "$out" stage.sha256 ||
        die 'replacement transfer seal mismatch'
    [[ $(cat "$out/stage.rc") == 0 &&
       $(field "$out/stage.stdout" staged_boot) == "$boot" &&
       $(field "$out/stage.stdout" staged_sha256) == "$(field "$dev" module_sha256)" &&
       $(field "$out/stage.stdout" staged_bytes) == "$(field "$dev" module_bytes)" &&
       $(rg -Fxc DEVELOPMENT_STAGE_PASS "$out/stage.stdout") == 1 ]] ||
        die 'replacement transfer not admitted'
}
start_seal() (
    cd "$1" || return 1
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision \
        unexposed.sha256 power-evidence observation-seconds start.rc start.stdout start.stderr || return 1
    if [[ -e development-pins.txt || -L development-pins.txt ]]; then
        sha256sum development-pins.txt stage.sha256 stage.rc stage.stdout stage.stderr
    fi
)
start_terminal() {
    local out=$1 stock_boot=$2 attempt_marker=$3 completion_marker=$4 boot_key=$5 id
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
       $(rg -Fxc COLD_BOOT_LIVE_LOG_READY "$out/start.stdout") == 1 &&
       $(rg -Fxc "$attempt_marker" "$out/start.stdout") == 1 &&
       $(rg -Fxc "$completion_marker" "$out/start.stdout") == 1 ]] ||
        die 'one-shot start evidence incomplete'
    id=$(field "$out/start.stdout" "$boot_key")
    boot_value "$id" && [[ $id != "$stock_boot" && $id == "$(field "$out/start.stdout" boot_id)" ]] ||
        die 'one-shot boot identity changed'
    # Counter snapshots must bracket the one actual insertion. Require
    # unique exact boot-bound completion records, not a later snapshot.
    awk -v attempt_marker="$attempt_marker" -v completion_marker="$completion_marker" -v id="$id" '
        $0=="COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start " id {pre=NR; npre++}
        $0=="COLD_BOOT_LIVE_LOG_READY" {ready=NR}
        $0==attempt_marker {attempt=NR}
        $0=="COLD_BOOT_IRQ_SNAPSHOT_PASS post-start " id {post=NR; npost++}
        $0==completion_marker {done=NR}
        END {exit !(npre==1 && npost==1 && pre<ready && ready<attempt && attempt<post && post<done)}' "$out/start.stdout" ||
        die 'IRQ snapshots and live log did not bracket the one-shot insertion'
    printf '%s\n' "$id"
}
start_result() {
    local out=$1 stock_boot=$2
    [[ ! -e $out/development-pins.txt && ! -L $out/development-pins.txt ]] || die 'development receipt is not original discovery'
    start_terminal "$out" "$stock_boot" "ABOUT_TO_MODPROBE $(field "$out/pins.txt" module)" COLD_BOOT_START_PASS start_boot_id
}
development_result() {
    local out=$1 stock_boot=$2 dev="$1/development-pins.txt" profile module hash note terminal boot
    [[ -f $dev && ! -L $dev ]] || die 'development pins missing'
    profile=$(field "$dev" profile)
    module=$(field "$dev" module)
    hash=$(field "$dev" module_sha256)
    note=$(field "$dev" module_note_sha256)
    hash_value "$hash" && hash_value "$note" && hash_value "$(field "$dev" qualification_sha256)" &&
        [[ $(field "$dev" source) =~ ^[0-9a-f]{40}$ && $(field "$dev" module_bytes) =~ ^[1-9][0-9]{0,8}$ ]] || die 'invalid replacement identity'
    case "$profile:$module" in
        coldboot:wireless_ath12k_coldboot_native) terminal=COLD_BOOT_DEVELOPMENT_START_PASS ;;
        coldboot-ap:wireless_ath12k_coldboot_native)
            coldboot_development_identity "$dev" "$out/pins.txt" &&
                [[ $(field "$out/start.stdout" development_wave7_rf_sha256) == "$(field "$dev" wave7_rf_sha256)" ]] ||
                die 'replacement AP profile differs'
            terminal=COLD_BOOT_AP_DEVELOPMENT_START_PASS
            ;;
        powered-reo:wireless_ath12k_powered_diagnostic|powered-idle:wireless_ath12k_powered_diagnostic) terminal=POWERED_DIAGNOSTIC_COMPLETED ;;
        *) die 'wrong development profile or module' ;;
    esac
    [[ $(field "$out/start.stdout" development_profile) == "$profile" &&
       $(field "$out/start.stdout" development_module) == "$module" &&
       $(field "$out/start.stdout" development_module_sha256) == "$hash" &&
       $(field "$out/start.stdout" development_loaded_note) == "$note" ]] || die 'replacement identity differs'
    boot=$(start_terminal "$out" "$stock_boot" "ABOUT_TO_INSMOD /tmp/wave7-development/$hash.ko" "$terminal" development_boot) || return 1
    development_stage_result "$out" "$boot" || return 1
    printf '%s\n' "$boot"
}
# Native discovery accepts only the matching non-powered profile.
coldboot_development_identity() {
    local dev=$1 pins=$2
    [[ -f $dev && ! -L $dev &&
       $(field "$dev" module) == wireless_ath12k_coldboot_native &&
       $(field "$dev" source) =~ ^[0-9a-f]{40}$ &&
       $(field "$dev" module_bytes) =~ ^[1-9][0-9]{0,8}$ ]] &&
        hash_value "$(field "$dev" module_sha256)" &&
        hash_value "$(field "$dev" module_note_sha256)" &&
        hash_value "$(field "$dev" qualification_sha256)" || return 1
    case "$(field "$dev" profile)" in
        coldboot) ! rg -q '^wave7_rf_sha256=' "$pins" ;;
        coldboot-ap)
            local rf package
            rf=$(field "$pins" wave7_rf_sha256) && package=$(field "$pins" ap_package_sha256) || return 1
            hash_value "$rf" && hash_value "$package" &&
                [[ $(field "$dev" wave7_rf_sha256) == "$rf" &&
                   $(field "$dev" ap_package_sha256) == "$package" &&
                   $(field "$dev" module_sha256) != "$(field "$pins" module_sha256)" &&
                   $(field "$dev" module_note_sha256) != "$(field "$pins" module_note_sha256)" ]]
            ;;
        *) return 1 ;;
    esac
}
verify_started() {
    local pins=$1 stock=$2 hold=$3 previous=$4 stock_boot
    receipt_sealed start_seal "$previous" start.sha256 ||
        die 'one-shot start seal mismatch'
    bound_inputs "$pins" "$stock" "$hold" "$previous"
    stock_boot=$(field "$stock/stock.txt" boot_id) || return 1
    case "$(cat "$previous/status")" in
        started-diagnostic) start_result "$previous" "$stock_boot" ;;
        started-development-diagnostic)
            coldboot_development_identity "$previous/development-pins.txt" "$pins/pins.txt" ||
                die 'no matching development profile for native discovery'
            development_result "$previous" "$stock_boot"
            ;;
        *) die 'successful one-shot receipt required' ;;
    esac
}
start() (
    [[ $# == 9 || $# == 10 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 stock=$5 previous=$6 evidence=$7 seconds=$8 out=$9
    local release module knote modhash mnote confighash payload pin_values hold stock_boot prior rc=0
    local development=${10:-} dev_pins result=start_result status=started-diagnostic stage_rc=0 staged_module staged_hash staged_bytes
    local -a command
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
    if [[ -n $development ]]; then
        dev_pins=$(development_pins "$pins" "$development") || die 'invalid development module admission'
    fi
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
    command=(coldboot-start "$stock_boot" "$prior" "$release" "$knote" "$module" "$modhash" "$mnote" "$confighash" "$payload")
    if [[ -n $development ]]; then
        printf '%s\n' "$dev_pins" >"$out/development-pins.txt"
        command[0]=coldboot-development-start
        command+=("$(field "$out/development-pins.txt" profile)" "$(field "$out/development-pins.txt" module_sha256)" "$(field "$out/development-pins.txt" module_note_sha256)")
        if [[ $(field "$out/development-pins.txt" profile) == coldboot-ap ]]; then
            command+=("$(field "$out/development-pins.txt" wave7_rf_sha256)")
        fi
        result=development_result
        status='started-development-diagnostic'
        staged_module=$(field "$out/development-pins.txt" module)
        staged_hash=$(field "$out/development-pins.txt" module_sha256)
        staged_bytes=$(field "$out/development-pins.txt" module_bytes)
        # Seal the transfer independently of a subsequent lease expiry or
        # interrupted insertion, with explicit not-attempted start state.
        printf 'not-attempted\n' >"$out/start.rc"
        : >"$out/start.stdout"
        : >"$out/start.stderr"
        : >"$out/stage.stdout"
        : >"$out/stage.stderr"
        wave_binary_program "$campaign" "$worker" "$lease" "$seconds" "$(development_stage_program)" \
            "$prior" "$knote" "$staged_hash" "$staged_bytes" \
            >"$out/stage.stdout" 2>"$out/stage.stderr" <"$development/$staged_module.ko" || stage_rc=$?
        printf '%s\n' "$stage_rc" >"$out/stage.rc"
        development_stage_seal "$out" >"$out/stage.sha256"
        if ! (development_stage_result "$out" "$prior"); then
            start_seal "$out" >"$out/start.sha256"
            die 'replacement staging failed; no insertion attempted'
        fi
        if ! (lease_check "$worker" "$lease"; [[ $(hold_check "$lease") == "$hold" ]]); then
            start_seal "$out" >"$out/start.sha256"
            die 'lease or recovery hold changed after staging; no insertion attempted'
        fi
    fi
    safe_args "${command[@]}"
    printf 'in-progress\n' >"$out/start.rc"
    "$campaign" hardware-run "$worker" "$lease" timeout --foreground --kill-after=5s "${seconds}s" \
        ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- ${command[*]}" \
        <"$remote" >"$out/start.stdout" 2>"$out/start.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/start.rc"
    start_seal "$out" >"$out/start.sha256"
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    if [[ $("$result" "$out" "$stock_boot") != "$prior" ]]; then
        # Independently capture a same-boot failure, even after SSH timed
        # out. This is diagnostic evidence, not proof of retirement.
        "$here/wave7-cold-boot.sh" diagnose "$campaign" "$worker" "$lease" "$pins" "$stock" "$previous" "$seconds" "$out/diagnostic" ||
            printf 'Read-only diagnostic incomplete; original hold retained\n' >&2
        die 'one-shot start incomplete; retain hold until cold restoration'
    fi
    printf '%s\n' "$status" >"$out/status"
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
    local start_evidence=none dev='' remote_expected=none
    local -a replacement=() command
    if [[ $phase == running ]]; then
        prior=$(verify_started "$pins" "$stock" "$hold" "$previous") || die 'invalid one-shot start receipt'
        remote_expected=$prior
        start_evidence=$(digest "$previous/start.sha256")
        if [[ -e $previous/development-pins.txt ]]; then
            dev="$previous/development-pins.txt"
            replacement=("$(field "$dev" module_sha256)" "$(field "$dev" module_note_sha256)")
        fi
    else
        if [[ $previous != none ]]; then
            prior=$(verify_unexposed "$pins" "$stock" "$hold" "$previous") || die 'invalid previous cold boot observation'
        fi
    fi
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$pins/pins.txt" "$pins/pins.sha256" "$out/"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    digest "$stock/stock.txt" >"$out/stock.sha256"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    printf '%s\n' "$start_evidence" >"$out/start-evidence.sha256"
    if [[ $phase == unexposed && $prior != none ]]; then
        digest "$previous/observation.sha256" >"$out/previous-observation.sha256"
        printf '%s\n' "$prior" >"$out/previous-boot.txt"
    fi
    if [[ -n $dev ]]; then
        cp "$dev" "$out/development-pins.txt"
        dev="$out/development-pins.txt"
    fi
    command=(coldboot-observe "$phase" "$stock_boot" "$remote_expected" "$release" "$knote" "$module" "$modhash" "$mnote" "$confighash" "$payload" "${replacement[@]}")
    safe_args "${command[@]}"
    "$campaign" hardware-run "$worker" "$lease" ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- ${command[*]}" \
        <"$remote" >"$out/observation.txt" 2>"$out/observation.stderr"
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    observation_policy "$out/observation.txt" || die 'incomplete diagnostic admission policy'
    actual=$(field "$out/observation.txt" boot_id)
    boot_value "$actual" && [[ $actual != "$stock_boot" ]] || die 'wrong observed boot'
    [[ $(field "$out/observation.txt" phase) == "$phase" &&
       $(field "$out/observation.txt" stock_boot_id) == "$stock_boot" &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$out/observation.txt") == 1 ]] || die 'incomplete diagnostic observation'
    observation_artifact "$out/observation.txt" "$pins/pins.txt" "$phase" "$dev" ||
        die 'diagnostic observation artifact differs'
    if [[ $phase == unexposed && $prior != none ]]; then
        [[ $actual != "$prior" && $(verify_unexposed "$pins" "$stock" "$hold" "$previous") == "$prior" &&
           $(digest "$previous/observation.sha256") == "$(cat "$out/previous-observation.sha256")" ]] ||
            die 'diagnostic boot did not advance or previous receipt changed'
    fi
    if [[ $phase == running ]]; then
        [[ $actual == "$prior" && $(verify_started "$pins" "$stock" "$hold" "$previous") == "$prior" &&
           $(digest "$previous/start.sha256") == "$start_evidence" ]] || die 'running diagnostic owner or start receipt differs'
        if [[ -n $dev ]]; then
            cmp -s "$dev" "$previous/development-pins.txt" || die 'replacement pins changed during observation'
        fi
    fi
    # Deliberately never write native-verified, retirement, or cold-reset
    # completion. Those require the separate physical and artifact gates.
    observation_seal "$out" >"$out/observation.sha256"
    printf 'observed-%s\n' "$phase" >"$out/status"
    printf 'COLD BOOT %s OBSERVATION: %s\n' "$phase" "$out"
)
measurement_pins() (
    local pins=$1 running=$2 id stock release module knote modhash mnote confighash payload pin_values dev=
    local -a replacement=()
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
    if [[ -e $running/development-pins.txt || -L $running/development-pins.txt ]]; then
        dev="$running/development-pins.txt"
        coldboot_development_identity "$dev" "$pins/pins.txt" || die 'invalid running replacement'
        replacement=("$(field "$dev" module_sha256)" "$(field "$dev" module_note_sha256)")
    fi
    observation_artifact "$running/observation.txt" "$pins/pins.txt" running "$dev" ||
        die 'diagnostic observation does not bind actual artifact'
    local -a args=("$stock" "$id" "$release" "$knote" "$module" "$modhash" "$mnote" "$confighash" "$payload" "${replacement[@]}")
    printf '%s\n' "${args[*]}"
)
# Match the sealed physical radio to the selected single-link band.
ap_rf_selection() {
    local parent=$1 ipq=$2 qcn=$3 freq=$4 country=$5 mode=$6
    [[ -n $ipq && -n $qcn && $ipq != "$qcn" ]] || return 1
    case "$freq" in
        5180) [[ $parent == "$qcn" && $country == PL && $mode == HE20 ]] ;;
        24[0-9][0-9])
            [[ $parent == "$ipq" && ( $mode == HT20 || $mode == HE20 ) ]] &&
                ((freq >= 2412 && freq <= 2472 && (freq - 2407) % 5 == 0))
            ;;
        *) return 1 ;;
    esac
}

# Read-only readiness observation, separate from RF configuration or
# encrypted traffic acceptance. The original boot is still held.
ap_preflight() (
    [[ $# == 9 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 running=$5 phy=$6 freq=$7 country=$8 out=$9
    local hold values stock_boot boot mode=HT20
    local -a args
    if ! { [[ $country =~ ^[A-Z]{2}$ ]] && uint "$freq" && token "$phy"; }; then
        die 'explicit wiphy, center frequency and country required'
    fi
    [[ $freq != 5180 ]] || mode=HE20
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    [[ $hold == "$(cat "$running/hold.json")" ]] || die 'running observation recovery hold changed'
    values=$(measurement_pins "$pins" "$running") || die 'invalid running observation'
    read -r -a args <<<"$values"
    stock_boot=${args[0]}
    boot=${args[1]}
    if ! { boot_value "$stock_boot" && boot_value "$boot"; }; then
        die 'invalid boot identity'
    fi
    args=(coldboot-ap-preflight "${args[@]}" "$phy" "$freq" "$country")
    safe_args "${args[@]}"
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    cp "$running/observation.sha256" "$out/running.sha256"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    "$campaign" hardware-run "$worker" "$lease" ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- ${args[*]}" <"$remote" >"$out/preflight.txt" 2>"$out/preflight.stderr"
    lease_check "$worker" "$lease"
    if ! { [[ $(hold_check "$lease") == "$hold" &&
       $(measurement_pins "$pins" "$running") == "$values" &&
       $(field "$out/preflight.txt" ap_preflight_boot) == "$boot" &&
       $(field "$out/preflight.txt" wiphy_name) == "$phy" &&
       $(field "$out/preflight.txt" frequency_mhz) == "$freq" &&
       $(field "$out/preflight.txt" width_mhz) == 20 &&
       $(field "$out/preflight.txt" country) == "$country" &&
       $(rg -Fxc COLD_BOOT_AP_PREFLIGHT_PASS "$out/preflight.txt") == 1 ]] &&
        cmp -s "$running/observation.sha256" "$out/running.sha256" &&
        ap_rf_selection "$(field "$out/preflight.txt" physical_parent)" \
            "$(field "$running/observation.txt" ipq5332)" "$(field "$running/observation.txt" qcn6432)" \
            "$freq" "$country" "$mode"; }; then
        die 'AP preflight identity or admission changed'
    fi
    ap_preflight_seal "$out" >"$out/preflight.sha256"
    printf 'observed-ap-preflight\n' >"$out/status"
    printf 'COLD BOOT AP PREFLIGHT: %s\n' "$out"
)

ap_preflight_seal() (
    cd "$1"
    sha256sum lease.txt hold.json running.sha256 harness-revision preflight.txt preflight.stderr
)

# Bind the single mutation to the exact sealed running/preflight receipts.
# Only the already-qualified diagnostic netifd owner may be used.
ap_configure() (
    [[ $# == 9 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 running=$5 preflight=$6 mode=$7 credentials=$8 out=$9
    local hold values key phy freq country boot rc=0 group_rekey dev="$running/development-pins.txt" credential_json
    local -a args
    [[ $mode == HT20 || $mode == HE20 ]] || die 'explicit supported 20 MHz mode required'
    # The credentials file is never copied into the evidence directory,
    # hashed there, or passed as an argument to the remote shell.
    [[ -f $credentials && ! -L $credentials && -s $credentials && $(stat -c %s "$credentials") -le 4096 ]] ||
        die 'expected small private JSON credentials file'
    [[ $(stat -c %a "$credentials") =~ ^[46]00$ ]] ||
        die 'credentials file must be owner-only readable'
    # Render one validated ASCII JSON object on one line. The quoted
    # here-document below cannot expand shell syntax or end inside a string.
    # The target BusyBox image does not include a base64 applet.
    credential_json=$(jq -acse 'select(length==1) | .[0] |
        select(type=="object" and
               ((keys==["key","ssid"]) or
                (keys==["key","ssid","wpa_group_rekey"] and
                 (.wpa_group_rekey|type=="number" and floor==. and .>=30 and .<=86400))) and
               (.key|type=="string") and (.ssid|type=="string"))' "$credentials" 2>/dev/null) ||
        die 'invalid credential JSON'
    group_rekey=$(jq -er 'if has("wpa_group_rekey") then .wpa_group_rekey|tostring else "" end' <<<"$credential_json") ||
        die 'invalid group rekey selection'
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    [[ $hold == "$(cat "$running/hold.json")" &&
       $hold == "$(cat "$preflight/hold.json")" ]] || die 'recovery hold changed'
    if ! { [[ $(cat "$preflight/status") == observed-ap-preflight ]] &&
        receipt_sealed ap_preflight_seal "$preflight" preflight.sha256 &&
        cmp -s "$running/observation.sha256" "$preflight/running.sha256"; }; then
        die 'AP preflight receipt does not bind this running observation'
    fi
    historical_scope "$preflight" || die 'invalid AP preflight issue scope'
    values=$(measurement_pins "$pins" "$running") || die 'invalid running observation'
    read -r -a args <<<"$values"
    boot=${args[1]}
    phy=$(field "$preflight/preflight.txt" wiphy_name)
    freq=$(field "$preflight/preflight.txt" frequency_mhz)
    country=$(field "$preflight/preflight.txt" country)
    ap_rf_selection "$(field "$preflight/preflight.txt" physical_parent)" \
        "$(field "$running/observation.txt" ipq5332)" "$(field "$running/observation.txt" qcn6432)" \
        "$freq" "$country" "$mode" || die 'AP mode or physical radio does not match the preflight'
    [[ $(field "$preflight/preflight.txt" ap_preflight_boot) == "$boot" &&
       $(field "$preflight/preflight.txt" width_mhz) == 20 &&
       $(rg -Fxc COLD_BOOT_AP_PREFLIGHT_PASS "$preflight/preflight.txt") == 1 ]] ||
        die 'invalid AP preflight identity'
    key=$(bash "$remote" coldboot-ap-preflight-key "$preflight/preflight.txt") ||
        die 'incomplete AP selection'
    hash_value "$key" || die 'invalid AP selection digest'
    if [[ -f $dev && $(field "$dev" profile) == coldboot-ap ]]; then
        args+=("$(field "$dev" wave7_rf_sha256)")
    fi
    args=(coldboot-ap-configure "${args[@]}" "$phy" "$freq" "$country" "$mode" "$key")
    safe_args "${args[@]}"
    mkdir -- "$out" || die 'cannot create AP configure receipt'
    printf 'incomplete\n' >"$out/status"
    if [[ -n $group_rekey ]]; then
        printf '%s\n' "$group_rekey" >"$out/wpa_group_rekey.txt" || die 'cannot retain group rekey selection'
    fi
    cp "$lease" "$out/lease.txt" || die 'cannot retain AP receipt input'
    printf '%s\n' "$hold" >"$out/hold.json"
    cp "$running/observation.sha256" "$out/running.sha256" || die 'cannot retain AP receipt input'
    cp "$preflight/preflight.sha256" "$out/preflight.sha256" || die 'cannot retain AP receipt input'
    git -C "$here" rev-parse HEAD >"$out/harness-revision" || die 'cannot retain AP receipt input'
    sha256sum "$here/wave7-ap-config.uc" "$remote" "$here/native-proof-common.sh" >"$out/harness.sha256"
    printf '%s\n' "$key" >"$out/selection.sha256"
    # The one-shot remote command starts before any response is relied on.
    # A transport failure or timeout never authorizes another reload.
    {
        printf '%s\n' 'ap_credentials() {' "cat <<'AP_CREDENTIALS_JSON'"
        printf '%s\n' "$credential_json" AP_CREDENTIALS_JSON '}'
        printf '%s\n' 'ap_config_program() {' "cat <<'AP_CONFIG_PROGRAM'"
        cat "$here/wave7-ap-config.uc"
        printf '%s\n' AP_CONFIG_PROGRAM '}'
        cat "$here/native-proof-common.sh" "$remote"
    } | timeout --kill-after=3s 150s "$campaign" hardware-run "$worker" "$lease" ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt \
        "sh -s -- ${args[*]}" >"$out/configure.txt" 2>"$out/configure.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/remote.rc"
    # Preserve the attempt receipt even if setup failed before observation.
    ap_configure_seal "$out" >"$out/configure.sha256" || die 'cannot seal AP attempt'
    ((rc==0)) || die "AP setup incomplete; original boot retained: $out"
    lease_check "$worker" "$lease"
    if ! { [[ $(hold_check "$lease") == "$hold" &&
        $(measurement_pins "$pins" "$running") == "$values" ]] &&
        cmp -s "$running/observation.sha256" "$out/running.sha256" &&
        cmp -s "$preflight/preflight.sha256" "$out/preflight.sha256"; }; then
        die 'AP configuration observation identity changed'
    fi
    ap_config_result "$pins" "$running" "$preflight" "$out" "$mode" >/dev/null ||
        die 'AP configuration result rejected'
    printf 'observed-ap-configured\n' >"$out/status"
    printf 'COLD BOOT AP CONFIGURED (not traffic qualification): %s\n' "$out"
)
ap_configure_seal() (
    cd "$1"
    local -a files=(lease.txt hold.json)
    if [[ -e wpa_group_rekey.txt || -L wpa_group_rekey.txt ]]; then
        [[ -f wpa_group_rekey.txt && ! -L wpa_group_rekey.txt ]] || exit 1
        files+=(wpa_group_rekey.txt)
    fi
    sha256sum "${files[@]}" running.sha256 preflight.sha256 harness-revision \
        harness.sha256 selection.sha256 configure.txt configure.stderr remote.rc
)


# Canonical exact interface envelope shared by configuration and traffic.
# The additional channel fields remain in the configured receipt and
# are checked against each actual measurement sample.
ap_identity_key() (
    [[ $# == 1 ]] || usage
    local report=$1 name value
    [[ $(field "$report" ap_config_binding) == matched ]] || die 'original private configuration observation missing'
    local -a keys=(boot_id kernel_release kernel_note_sha256 module_note_sha256 payload_sha256
        mode module ipq5332 qcn6432 interface role ifindex wiphy_index wiphy_name wdev mac physical_parent wired_port ap_config_binding)
    if rg -q '^wpa_group_rekey=' "$report"; then
        keys+=(wpa_group_rekey)
    fi
    # A development replacement is part of the actual loaded identity.
    if rg -q '^loaded_development_sha256=' "$report"; then
        keys+=(loaded_development_sha256)
    fi
    for name in "${keys[@]}"; do
        value=$(field "$report" "$name") || die "missing/ambiguous AP identity: $name"
        printf '%s=%s\n' "$name" "$value"
    done
)

# Both live configuration completion and archived traffic admission use
# this one semantic comparison; a valid checksum alone is insufficient.
ap_config_result() (
    local pins=$1 running=$2 preflight=$3 configured=$4 mode=$5
    local report="$configured/configure.txt" selected="$preflight/preflight.txt"
    local values stock boot rest key channel name expected actual parent ipq qcn group_rekey
    group_rekey=
    if [[ -e $configured/wpa_group_rekey.txt || -L $configured/wpa_group_rekey.txt ]]; then
        [[ -f $configured/wpa_group_rekey.txt && ! -L $configured/wpa_group_rekey.txt ]] || die 'invalid selected group rekey file'
        [[ $(wc -l <"$configured/wpa_group_rekey.txt") == 1 ]] || die 'invalid selected group rekey file'
        group_rekey=$(cat "$configured/wpa_group_rekey.txt") || die 'missing selected group rekey'
        if [[ ! $group_rekey =~ ^[1-9][0-9]{1,4}$ ]] || (( group_rekey < 30 || group_rekey > 86400 )); then
            die 'invalid selected group rekey'
        fi
        [[ $(field "$report" wpa_group_rekey) == "$group_rekey" ]] || die 'selected group rekey differs from observation'
    elif rg -q '^wpa_group_rekey=' "$report"; then
        die 'group rekey observation lacks sealed selection'
    fi
    values=$(measurement_pins "$pins" "$running") || die 'invalid running observation'
    read -r stock boot rest <<<"$values"
    [[ -n $rest && $(field "$selected" ap_preflight_boot) == "$boot" &&
       $(field "$selected" width_mhz) == 20 &&
       $(rg -Fxc COLD_BOOT_AP_PREFLIGHT_PASS "$selected") == 1 ]] ||
        die 'invalid original AP preflight'
    key=$(bash "$remote" coldboot-ap-preflight-key "$selected") || die 'invalid original AP selection'
    hash_value "$key" && [[ $(cat "$configured/selection.sha256") == "$key" ]] ||
        die 'configured AP selection changed'
    channel=$(field "$selected" channel_observation | awk '{c=$4;gsub(/[][]/,"",c);if(c!~/^[1-9][0-9]*$/)exit 1;print c}') ||
        die 'invalid observed channel'
    [[ $mode == HT20 || $mode == HE20 ]] || die 'invalid AP mode'
    [[ $(cat "$configured/remote.rc") == 0 &&
       $(field "$report" boot_id) == "$boot" &&
       $(field "$report" kernel_note_sha256) == "$(field "$pins/pins.txt" kernel_note_sha256)" &&
       $(field "$report" module_note_sha256) == "$(field "$running/observation.txt" loaded_module_note_sha256)" &&
       $(field "$report" payload_sha256) == "$(field "$pins/pins.txt" payload_sha256)" &&
       $(field "$report" kernel_release) == "$(field "$pins/pins.txt" release)" &&
       $(field "$report" module) == "$(field "$pins/pins.txt" module)" &&
       $(field "$report" mode) == diagnostic-ram &&
       $(field "$report" channel) == "$channel" &&
       $(field "$report" width_mhz) == 20 &&
       $(field "$report" htmode) == "$mode" &&
       $(field "$report" interface) == wave7-diag-ap0 &&
       $(field "$report" role) == AP &&
       $(rg -Fxc COLD_BOOT_AP_CONFIGURE_PASS "$report") == 1 ]] ||
        die 'AP configuration observation identity changed'
    for name in wiphy_name wiphy_index physical_parent frequency_mhz country; do
        expected=$(field "$selected" "$name") || die "missing preflight $name"
        actual=$(field "$report" "$name") || die "missing configured $name"
        [[ $expected == "$actual" ]] || die "configured $name differs from preflight"
    done
    [[ $(field "$report" ifindex) =~ ^[1-9][0-9]*$ &&
       $(field "$report" wiphy_index) =~ ^(0|[1-9][0-9]*)$ &&
       $(field "$report" wdev) =~ ^0x[0-9a-f]+$ &&
       $(field "$report" mac) =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] ||
        die 'invalid configured interface identity'
    parent=$(field "$report" physical_parent)
    ipq=$(field "$report" ipq5332)
    qcn=$(field "$report" qcn6432)
    ap_rf_selection "$parent" "$ipq" "$qcn" "$(field "$report" frequency_mhz)" \
        "$(field "$report" country)" "$mode" || die 'configured AP mode or physical radio differs'
    # The running observation has the original physical group, not just
    # a path supplied by the subsequent AP configuration.
    [[ $ipq == "$(field "$running/observation.txt" ipq5332)" &&
       $qcn == "$(field "$running/observation.txt" qcn6432)" ]] ||
        die 'configured AP radio group changed'
    if [[ -e $running/development-pins.txt || -L $running/development-pins.txt ]]; then
        [[ $(field "$report" loaded_development_sha256) == "$(field "$running/development-pins.txt" module_sha256)" ]] ||
            die 'configured replacement differs'
    elif rg -q '^loaded_development_sha256=' "$report"; then
        die 'unexpected configured replacement'
    fi
    ap_identity_key "$report"
)

# Archived inputs can outlive a worker's lease; this only proves the
# original configuration transaction, not that the hardware is still up.
ap_configured_identity() (
    [[ $# == 4 ]] || usage
    local pins=$1 running=$2 preflight=$3 configured=$4 hold mode receipt
    archived_receipt observation_seal "$running" observation.sha256 observed-running ||
        die 'archived running seal mismatch'
    archived_receipt ap_preflight_seal "$preflight" preflight.sha256 observed-ap-preflight ||
        die 'archived AP preflight seal mismatch'
    archived_receipt ap_configure_seal "$configured" configure.sha256 observed-ap-configured ||
        die 'archived AP configuration seal mismatch'
    hold=$(cat "$running/hold.json")
    for receipt in "$running" "$preflight" "$configured"; do
        historical_scope "$receipt" || die 'invalid historical AP configuration scope'
        [[ $(cat "$receipt/hold.json") == "$hold" ]] || die 'AP configuration recovery hold changed'
    done
    if ! { cmp -s "$running/observation.sha256" "$preflight/running.sha256" &&
        cmp -s "$running/observation.sha256" "$configured/running.sha256" &&
        cmp -s "$preflight/preflight.sha256" "$configured/preflight.sha256"; }; then
        die 'AP configuration receipt chain differs'
    fi
    mode=$(field "$configured/configure.txt" htmode) || die 'missing configured AP mode'
    ap_config_result "$pins" "$running" "$preflight" "$configured" "$mode"
)

# Check the original issue-owned lease scope, not its present-day expiry.
# Different workers may recover a held device; only the original campaign
# and issue scope have to agree throughout the historical receipt chain.
historical_scope() {
    local receipt=$1 campaign devices revision issue
    campaign=$(field "$receipt/lease.txt" campaign) || return 1
    devices=$(field "$receipt/lease.txt" devices) || return 1
    revision=$(cat "$receipt/harness-revision")
    issue=$(field "$receipt/lease.txt" issue) || return 1
    wave7_coldboot_issue "$issue" || return 1
    [[ -n $(field "$receipt/lease.txt" owner) &&
       ,$devices, == *,Wave7,* &&
       $revision =~ ^[0-9a-f]{40}$ ]] || return 1
    jq -e --arg campaign "$campaign" --arg issue "$issue" '
        type=="object" and .device=="Wave7" and .issue==$issue and
        .campaign==$campaign and .cleared_at==null
    ' "$receipt/hold.json" >/dev/null
}

# Read-only archived chain validation. No current lease, SSH, restoration,
# module action or retirement proof is needed or implied by this command.
measurement_chain() (
    [[ $# == 6 ]] || usage
    local pins=$1 stock=$2 before=$3 start=$4 running=$5 diagnostic=$6
    local hold prior started values stock_boot boot rest before_hash receipt
    [[ -d $stock && ! -L $stock && -f $stock/status && ! -L $stock/status &&
       $(cat "$stock/status") == stock-snapshot && -f $stock/stock.txt &&
       ! -L $stock/stock.txt ]] || die 'original stock snapshot required'
    archived_receipt pin_seal "$pins" pins.sha256 observation-pins ||
        die 'archived pin seal mismatch'
    archived_receipt observation_seal "$before" observation.sha256 observed-unexposed ||
        die 'archived pre-exposure seal mismatch'
    case "$(cat "$start/status")" in
        started-diagnostic|started-development-diagnostic)
            archived_receipt start_seal "$start" start.sha256 "$(cat "$start/status")" ||
                die 'archived start seal mismatch' ;;
        *) die 'archived start incomplete' ;;
    esac
    archived_receipt observation_seal "$running" observation.sha256 observed-running ||
        die 'archived running seal mismatch'
    archived_receipt diagnostic_seal "$diagnostic" diagnostic.sha256 diagnostic-captured ||
        die 'archived diagnostic seal mismatch'
    hold=$(cat "$before/hold.json")
    for receipt in "$before" "$start" "$running" "$diagnostic"; do
        historical_scope "$receipt" || die 'invalid historical Wave7 coldboot lease scope'
    done
    values=$(measurement_pins "$pins" "$running") || die 'running diagnostic admission rejected'
    read -r stock_boot boot rest <<<"$values"
    [[ -n $rest && $stock_boot == "$(field "$stock/stock.txt" boot_id)" ]] ||
        die 'running stock identity differs'
    prior=$(verify_unexposed "$pins" "$stock" "$hold" "$before") || die 'invalid original observation'
    started=$(verify_started "$pins" "$stock" "$hold" "$start") || die 'invalid original start'
    [[ $prior == "$boot" && $started == "$boot" ]] || die 'original boot chain differs'
    if [[ -e $start/development-pins.txt || -e $running/development-pins.txt ]]; then
        cmp -s "$start/development-pins.txt" "$running/development-pins.txt" ||
            die 'running replacement differs from one-shot start'
    fi
    bound_inputs "$pins" "$stock" "$hold" "$running"
    bound_inputs "$pins" "$stock" "$hold" "$diagnostic"
    before_hash=$(digest "$before/observation.sha256")
    [[ $(cat "$start/unexposed.sha256") == "$before_hash" &&
       $(cat "$diagnostic/unexposed.sha256") == "$before_hash" &&
       $(cat "$running/start-evidence.sha256") == "$(digest "$start/start.sha256")" ]] ||
        die 'receipt chain does not bind the original pre-exposure/start observation'
    diagnostic_result "$diagnostic" "$boot" || die 'original diagnostic capture rejected'
    printf '%s\n' "$values"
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
# One physical board, exact proven partition and geometry. Keep the
# flash-writing transport here, separate from the offline bootenv planner.
# The same guard runs immediately before each physical mutation.
nand_remote_program() {
    cat <<'REMOTE'
set -eu
set -o pipefail
action=$1
expected_boot=$2
env_hash=$3
erased_hash=$4
stage_hash=$5
input_hash=$6
fit_bytes=$7
blocks=$8
tail_hash=$9
root=${10}
fail() { printf 'Wave7 NAND: %s\n' "$*" >&2; exit 1; }
file_hash() { local result; result=$(sha256sum "$1") || return 1; printf '%s\n' "${result%% *}"; }
guard() {
    [ "$(cat "$root/proc/sys/kernel/random/boot_id")" = "$expected_boot" ] || fail 'stock boot changed'
    [ "$(file_hash "$root/dev/mtd13")" = "$env_hash" ] || fail 'boot environment changed'
    [ "$(fw_printenv -n bootfail)" = 0 ] || fail 'stock bootfail not committed'
    # For arm verification, env_hash comes from an independently
    # captured and fully decoded exact trial environment, not the
    # original stock command. This action never reaches mutation.
    if [ "$action" != verify-arm ]; then
        [ "$(fw_printenv -n bootcmd)" = bootipq ] || fail 'stock boot command not restored'
    fi
    [ "$(cat "$root/sys/class/mtd/mtd26/name")" = acerdata ] &&
        [ "$(cat "$root/sys/class/mtd/mtd26/size")" = 265027584 ] &&
        [ "$(cat "$root/sys/class/mtd/mtd26/offset")" = 271843328 ] &&
        [ "$(cat "$root/sys/class/mtd/mtd26/erasesize")" = 131072 ] &&
        [ "$(cat "$root/sys/class/mtd/mtd26/writesize")" = 2048 ] || fail 'different NAND geometry'
    awk '$4 ~ /^"acerdata"$/ {n++; if($1!="mtd26:") bad=1}
        END {exit (n!=1 || bad)}' "$root/proc/mtd" || fail 'ambiguous acerdata MTD name'
    [ "$(cat "$root/sys/class/mtd/mtd26/bad_blocks")" = 0 ] &&
        [ "$(cat "$root/sys/class/mtd/mtd26/ecc_failures")" = 0 ] || fail 'unhealthy NAND'
    for f in "$root"/sys/class/ubi/ubi*/mtd_num; do
        [ -e "$f" ] || continue
        [ "$(cat "$f")" != 26 ] || fail 'acerdata attached to UBI'
    done
    awk '$0 ~ / - [^ ]+ (\/dev\/mtd(block)?26|mtd:acerdata|acerdata) / {bad=1}
        END {exit bad}' "$root/proc/self/mountinfo" || fail 'acerdata mounted'
}
observe_partition() {
    local expected=$1 actual
    actual=$(file_hash "$root/dev/mtd26ro") || fail 'complete partition read failed'
    [ "$actual" = "$expected" ] || fail 'complete partition hash differs'
    printf 'partition_sha256=%s\n' "$actual"
}
health() {
    local key value
    for key in bad_blocks ecc_failures corrected_bits; do
        value=$(cat "$root/sys/class/mtd/mtd26/$key") || return 1
        printf '%s=%s\n' "$key" "$value"
    done
    [ "$(cat "$root/sys/class/mtd/mtd26/bad_blocks")" = 0 ] &&
        [ "$(cat "$root/sys/class/mtd/mtd26/ecc_failures")" = 0 ]
}
guard
[ "$fit_bytes" -gt 0 ] && [ "$((fit_bytes % 2048))" = 0 ] &&
    [ "$((fit_bytes + 4))" -lt "$((0x48400000 - 0x44000000))" ] &&
    [ "$blocks" = "$(((fit_bytes + 131071) / 131072))" ] || fail 'invalid staging extent'
if [ "$action" = verify-arm ]; then
    printf 'operation=verify-arm\nboot_id=%s\nenvironment_sha256=%s\n' "$expected_boot" "$env_hash"
    observe_partition "$stage_hash"
    guard
    health || fail 'NAND health no longer qualifies'
    printf '%s\n' NAND_ARM_VERIFY_PASS
    exit 0
fi
case "$action" in
    stage) before=$erased_hash; after=$stage_hash ;;
    arm) before=$stage_hash; after=$stage_hash ;;
    cleanup) before=$stage_hash; after=$erased_hash ;;
    *) fail 'invalid NAND operation' ;;
esac
printf 'operation=%s\nboot_id=%s\n' "$action" "$expected_boot"
printf '%s\n' '--- pre-mutation complete partition ---'
cleanup_state=none
if [ "$action" = cleanup ]; then
    actual=$(file_hash "$root/dev/mtd26ro") || fail 'complete partition read failed'
    printf 'partition_sha256=%s\n' "$actual"
    case "$actual" in
        "$erased_hash") cleanup_state=already-erased ;;
        "$stage_hash") cleanup_state=staged ;;
        *)
            # Power loss or transport expiry during a prior bounded
            # erase may leave partially erased staging blocks. The tail
            # must be independently identical to the original erased
            # bytes; never broaden the erase range.
            actual_tail=$(dd if="$root/dev/mtd26ro" bs=131072 skip="$blocks" 2>/dev/null | sha256sum) ||
                fail 'complete staging tail read failed'
            actual_tail=${actual_tail%% *}
            [ "$actual_tail" = "$tail_hash" ] || fail 'outside staging extent changed'
            printf 'erased_tail_sha256=%s\n' "$actual_tail"
            cleanup_state=partial
            ;;
    esac
    printf 'cleanup_state=%s\n' "$cleanup_state"
else
    observe_partition "$before"
fi
guard
umask 077
file=$(mktemp "$root/tmp/wave7-404-$action.XXXXXX")
trap 'rm -f -- "$file"' EXIT
cat >"$file"
[ "$(file_hash "$file")" = "$input_hash" ] || fail 'transferred input hash differs'
guard
printf '%s\n' NAND_MUTATION_BEGIN
case "$action" in
    stage)
        [ "$(wc -c <"$file")" = "$fit_bytes" ] || fail 'transferred FIT size differs'
        mtd -n -q write "$file" acerdata >&2
        ;;
    arm)
        fw_setenv --script "$file" >&2
        # Bootcmd is now intentionally different. The host captures the
        # entire raw env and verifies the exact planned variable set.
        [ "$(cat "$root/proc/sys/kernel/random/boot_id")" = "$expected_boot" ] ||
            fail 'boot changed during environment arm'
        ;;
    cleanup)
        if [ "$cleanup_state" != already-erased ]; then
            chmod 700 "$file"
            "$file" "$root/dev/mtd26" 0 "$blocks" >&2
        fi
        ;;
esac
sync
printf '%s\n' '--- post-mutation complete partition ---'
observe_partition "$after"
if [ "$action" != arm ]; then guard; fi
health || fail 'NAND health no longer qualifies'
[ "$(cat "$root/proc/sys/kernel/random/boot_id")" = "$expected_boot" ] || fail 'boot changed during operation'
printf '%s\n' NAND_OPERATION_PASS
REMOTE
}
nand_remote() {
    local campaign=$1 worker=$2 lease=$3
    shift 3
    wave_binary_program "$campaign" "$worker" "$lease" "" "$(nand_remote_program)" "$@"
}
nand_operation_result() {
    local receipt=$1 action=$2 boot=$3 before=$4 after=$5 tail=${6:-} observed state
    local -a hashes
    [[ $(cat "$receipt/operation.rc") == 0 &&
       $(field "$receipt/operation.stdout" operation) == "$action" &&
       $(field "$receipt/operation.stdout" boot_id) == "$boot" &&
       $(rg -Fxc NAND_MUTATION_BEGIN "$receipt/operation.stdout") == 1 &&
       $(rg -Fxc NAND_OPERATION_PASS "$receipt/operation.stdout") == 1 &&
       $(field "$receipt/operation.stdout" bad_blocks) == 0 &&
       $(field "$receipt/operation.stdout" ecc_failures) == 0 &&
       $(field "$receipt/operation.stdout" corrected_bits) =~ ^[0-9]+$ ]] ||
        die 'incomplete NAND operation'
    mapfile -t hashes < <(sed -n 's/^partition_sha256=//p' "$receipt/operation.stdout")
    [[ ${#hashes[@]} == 2 && ${hashes[1]} == "$after" ]] ||
        die 'unexpected NAND post-operation identity'
    observed=${hashes[0]}
    if [[ $action == cleanup ]]; then
        state=$(field "$receipt/operation.stdout" cleanup_state) || die 'cleanup state missing'
        case "$state" in
            staged) [[ $observed == "$before" ]] || die 'staged cleanup preimage differs' ;;
            already-erased) [[ $observed == "$after" ]] || die 'erased cleanup preimage differs' ;;
            partial)
                hash_value "$observed" && [[ $observed != "$before" && $observed != "$after" &&
                    $(field "$receipt/operation.stdout" erased_tail_sha256) == "$tail" ]] ||
                    die 'partial cleanup lacks exact erased tail'
                ;;
            *) die 'unknown cleanup state' ;;
        esac
    else
        [[ $observed == "$before" ]] || die 'unexpected NAND pre-operation identity'
    fi
}
nand_admission_seal() (
    cd "$1"
    sha256sum pins.txt pins.sha256 stock/status stock/stock.txt stock/stock-identity.txt \
        original-env/capture.sha256 nand-plan/plan.sha256 nand-plan/stage.sha256         flash-erase lease.txt hold.json harness-revision
)
nand_operation_seal() (
    cd "$1"
    sha256sum operation.rc operation.stdout operation.stderr
)
nand_admission_inputs() {
    local stage=$1 hold=$2 plan="$1/nand-plan" metadata="$1/nand-plan/stage.txt" boot size blocks
    receipt_sealed nand_admission_seal "$stage" admission.sha256 || die 'NAND admission seal mismatch'
    [[ $(cat "$stage/hold.json") == "$hold" ]] || die 'recovery hold changed'
    (cd "$stage/original-env"; sha256sum -c --status capture.sha256) || die 'original environment capture changed'
    [[ $(cat "$stage/original-env/status") == captured &&
       $(cat "$stage/stock/status") == stock-snapshot ]] || die 'original stock/environment required'
    boot=$(field "$stage/stock/stock.txt" boot_id)
    boot_value "$boot" && [[ $(cat "$stage/original-env/boot-id.before") == "$boot" &&
       $(cat "$stage/original-env/boot-id.after") == "$boot" ]] || die 'original boot identity changed'
    grep '^stock_' "$stage/stock/stock.txt" | cmp -s - "$stage/stock/stock-identity.txt" ||
        die 'original stock identity mismatch'
    "$here/wave7-bootenv.sh" verify restored "$stage/original-env/appsblenv.bin" "$stage/original-env/fw_printenv.txt" "$plan" >/dev/null
    cmp -s "$stage/original-env/appsblenv.bin" "$plan/original.bin" || die 'original raw environment differs'
    (cd "$plan"; sha256sum -c --status stage.sha256) || die 'staging plan seal mismatch'
    [[ $(field "$metadata" partition) == acerdata &&
       $(field "$metadata" size) == 265027584 &&
       $(field "$metadata" offset) == 271843328 &&
       $(field "$metadata" erasesize) == 131072 &&
       $(field "$metadata" writesize) == 2048 &&
       $(field "$metadata" original_partition_sha256) == 258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6 &&
       $(field "$metadata" pins_sha256) == "$(digest "$stage/pins.sha256")" &&
       $(field "$metadata" fit_sha256) == "$(field "$stage/pins.txt" boot_image_sha256)" ]] ||
        die 'different NAND staging domain or artifact'
    size=$(field "$metadata" fit_bytes)
    blocks=$(field "$metadata" erase_blocks)
    [[ $size =~ ^[1-9][0-9]{0,8}$ && $blocks =~ ^[1-9][0-9]{0,3}$ ]] ||
        die 'invalid NAND staging extent'
    ((size % 2048 == 0 && size + 4 < 0x48400000 - 0x44000000 && blocks == (size + 131071) / 131072)) ||
        die 'invalid NAND staging extent'
    hash_value "$(field "$metadata" staged_partition_sha256)" || die 'invalid staged hash'
    hash_value "$(field "$metadata" erased_tail_sha256)" || die 'invalid tail hash'
    [[ -f "$stage/flash-erase" && ! -L "$stage/flash-erase" &&
       $(digest "$stage/flash-erase") == 3960efd691a0018558874a9bd45babc8ab6bbad47374a889a010326a4e152e28 ]] ||
        die 'qualified ARM64 flash_erase binary required'
}
nand_stage_inputs() {
    local stage=$1 hold=$2 metadata="$1/nand-plan/stage.txt" boot
    nand_admission_inputs "$stage" "$hold"
    receipt_sealed nand_operation_seal "$stage" operation.sha256 || die 'NAND stage seal mismatch'
    boot=$(field "$stage/stock/stock.txt" boot_id)
    nand_operation_result "$stage" stage "$boot" "$(field "$metadata" original_partition_sha256)" "$(field "$metadata" staged_partition_sha256)"
}
# Both interrupted mutations must retain exactly one matching preimage
# before exactly one mutation marker. Postwrite hashes do not authorize
# a mutation that lacked its original preimage.
nand_mutation_preimage() {
    awk -v expected="partition_sha256=$2" '
        $0==expected && !markers {preimages++}
        $0=="NAND_MUTATION_BEGIN" {markers++; if(preimages!=1) invalid=1}
        END {exit (markers!=1 || preimages!=1 || invalid)}' "$1"
}
# An interrupted initial stage has no complete stage seal, but the
# already-sealed admission and the original full-erased preimage must
# precede its mutation marker. Only cold-restored stock may clean that
# bounded region, and the remote cleanup verifies the entire tail.
nand_recovery_inputs() {
    local stage=$1 hold=$2 metadata="$1/nand-plan/stage.txt" boot
    case "$(cat "$stage/status")" in
        nand-staged) nand_stage_inputs "$stage" "$hold" ;;
        incomplete)
            nand_admission_inputs "$stage" "$hold"
            boot=$(field "$stage/stock/stock.txt" boot_id)
            [[ -f "$stage/operation.stdout" && ! -L "$stage/operation.stdout" &&
               $(field "$stage/operation.stdout" operation) == stage &&
               $(field "$stage/operation.stdout" boot_id) == "$boot" ]] ||
                die 'no original staging operation evidence'
            nand_mutation_preimage "$stage/operation.stdout" "$(field "$metadata" original_partition_sha256)" ||
                die 'interrupted stage lacks original erased preimage before write'
            if [[ -e "$stage/operation.sha256" ]]; then
                receipt_sealed nand_operation_seal "$stage" operation.sha256 ||
                    die 'interrupted stage seal mismatch'
            fi
            ;;
        *) die 'unknown staging receipt status' ;;
    esac
}
nand_execute() {
    local action=$1 campaign=$2 worker=$3 lease=$4 stage=$5 boot=$6 input=$7 out=$8
    local metadata="$stage/nand-plan/stage.txt" rc=0 input_hash
    input_hash=$(digest "$input") || die 'cannot checksum NAND input'
    case "$action" in
        stage) [[ $input_hash == "$(field "$metadata" fit_sha256)" ]] || die 'FIT changed before write' ;;
        arm) (cd "$stage/nand-plan"; sha256sum -c --status plan.sha256) || die 'environment plan changed before arm' ;;
        cleanup) [[ $input_hash == 3960efd691a0018558874a9bd45babc8ab6bbad47374a889a010326a4e152e28 ]] || die 'erase tool changed' ;;
        *) die 'invalid NAND operation' ;;
    esac
    nand_remote "$campaign" "$worker" "$lease" "$action" "$boot" \
        "$(digest "$stage/original-env/appsblenv.bin")" "$(field "$metadata" original_partition_sha256)" \
        "$(field "$metadata" staged_partition_sha256)" "$input_hash" \
        "$(field "$metadata" fit_bytes)" "$(field "$metadata" erase_blocks)" "$(field "$metadata" erased_tail_sha256)" \
        <"$input" >"$out/operation.stdout" 2>"$out/operation.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/operation.rc"
    nand_operation_seal "$out" >"$out/operation.sha256"
    [[ $rc == 0 ]] || die 'NAND operation incomplete; retain recovery hold'
}
nand_stage() (
    [[ $# == 7 || $# == 8 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 fit=$5 erase=$6 out=$7 count=${8:-1} hold boot
    [[ $count =~ ^[1-8]$ ]] || die 'diagnostic boot count must be 1..8'
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    read_pins "$pins" >/dev/null
    [[ -s $fit && -f $fit && ! -L $fit && $(digest "$fit") == "$(field "$pins/pins.txt" boot_image_sha256)" ]] ||
        die 'exact admitted FIT required'
    [[ -s $erase && -f $erase && ! -L $erase &&
       $(digest "$erase") == 3960efd691a0018558874a9bd45babc8ab6bbad47374a889a010326a4e152e28 ]] ||
        die 'qualified ARM64 flash_erase binary required before staging'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp -- "$erase" "$out/flash-erase"
    cp "$pins/pins.txt" "$pins/pins.sha256" "$out/"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    "$here/wave7-smoke.sh" stock-snapshot "$campaign" "$worker" "$lease" "$out/stock"
    "$here/wave7-bootenv.sh" capture "$campaign" "$worker" "$lease" "$out/original-env"
    boot=$(field "$out/stock/stock.txt" boot_id)
    boot_value "$boot" && [[ $(cat "$out/original-env/boot-id.before") == "$boot" &&
       $(cat "$out/original-env/boot-id.after") == "$boot" ]] || die 'stock boot changed'
    "$here/wave7-bootenv.sh" nand-plan "$out/original-env/appsblenv.bin" "$out/original-env/fw_printenv.txt" "$fit" "$pins" "$out/nand-plan" "$count"
    nand_admission_seal "$out" >"$out/admission.sha256"
    nand_admission_inputs "$out" "$hold"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    nand_execute stage "$campaign" "$worker" "$lease" "$out" "$boot" "$fit" "$out"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    nand_operation_result "$out" stage "$boot" "$(field "$out/nand-plan/stage.txt" original_partition_sha256)" "$(field "$out/nand-plan/stage.txt" staged_partition_sha256)"
    nand_stage_inputs "$out" "$hold"
    printf 'nand-staged\n' >"$out/status"
    printf 'WAVE7 EXACT NAND STAGE: %s (not armed)\n' "$out"
)
# Rearming an already staged FIT after an independently witnessed stock
# return reuses the original stage. The remote arm guard checks the entire
# staged partition and original raw environment before writing bootcmd.
nand_restored_boot() {
    local stock=$1 restored=$2 hold=$3
    archived_receipt restore_seal "$restored" restoration.sha256 diagnostic-restored ||
        die 'exact cold stock restoration required'
    [[ $(cat "$restored/hold.json") == "$hold" &&
       $(cat "$restored/original-stock.sha256") == "$(digest "$stock/stock.txt")" ]] ||
        die 'restoration is not from original stage'
    restore_result "$stock" "$(cat "$restored/diagnostic-boot.txt")" "$restored"
    field "$restored/stock/stock.txt" boot_id
}
nand_arm_boot() {
    local stage=$1 hold=$2 restored=${3:-}
    if [[ -z $restored ]]; then
        field "$stage/stock/stock.txt" boot_id
    else
        nand_restored_boot "$stage/stock" "$restored" "$hold"
    fi
}
nand_arm_binding() {
    if [[ -n ${1:-} ]]; then digest "$1/restoration.sha256"; else printf 'none\n'; fi
}
nand_arm() (
    [[ $# == 5 || $# == 6 ]] || usage
    local campaign=$1 worker=$2 lease=$3 stage=$4 out=$5 restored=${6:-} hold boot staged
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    [[ $(cat "$stage/status") == nand-staged ]] || die 'complete staged NAND receipt required'
    nand_stage_inputs "$stage" "$hold"
    boot=$(nand_arm_boot "$stage" "$hold" "$restored") || die 'invalid arm boot'
    staged=$(field "$stage/nand-plan/stage.txt" staged_partition_sha256)
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    digest "$stage/admission.sha256" >"$out/admission.sha256"
    digest "$stage/operation.sha256" >"$out/stage-operation.sha256"
    nand_arm_binding "$restored" >"$out/restoration.sha256"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    nand_execute arm "$campaign" "$worker" "$lease" "$stage" "$boot" "$stage/nand-plan/trial.setenv" "$out"
    nand_operation_result "$out" arm "$boot" "$staged" "$staged"
    "$here/wave7-bootenv.sh" capture "$campaign" "$worker" "$lease" "$out/armed-env"
    [[ $(cat "$out/armed-env/boot-id.before") == "$boot" && $(cat "$out/armed-env/boot-id.after") == "$boot" ]] ||
        die 'boot changed during arm'
    "$here/wave7-bootenv.sh" verify trial "$out/armed-env/appsblenv.bin" "$out/armed-env/fw_printenv.txt" "$stage/nand-plan"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    date -u -Is >"$out/armed-at"
    (cd "$out"; sha256sum admission.sha256 stage-operation.sha256 restoration.sha256 lease.txt hold.json harness-revision operation.sha256 armed-env/capture.sha256 armed-at) >"$out/arm.sha256"
    printf 'nand-armed\n' >"$out/status"
    printf 'WAVE7 EXACT NAND ARM: %s (operator cold cycle required)\n' "$out"
)
# Recovery is a fresh, read-only receipt, not a reconstruction of a
# successful mutation. Require the exact stage and actual prewrite arm
# evidence. An arm that never reached its mutation marker cannot claim
# a successful trial merely because an unrelated environment is present.
nand_arm_interrupted_inputs() {
    local stage=$1 arm=$2 hold=$3 restored=${4:-} boot staged
    [[ $(cat "$stage/status") == nand-staged &&
       $(cat "$arm/status") == incomplete ]] || die 'interrupted arm required'
    nand_stage_inputs "$stage" "$hold"
    boot=$(nand_arm_boot "$stage" "$hold" "$restored") || die 'invalid arm boot'
    staged=$(field "$stage/nand-plan/stage.txt" staged_partition_sha256)
    [[ $(cat "$arm/admission.sha256") == "$(digest "$stage/admission.sha256")" &&
       $(cat "$arm/stage-operation.sha256") == "$(digest "$stage/operation.sha256")" &&
       $(cat "$arm/hold.json") == "$hold" &&
       $(cat "$arm/restoration.sha256") == "$(nand_arm_binding "$restored")" &&
       -f "$arm/operation.stdout" && ! -L "$arm/operation.stdout" &&
       -f "$arm/operation.stderr" && ! -L "$arm/operation.stderr" &&
       $(field "$arm/operation.stdout" operation) == arm &&
       $(field "$arm/operation.stdout" boot_id) == "$boot" ]] ||
        die 'interrupted arm is not from this admitted stage'
    nand_mutation_preimage "$arm/operation.stdout" "$staged" ||
        die 'interrupted arm lacks exact staged preimage before mutation'
    if [[ -e "$arm/operation.sha256" ]]; then
        receipt_sealed nand_operation_seal "$arm" operation.sha256 ||
            die 'interrupted arm operation seal mismatch'
    fi
}
nand_arm_readback_result() {
    local receipt=$1 boot=$2 env_hash=$3 staged=$4
    [[ $(cat "$receipt/operation.rc") == 0 &&
       $(field "$receipt/operation.stdout" operation) == verify-arm &&
       $(field "$receipt/operation.stdout" boot_id) == "$boot" &&
       $(field "$receipt/operation.stdout" environment_sha256) == "$env_hash" &&
       $(field "$receipt/operation.stdout" partition_sha256) == "$staged" &&
       $(field "$receipt/operation.stdout" bad_blocks) == 0 &&
       $(field "$receipt/operation.stdout" ecc_failures) == 0 &&
       $(field "$receipt/operation.stdout" corrected_bits) =~ ^[0-9]+$ &&
       $(rg -Fxc NAND_ARM_VERIFY_PASS "$receipt/operation.stdout") == 1 ]] ||
        die 'exact read-only arm verification failed'
    ! rg -Fxq NAND_MUTATION_BEGIN "$receipt/operation.stdout" ||
        die 'read-only verification unexpectedly attempted mutation'
}
nand_arm_verify() (
    [[ $# == 6 || $# == 7 ]] || usage
    local campaign=$1 worker=$2 lease=$3 stage=$4 arm=$5 out=$6 restored=${7:-} hold boot metadata env_hash rc=0
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    nand_arm_interrupted_inputs "$stage" "$arm" "$hold" "$restored"
    boot=$(nand_arm_boot "$stage" "$hold" "$restored") || die 'invalid arm boot'
    metadata="$stage/nand-plan/stage.txt"
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    digest "$stage/admission.sha256" >"$out/admission.sha256"
    digest "$stage/operation.sha256" >"$out/stage-operation.sha256"
    digest "$arm/operation.stdout" >"$out/interrupted-stdout.sha256"
    digest "$arm/operation.stderr" >"$out/interrupted-stderr.sha256"
    nand_arm_binding "$restored" >"$out/restoration.sha256"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    "$here/wave7-bootenv.sh" capture "$campaign" "$worker" "$lease" "$out/armed-env"
    [[ $(cat "$out/armed-env/boot-id.before") == "$boot" &&
       $(cat "$out/armed-env/boot-id.after") == "$boot" ]] ||
        die 'boot changed during interrupted arm recovery'
    "$here/wave7-bootenv.sh" verify trial "$out/armed-env/appsblenv.bin" "$out/armed-env/fw_printenv.txt" "$stage/nand-plan"
    env_hash=$(digest "$out/armed-env/appsblenv.bin")
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    nand_remote "$campaign" "$worker" "$lease" verify-arm "$boot" "$env_hash" \
        "$(field "$metadata" original_partition_sha256)" "$(field "$metadata" staged_partition_sha256)" \
        "$env_hash" "$(field "$metadata" fit_bytes)" "$(field "$metadata" erase_blocks)" \
        "$(field "$metadata" erased_tail_sha256)" </dev/null >"$out/operation.stdout" 2>"$out/operation.stderr" || rc=$?
    printf '%s\n' "$rc" >"$out/operation.rc"
    nand_operation_seal "$out" >"$out/operation.sha256"
    nand_arm_readback_result "$out" "$boot" "$env_hash" "$(field "$metadata" staged_partition_sha256)"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    date -u -Is >"$out/armed-at"
    (cd "$out"; sha256sum admission.sha256 stage-operation.sha256 restoration.sha256 interrupted-stdout.sha256 interrupted-stderr.sha256 lease.txt hold.json harness-revision armed-env/capture.sha256 operation.sha256 armed-at) >"$out/arm-verification.sha256"
    printf 'nand-arm-verified\n' >"$out/status"
    printf 'WAVE7 EXACT INTERRUPTED NAND ARM READBACK: %s (operator cold cycle required)\n' "$out"
)
# Record the persisted counter for the exact new diagnostic boot, not
# merely the host's intended iteration count. This is read-only and does
# not attest power loss, permit insertion or authorize hold release.
nand_batch_state() (
    [[ $# == 8 ]] || usage
    local campaign=$1 worker=$2 lease=$3 pins=$4 stage=$5 obs=$6 completed=$7 out=$8 hold boot
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    read_pins "$pins" >/dev/null || die 'invalid observation pins'
    [[ $(cat "$stage/status") == nand-staged ]] || die 'complete staged NAND receipt required'
    nand_stage_inputs "$stage" "$hold" || die 'invalid staged NAND receipt'
    if ! cmp -s "$stage/pins.txt" "$pins/pins.txt" || ! cmp -s "$stage/pins.sha256" "$pins/pins.sha256"; then
        die 'batch stage artifact differs'
    fi
    boot=$(verify_unexposed "$pins" "$stage/stock" "$hold" "$obs") || die 'invalid unexposed receipt'
    [[ $completed =~ ^[1-8]$ ]] || die 'invalid completed launch count'
    mkdir -- "$out" || die 'cannot create batch observation receipt'
    printf 'incomplete\n' >"$out/status"
    digest "$stage/admission.sha256" >"$out/admission.sha256"
    digest "$stage/operation.sha256" >"$out/stage-operation.sha256"
    digest "$obs/observation.sha256" >"$out/observation.sha256"
    printf '%s\n' "$boot" >"$out/boot-id"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    "$here/wave7-bootenv.sh" capture "$campaign" "$worker" "$lease" "$out/environment" "$stage/original-env/fw_env.config" || die 'diagnostic environment capture failed'
    [[ $(cat "$out/environment/status") == captured-diagnostic &&
       $(cat "$out/environment/boot-id.before") == "$boot" &&
       $(cat "$out/environment/boot-id.after") == "$boot" ]] || die 'batch observation boot changed'
    "$here/wave7-bootenv.sh" batch-state "$out/environment/appsblenv.bin" "$stage/nand-plan" "$completed" >"$out/batch-state.txt" || die 'persisted batch state rejected'
    lease_check "$worker" "$lease"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    (cd "$out"; sha256sum admission.sha256 stage-operation.sha256 observation.sha256 boot-id lease.txt hold.json harness-revision environment/capture.sha256 batch-state.txt) >"$out/batch-state.sha256" || die 'cannot seal batch observation'
    printf 'nand-batch-observed\n' >"$out/status"
    printf 'WAVE7 EXACT NAND BATCH STATE: %s\n' "$out"
)
nand_cleanup() (
    [[ $# == 6 ]] || usage
    local campaign=$1 worker=$2 lease=$3 stage=$4 restored=$5 out=$6 hold boot erase="$4/flash-erase"
    lease_check "$worker" "$lease"
    hold=$(hold_check "$lease") || die 'persistent recovery hold missing'
    nand_recovery_inputs "$stage" "$hold"
    boot=$(nand_restored_boot "$stage/stock" "$restored" "$hold") || die 'invalid restoration boot'
    # Exact target flash_erase binary used in physical qualification.
    # No substitute or whole-partition mtd erase is accepted.
    [[ -s $erase && -f $erase && ! -L $erase &&
       $(digest "$erase") == 3960efd691a0018558874a9bd45babc8ab6bbad47374a889a010326a4e152e28 ]] ||
        die 'qualified ARM64 flash_erase binary required'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    digest "$stage/admission.sha256" >"$out/admission.sha256"
    digest "$stage/operation.stdout" >"$out/stage-operation.sha256"
    cp "$stage/status" "$out/stage-status"
    digest "$restored/restoration.sha256" >"$out/restoration.sha256"
    digest "$erase" >"$out/flash-erase.sha256"
    cp "$lease" "$out/lease.txt"
    printf '%s\n' "$hold" >"$out/hold.json"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    "$here/wave7-bootenv.sh" capture "$campaign" "$worker" "$lease" "$out/restored-env"
    [[ $(cat "$out/restored-env/boot-id.before") == "$boot" && $(cat "$out/restored-env/boot-id.after") == "$boot" ]] ||
        die 'stock boot changed during cleanup admission'
    "$here/wave7-bootenv.sh" verify restored "$out/restored-env/appsblenv.bin" "$out/restored-env/fw_printenv.txt" "$stage/nand-plan"
    cmp -s "$stage/original-env/appsblenv.bin" "$out/restored-env/appsblenv.bin" || die 'original raw environment not restored'
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    nand_execute cleanup "$campaign" "$worker" "$lease" "$stage" "$boot" "$erase" "$out"
    nand_operation_result "$out" cleanup "$boot" "$(field "$stage/nand-plan/stage.txt" staged_partition_sha256)" "$(field "$stage/nand-plan/stage.txt" original_partition_sha256)" "$(field "$stage/nand-plan/stage.txt" erased_tail_sha256)"
    [[ $(hold_check "$lease") == "$hold" ]] || die 'recovery hold changed'
    (cd "$out"; sha256sum admission.sha256 stage-operation.sha256 stage-status restoration.sha256 flash-erase.sha256 lease.txt hold.json harness-revision restored-env/capture.sha256 operation.sha256) >"$out/cleanup.sha256"
    printf 'nand-restored\n' >"$out/status"
    printf 'WAVE7 EXACT NAND RESTORATION: %s (hold remains active)\n' "$out"
)
# Run the actual remote program against an ordinary-file NAND model.
# Mock commands are confined to this fixture, not the physical device.
nand_io_test() (
    local tmp=$1 root="$1/nand-device" bin="$1/nand-mocks" program boot env_hash erased staged tail_hash fit_hash arm_hash erase_hash f before
    mkdir -p "$root"/{proc/sys/kernel/random,proc/self,sys/class/mtd/mtd26,sys/class/ubi/ubi0,dev,tmp} "$bin"
    boot=11111111-2222-3333-4444-555555555555
    printf '%s\n' "$boot" >"$root/proc/sys/kernel/random/boot_id"
    printf '1 0 0:1 / / rw - tmpfs tmpfs rw\n' >"$root/proc/self/mountinfo"
    printf 'mtd26: 0fcc0000 00020000 "acerdata"\n' >"$root/proc/mtd"
    printf 'bootipq\n' >"$root/bootcmd"
    printf '0\n' >"$root/bootfail"
    printf 'original environment\n' >"$root/dev/mtd13"
    env_hash=$(digest "$root/dev/mtd13")
    for f in name:acerdata size:265027584 offset:271843328 erasesize:131072 writesize:2048 bad_blocks:0 ecc_failures:0 corrected_bits:0; do
        printf '%s\n' "${f#*:}" >"$root/sys/class/mtd/mtd26/${f%%:*}"
    done
    printf '21\n' >"$root/sys/class/ubi/ubi0/mtd_num"
    head -c 262144 /dev/zero | tr '\000' '\377' >"$root/dev/mtd26"
    ln "$root/dev/mtd26" "$root/dev/mtd26ro"
    erased=$(digest "$root/dev/mtd26")
    head -c 2048 /dev/zero >"$tmp/nand-fit"
    printf 'test FIT\n' | dd of="$tmp/nand-fit" conv=notrunc status=none
    fit_hash=$(digest "$tmp/nand-fit")
    staged=$({ cat "$tmp/nand-fit"; head -c 260096 /dev/zero | tr '\000' '\377'; } | sha256sum)
    staged=${staged%% *}
    tail_hash=$(head -c 131072 /dev/zero | tr '\000' '\377' | sha256sum)
    tail_hash=${tail_hash%% *}
    for f in fw_printenv mtd fw_setenv; do
        printf '#!/usr/bin/env bash\nset -eu\nroot=%q\n' "$root" >"$bin/$f"
    done
    cat >>"$bin/fw_printenv" <<'MOCK'
[[ $# == 2 && $1 == -n && ( $2 == bootcmd || $2 == bootfail ) ]]
cat "$root/$2"
MOCK
    cat >>"$bin/mtd" <<'MOCK'
[[ $# == 5 && $1 == -n && $2 == -q && $3 == write && $5 == acerdata ]]
dd if="$4" of="$root/dev/mtd26" conv=notrunc status=none
MOCK
    cat >>"$bin/fw_setenv" <<'MOCK'
[[ $# == 2 && $1 == --script ]]
cp "$2" "$root/bootcmd"
printf 'armed environment\n' >"$root/dev/mtd13"
MOCK
    printf '#!/usr/bin/env bash\nset -euo pipefail\nroot=%q\n' "$root" >"$tmp/nand-erase"
    cat >>"$tmp/nand-erase" <<'MOCK'
[[ $# == 3 && $1 == "$root/dev/mtd26" && $2 == 0 && $3 == 1 ]]
head -c 131072 /dev/zero | tr '\000' '\377' | dd of="$1" conv=notrunc status=none
MOCK
    chmod +x "$bin"/*
    program=$(nand_remote_program)
    # Exercise the actual SSH command quoting and stdin data path.
    printf '#!/usr/bin/env bash\nset -eu\nroot=%q\nbin=%q\n' "$root" "$bin" >"$tmp/nand-campaign"
    cat >>"$tmp/nand-campaign" <<'MOCK'
[[ $# == 10 && $1 == hardware-run && $4 == ssh && $9 == wave7-openwrt ]]
command=${10}
[[ $command == *' /' ]]
printf -v quoted '%q' "$root"
PATH="$bin:$PATH" bash -c "${command% /} $quoted"
MOCK
    chmod +x "$tmp/nand-campaign"
    invoke() { PATH="$bin:$PATH" sh -c "$program" sh "$@" "$root"; }
    rejected() {
        before=$(digest "$root/dev/mtd26")
        if invoke "$@" <"$tmp/nand-fit" >"$tmp/nand-rejected" 2>&1; then
            die 'invalid NAND operation accepted'
        fi
        [[ $(digest "$root/dev/mtd26") == "$before" && $(digest "$root/dev/mtd13") == "$env_hash" ]] ||
            die 'rejected NAND operation mutated storage'
    }
    rejected stage 66666666-7777-8888-9999-aaaaaaaaaaaa "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    printf '26\n' >"$root/sys/class/ubi/ubi0/mtd_num"
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    printf '21\n' >"$root/sys/class/ubi/ubi0/mtd_num"
    printf '1 0 0:1 / /data rw - ubifs mtd:acerdata rw\n' >>"$root/proc/self/mountinfo"
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    sed -i '$d' "$root/proc/self/mountinfo"
    printf '4096\n' >"$root/sys/class/mtd/mtd26/writesize"
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    printf '2048\n' >"$root/sys/class/mtd/mtd26/writesize"
    printf '1\n' >"$root/sys/class/mtd/mtd26/ecc_failures"
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    printf '0\n' >"$root/sys/class/mtd/mtd26/ecc_failures"
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 2 "$tail_hash"
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$env_hash" 2048 1 "$tail_hash"
    printf '\000' | dd of="$root/dev/mtd26" bs=1 seek=262143 conv=notrunc status=none
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    printf '\377' | dd of="$root/dev/mtd26" bs=1 seek=262143 conv=notrunc status=none
    mkdir "$tmp/nand-stage-result"
    nand_remote "$tmp/nand-campaign" fixture unused stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash" <"$tmp/nand-fit" >"$tmp/nand-stage-result/operation.stdout"
    printf '0\n' >"$tmp/nand-stage-result/operation.rc"
    nand_operation_result "$tmp/nand-stage-result" stage "$boot" "$erased" "$staged"
    [[ $(digest "$root/dev/mtd26") == "$staged" ]] || die 'staging data differs'
    rejected stage "$boot" "$env_hash" "$erased" "$staged" "$fit_hash" 2048 1 "$tail_hash"
    printf 'bootcmd candidate\n' >"$tmp/nand-env-script"
    arm_hash=$(digest "$tmp/nand-env-script")
    erase_hash=$(digest "$tmp/nand-erase")
    mkdir "$tmp/nand-arm-result"
    invoke arm "$boot" "$env_hash" "$erased" "$staged" "$arm_hash" 2048 1 "$tail_hash" <"$tmp/nand-env-script" >"$tmp/nand-arm-result/operation.stdout"
    printf '0\n' >"$tmp/nand-arm-result/operation.rc"
    nand_operation_result "$tmp/nand-arm-result" arm "$boot" "$staged" "$staged"
    cmp "$tmp/nand-env-script" "$root/bootcmd"
    local armed_hash
    armed_hash=$(digest "$root/dev/mtd13")
    mkdir "$tmp/nand-verify-arm-result"
    invoke verify-arm "$boot" "$armed_hash" "$erased" "$staged" "$armed_hash" 2048 1 "$tail_hash" </dev/null >"$tmp/nand-verify-arm-result/operation.stdout"
    printf '0\n' >"$tmp/nand-verify-arm-result/operation.rc"
    nand_arm_readback_result "$tmp/nand-verify-arm-result" "$boot" "$armed_hash" "$staged"
    nand_mutation_preimage "$tmp/nand-arm-result/operation.stdout" "$staged"
    printf 'NAND_MUTATION_BEGIN\npartition_sha256=%s\nNAND_MUTATION_BEGIN\n' "$staged" >"$tmp/bad-preimage"
    if nand_mutation_preimage "$tmp/bad-preimage" "$staged"; then die 'duplicate/early mutation marker accepted'; fi
    printf 'partition_sha256=%s\npartition_sha256=%s\nNAND_MUTATION_BEGIN\n' "$staged" "$staged" >"$tmp/bad-preimage"
    if nand_mutation_preimage "$tmp/bad-preimage" "$staged"; then die 'ambiguous preimage accepted'; fi
    [[ $(digest "$root/dev/mtd26") == "$staged" && $(digest "$root/dev/mtd13") == "$armed_hash" ]] ||
        die 'arm readback changed physical fixture'
    if invoke verify-arm "$boot" "$env_hash" "$erased" "$staged" "$armed_hash" 2048 1 "$tail_hash" </dev/null >/dev/null 2>&1; then
        die 'arm readback accepted wrong environment'
    fi
    if invoke verify-arm "$boot" "$armed_hash" "$erased" "$erased" "$armed_hash" 2048 1 "$tail_hash" </dev/null >/dev/null 2>&1; then
        die 'arm readback accepted wrong NAND image'
    fi
    before=$(digest "$root/dev/mtd26")
    if invoke cleanup "$boot" "$env_hash" "$erased" "$staged" "$erase_hash" 2048 1 "$tail_hash" <"$tmp/nand-erase" >/dev/null 2>&1; then
        die 'armed diagnostic target erased'
    fi
    [[ $(digest "$root/dev/mtd26") == "$before" ]] || die 'rejected cleanup changed NAND'
    printf 'bootipq\n' >"$root/bootcmd"
    printf 'original environment\n' >"$root/dev/mtd13"
    local old_boot=$boot
    boot=22222222-3333-4444-5555-666666666666
    printf '%s\n' "$boot" >"$root/proc/sys/kernel/random/boot_id"
    rejected arm "$old_boot" "$env_hash" "$erased" "$staged" "$arm_hash" 2048 1 "$tail_hash"
    invoke arm "$boot" "$env_hash" "$erased" "$staged" "$arm_hash" 2048 1 "$tail_hash" <"$tmp/nand-env-script" >"$tmp/nand-arm-result/operation.stdout"
    nand_operation_result "$tmp/nand-arm-result" arm "$boot" "$staged" "$staged"
    [[ $(digest "$root/dev/mtd26") == "$staged" ]] || die 'rearm rewrote NAND'
    printf 'bootipq\n' >"$root/bootcmd"
    printf 'original environment\n' >"$root/dev/mtd13"
    printf '1\n' >"$root/sys/class/mtd/mtd26/corrected_bits"
    mkdir "$tmp/nand-cleanup-result"
    invoke cleanup "$boot" "$env_hash" "$erased" "$staged" "$erase_hash" 2048 1 "$tail_hash" <"$tmp/nand-erase" >"$tmp/nand-cleanup-result/operation.stdout"
    printf '0\n' >"$tmp/nand-cleanup-result/operation.rc"
    nand_operation_result "$tmp/nand-cleanup-result" cleanup "$boot" "$staged" "$erased" "$tail_hash"
    [[ $(digest "$root/dev/mtd26") == "$erased" ]] || die 'bounded erase failed to restore partition'
    invoke cleanup "$boot" "$env_hash" "$erased" "$staged" "$erase_hash" 2048 1 "$tail_hash" <"$tmp/nand-erase" >"$tmp/nand-cleanup-result/operation.stdout"
    nand_operation_result "$tmp/nand-cleanup-result" cleanup "$boot" "$staged" "$erased" "$tail_hash"
    [[ $(field "$tmp/nand-cleanup-result/operation.stdout" cleanup_state) == already-erased ]] ||
        die 'already erased partition was not recognized'
    printf 'partial stage' | dd of="$root/dev/mtd26" conv=notrunc status=none
    printf '\000' | dd of="$root/dev/mtd26" bs=1 seek=262143 conv=notrunc status=none
    before=$(digest "$root/dev/mtd26")
    if invoke cleanup "$boot" "$env_hash" "$erased" "$staged" "$erase_hash" 2048 1 "$tail_hash" <"$tmp/nand-erase" >/dev/null 2>&1; then
        die 'cleanup accepted modified tail'
    fi
    [[ $(digest "$root/dev/mtd26") == "$before" ]] || die 'rejected cleanup changed storage'
    printf '\377' | dd of="$root/dev/mtd26" bs=1 seek=262143 conv=notrunc status=none
    invoke cleanup "$boot" "$env_hash" "$erased" "$staged" "$erase_hash" 2048 1 "$tail_hash" <"$tmp/nand-erase" >"$tmp/nand-cleanup-result/operation.stdout"
    nand_operation_result "$tmp/nand-cleanup-result" cleanup "$boot" "$staged" "$erased" "$tail_hash"
    [[ $(field "$tmp/nand-cleanup-result/operation.stdout" cleanup_state) == partial &&
       $(digest "$root/dev/mtd26") == "$erased" ]] || die 'bounded partial cleanup failed'
    printf '%s\n' 'WAVE7 NAND STAGE/ARM/CLEANUP FIXTURE PASS'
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
    for x in 354 470 404; do
        sed -i "s/^issue=.*/issue=$x/" "$lease"
        reject hold_check "$lease"
        printf '[{"device":"Wave7","campaign":"/fixture","issue":"%s"}]\n' "$x" >"$holds"
        hold_check "$lease" >/dev/null
    done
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
    printf 'payload fixture\ncoldboot-userspace-manifest-v1\n' >"$tmp/pins/payload.sha256"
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
    # Even a consistently resealed historical manifest lacks the new
    # static userland contract and must fail before staging/arming.
    cp "$tmp/pins/payload.sha256" "$tmp/payload.good"
    cp "$tmp/pins/pins.txt" "$tmp/pins.good"
    sed -i '/^coldboot-userspace-manifest-v1$/d' "$tmp/pins/payload.sha256"
    sed -i "s/^payload_sha256=.*/payload_sha256=$(digest "$tmp/pins/payload.sha256")/" "$tmp/pins/pins.txt"
    pin_seal "$tmp/pins" >"$tmp/pins/pins.sha256"
    reject read_pins "$tmp/pins"
    cp "$tmp/payload.good" "$tmp/pins/payload.sha256"
    cp "$tmp/pins.good" "$tmp/pins/pins.txt"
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
    # Consecutive diagnostic boots use a new unexposed receipt and bind
    # the previous boot, not a fictional intermediate stock restoration.
    cat >"$tmp/consecutive-observe-campaign" <<'FIXTURE'
#!/bin/bash
set -eu
[ "$1" = hardware-run ] && [ "$4" = ssh ] || exit 99
cat >/dev/null
command=${!#}
[[ $command == *"coldboot-observe unexposed "*" none "* ]] || exit 99
cat "${0%/*}/consecutive-observation"
FIXTURE
    chmod +x "$tmp/consecutive-observe-campaign"
    cp "$tmp/unexposed-receipt/observation.txt" "$tmp/consecutive-observation"
    reject observe unexposed "$tmp/consecutive-observe-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/same-boot"
    local next_boot=12345678-1234-1234-1234-123456789abc
    sed -i "s/^boot_id=.*/boot_id=$next_boot/" "$tmp/consecutive-observation"
    observe unexposed "$tmp/consecutive-observe-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/next-boot"
    [[ $(verify_unexposed "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/next-boot") == "$next_boot" &&
       $(cat "$tmp/next-boot/previous-boot.txt") == "$fixture_boot" &&
       $(cat "$tmp/next-boot/previous-observation.sha256") == "$(digest "$tmp/unexposed-receipt/observation.sha256")" ]] || die 'consecutive observation lacks exact previous boot binding'
    printf '%s\n' "$next_boot" >"$tmp/next-boot/previous-boot.txt"
    observation_seal "$tmp/next-boot" >"$tmp/next-boot/observation.sha256"
    reject verify_unexposed "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/next-boot"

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
    printf 'attempt=present\nCOLD_BOOT_IRQ_SNAPSHOT_PASS diagnostic 11111111-2222-3333-4444-555555555555\nCOLD_BOOT_DIAGNOSTIC_CAPTURE_PASS\n'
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

    local admission="$tmp/development" dev_module=wireless_ath12k_powered_diagnostic dev_hash dev_note stock_boot
    mkdir "$admission"
    printf 'development-module\n' >"$admission/status"
    printf 'powered-idle\n' >"$admission/module-profile.txt"
    printf 'cold_boot=1\npowered_diagnostic=1\npowered_idle_trial=1\n' >"$admission/module-config.txt"
    printf '3333333333333333333333333333333333333333\n' >"$admission/module-source.txt"
    field "$tmp/pins/pins.txt" openwrt_revision >"$admission/openwrt-revision"
    printf '%s  /original/wireless_ath12k_coldboot_native.ko\n' "$(field "$tmp/pins/pins.txt" module_sha256)" >"$admission/original-module.sha256"
    printf '%s  /original/.config\n' "$(field "$tmp/pins/pins.txt" config_sha256)" >"$admission/abi-inputs.sha256"
    printf '%s  /original/vmlinux-initramfs\n' "$(field "$tmp/pins/pins.txt" flat_kernel_sha256)" >"$admission/admitted-inputs.sha256"
    printf '{"modules":{"wireless_ath12k_powered_diagnostic":{}}}\n' >"$admission/module-closure.json"
    for x in admission-receipt.sha256 stack.log module.elf modinfo.txt build.log module.note "$dev_module.ko"; do
        printf 'fixture %s\n' "$x" >"$admission/$x"
    done
    development_module_seal "$admission" >"$admission/module.sha256"
    development_pins "$tmp/pins" "$admission" >"$tmp/dev-pins"
    # A board-pinned AP image selects only a matching AP replacement.
    local ap_pins="$tmp/ap-pins" rf_hash
    cp -a "$tmp/pins" "$ap_pins"
    rf_hash=$(digest "$tmp/pins/config")
    printf '%s  %s\n' "$rf_hash" lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin \
        "$rf_hash" etc/wave7/native-radio-firmware-ap.sha256 \
        "$rf_hash" lib/functions/wave7-native-ap.sh >>"$ap_pins/payload.sha256"
    sed -i "s/^payload_sha256=.*/payload_sha256=$(digest "$ap_pins/payload.sha256")/" "$ap_pins/pins.txt"
    pin_seal "$ap_pins" >"$ap_pins/pins.sha256"
    reject read_pins "$ap_pins"
    printf 'wave7_rf_sha256=%s\n' "$rf_hash" >>"$ap_pins/pins.txt"
    pin_seal "$ap_pins" >"$ap_pins/pins.sha256"
    reject read_pins "$ap_pins"
    printf 'fixture digest\n' >"$ap_pins/ap-package.sha256"
    printf 'ap_package_sha256=%s\n' "$(digest "$ap_pins/ap-package.sha256")" >>"$ap_pins/pins.txt"
    pin_seal "$ap_pins" >"$ap_pins/pins.sha256"
    read_pins "$ap_pins" >/dev/null
    reject development_pins "$ap_pins" "$admission"
    local ap_admission="$tmp/ap-development" ap_module=wireless_ath12k_coldboot_native
    cp -a "$admission" "$ap_admission"
    printf 'coldboot-ap\n' >"$ap_admission/module-profile.txt"
    printf 'cold_boot=1\npowered_diagnostic=0\npowered_idle_trial=0\nwave7_ap=1\n' >"$ap_admission/module-config.txt"
    printf 'live_umac_recovery=0\nlive_umac_test=0\n' >"$ap_admission/live-config.txt"
    printf '{"modules":{"wireless_ath12k_coldboot_native":{}}}\n' >"$ap_admission/module-closure.json"
    printf '%s\n' "$rf_hash" >"$ap_admission/wave7-rf.sha256"
    printf '%s  /kernel/.config\n' "$(digest "$ap_pins/kernel.note")" >"$ap_admission/abi-inputs.sha256"
    cat "$ap_admission/original-module.sha256" >>"$ap_admission/admitted-inputs.sha256"
    printf '%s  /original/vmlinux-initramfs.config\n%s  /original/wave7-rf-v1.bin\n' \
        "$(field "$ap_pins/pins.txt" config_sha256)" "$rf_hash" >>"$ap_admission/admitted-inputs.sha256"
    cp "$ap_admission/admitted-inputs.sha256" "$ap_admission/ap-inputs.sha256"
    (
        cd "$ap_admission"
        sha256sum abi-inputs.sha256 wave7-rf.sha256
        sha256sum ap-inputs.sha256 | sed 's/  ap-inputs.sha256$/  inputs.sha256/'
    ) >"$ap_admission/ap-package.sha256"
    cp "$ap_admission/ap-package.sha256" "$ap_pins/ap-package.sha256"
    sed -i "s/^ap_package_sha256=.*/ap_package_sha256=$(digest "$ap_pins/ap-package.sha256")/" "$ap_pins/pins.txt"
    pin_seal "$ap_pins" >"$ap_pins/pins.sha256"
    cat >"$tmp/ap-development-fixture.c" <<EOF
__attribute__((section(".modinfo"), used))
static const char name[] = "name=$ap_module";
__attribute__((section(".modinfo"), used))
static const char rf[] = "wave7_rf_sha256=$rf_hash";
EOF
    TMPDIR="$tmp" cc -shared -nostdlib -Wl,--build-id "$tmp/ap-development-fixture.c" -o "$ap_admission/$ap_module.ko"
    llvm-objcopy --dump-section ".note.gnu.build-id=$ap_admission/module.note" "$ap_admission/$ap_module.ko" /dev/null
    development_module_seal "$ap_admission" >"$ap_admission/module.sha256"
    development_pins "$ap_pins" "$ap_admission" >"$tmp/ap-dev-pins"
    coldboot_development_identity "$tmp/ap-dev-pins" "$ap_pins/pins.txt"
    reject development_pins "$tmp/pins" "$ap_admission"
    reject coldboot_development_identity "$tmp/ap-dev-pins" "$tmp/pins/pins.txt"
    for x in ap-package.sha256 ap-inputs.sha256 abi-inputs.sha256 wave7-rf.sha256 live-config.txt admitted-inputs.sha256; do
        cp "$ap_admission/$x" "$tmp/ap-dev-good"
        printf 'changed\n' >"$ap_admission/$x"
        reject development_pins "$ap_pins" "$ap_admission"
        cp "$tmp/ap-dev-good" "$ap_admission/$x"
    done
    cp "$ap_admission/module.note" "$tmp/ap-dev-good"
    printf 'wrong linked note\n' >"$ap_admission/module.note"
    development_module_seal "$ap_admission" >"$ap_admission/module.sha256"
    reject development_pins "$ap_pins" "$ap_admission"
    cp "$tmp/ap-dev-good" "$ap_admission/module.note"
    development_module_seal "$ap_admission" >"$ap_admission/module.sha256"
    sed "s/^wave7_rf_sha256=.*/wave7_rf_sha256=$(digest "$ap_pins/kernel.note")/" "$tmp/ap-dev-pins" >"$tmp/wrong-ap-dev-pins"
    reject coldboot_development_identity "$tmp/wrong-ap-dev-pins" "$ap_pins/pins.txt"
    sed -i "s/^wave7_rf_sha256=.*/wave7_rf_sha256=$(digest "$ap_pins/kernel.note")/" "$ap_pins/pins.txt"
    pin_seal "$ap_pins" >"$ap_pins/pins.sha256"
    reject read_pins "$ap_pins"
    sed -i "s/^wave7_rf_sha256=.*/wave7_rf_sha256=$rf_hash/" "$ap_pins/pins.txt"
    pin_seal "$ap_pins" >"$ap_pins/pins.sha256"
    dev_hash=$(field "$tmp/dev-pins" module_sha256)
    dev_note=$(field "$tmp/dev-pins" module_note_sha256)
    stock_boot=$(field "$tmp/stock/stock.txt" boot_id)
    for x in original-module.sha256 abi-inputs.sha256 admitted-inputs.sha256 module-config.txt module-source.txt openwrt-revision module-closure.json status "$dev_module.ko" module.note; do
        cp "$admission/$x" "$tmp/dev-good"
        printf 'altered\n' >"$admission/$x"
        reject development_pins "$tmp/pins" "$admission"
        cp "$tmp/dev-good" "$admission/$x"
    done
    printf '{"modules":{"wireless_ath12k_powered_diagnostic":{},"wireless_ath12k_coldboot_native":{}}}\n' >"$admission/module-closure.json"
    reject development_pins "$tmp/pins" "$admission"
    printf '{"modules":{"wireless_ath12k_powered_diagnostic":{}}}\n' >"$admission/module-closure.json"
    cp "$tmp/unexposed-receipt/observation.txt" "$tmp/dev-output"
    printf 'development_profile=powered-idle\ndevelopment_module=%s\ndevelopment_module_sha256=%s\nCOLD_BOOT_IRQ_SNAPSHOT_PASS pre-start %s\nCOLD_BOOT_LIVE_LOG_READY\nABOUT_TO_INSMOD /tmp/wave7-development/%s.ko\nCOLD_BOOT_IRQ_SNAPSHOT_PASS post-start %s\ndevelopment_loaded_note=%s\ndevelopment_boot=%s\nPOWERED_DIAGNOSTIC_COMPLETED\n' \
        "$dev_module" "$dev_hash" "$fixture_boot" "$dev_hash" "$fixture_boot" "$dev_note" "$fixture_boot" >>"$tmp/dev-output"
    # Exercise the actual binary transport against a simulated diagnostic
    # filesystem. No native hardware or insertion command is run.
    local stage_root="$tmp/stage-root" stage_program="$tmp/stage-program" dev_bytes dev_knote
    dev_bytes=$(field "$tmp/dev-pins" module_bytes)
    dev_knote=$(field "$tmp/pins/pins.txt" kernel_note_sha256)
    mkdir -p "$stage_root/proc/sys/kernel/random" "$stage_root/proc/self" \
        "$stage_root/sys/kernel" "$stage_root/sys/module" "$stage_root/tmp"
    printf '%s\n' "$fixture_boot" >"$stage_root/proc/sys/kernel/random/boot_id"
    cp "$tmp/pins/kernel.note" "$stage_root/sys/kernel/notes"
    printf '1 0 0:1 / /tmp rw - tmpfs tmpfs rw\n' >"$stage_root/proc/self/mountinfo"
    touch "$stage_root/tmp/wave7-native-preflight-ready"
    development_stage_program >"$stage_program"
    stage_fixture() {
        bash "$stage_program" "$fixture_boot" "$dev_knote" "$dev_hash" "$dev_bytes" "$stage_root" <"$1"
    }
    printf 'short' >"$tmp/bad-module"
    reject stage_fixture "$tmp/bad-module"
    [[ ! -e "$stage_root/tmp/wave7-development/$dev_hash.ko" ]] || die 'invalid stream published'
    cat "$admission/$dev_module.ko" "$tmp/bad-module" >"$tmp/oversized-module"
    reject stage_fixture "$tmp/oversized-module"
    printf 'foreign\n' >"$stage_root/proc/sys/kernel/random/boot_id"
    reject stage_fixture "$admission/$dev_module.ko"
    printf '%s\n' "$fixture_boot" >"$stage_root/proc/sys/kernel/random/boot_id"
    printf '1 0 0:1 / /tmp rw - ext4 /dev/foreign rw\n' >"$stage_root/proc/self/mountinfo"
    reject stage_fixture "$admission/$dev_module.ko"
    printf '1 0 0:1 /sub /tmp rw - tmpfs tmpfs rw\n' >"$stage_root/proc/self/mountinfo"
    reject stage_fixture "$admission/$dev_module.ko"
    printf '1 0 0:1 / /tmp rw - tmpfs tmpfs ro\n' >"$stage_root/proc/self/mountinfo"
    reject stage_fixture "$admission/$dev_module.ko"
    printf '1 0 0:1 / /tmp rw - tmpfs tmpfs rw\n' >"$stage_root/proc/self/mountinfo"
    touch "$stage_root/tmp/wave7-coldboot-attempt"
    reject stage_fixture "$admission/$dev_module.ko"
    rm "$stage_root/tmp/wave7-coldboot-attempt"
    mkdir "$stage_root/sys/module/$dev_module"
    reject stage_fixture "$admission/$dev_module.ko"
    rmdir "$stage_root/sys/module/$dev_module"
    rmdir "$stage_root/tmp/wave7-development"
    ln -s "$tmp" "$stage_root/tmp/wave7-development"
    reject stage_fixture "$admission/$dev_module.ko"
    rm "$stage_root/tmp/wave7-development"
    stage_fixture "$admission/$dev_module.ko" >/dev/null
    cmp "$admission/$dev_module.ko" "$stage_root/tmp/wave7-development/$dev_hash.ko"
    # Exact replay is harmless before exposure; foreign bytes are not replaced.
    stage_fixture "$admission/$dev_module.ko" >/dev/null
    printf 'wrong existing bytes\n' >"$stage_root/tmp/wave7-development/$dev_hash.ko"
    reject stage_fixture "$admission/$dev_module.ko"
    [[ $(cat "$stage_root/tmp/wave7-development/$dev_hash.ko") == 'wrong existing bytes' ]] ||
        die 'foreign replacement overwritten'
    rm "$stage_root/tmp/wave7-development/$dev_hash.ko"
    cat >"$tmp/dev-campaign" <<'FIXTURE'
#!/usr/bin/env bash
set -eu
[ "$1" = hardware-run ] && [ "$4" = timeout ] || exit 99
command=${!#}
case "$command" in
    "sh -c "*)
        printf -v root '%q' "${0%/*}/stage-root"
        bash -c "${command% /} $root"
        ;;
    *coldboot-development-start*powered-idle*)
        cat >/dev/null
        printf 'insertion\n' >>"${0%/*}/dev-insertions"
        cat "${0%/*}/dev-output"
        ;;
    *coldboot-development-start*coldboot-ap*)
        [[ ${command##* } == "$(cat "${0%/*}/ap-development/wave7-rf.sha256")" ]] || exit 99
        cat >/dev/null
        cat "${0%/*}/ap-dev-output"
        ;;
    *) exit 99 ;;
esac
FIXTURE
    chmod +x "$tmp/dev-campaign"
    # A refused transfer must produce a sealed incomplete receipt and must
    # never reach the insertion transport.
    touch "$stage_root/tmp/wave7-coldboot-attempt"
    reject start "$tmp/dev-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/witness" 30 "$tmp/dev-stage-failure" "$admission"
    [[ ! -e "$tmp/dev-insertions" && $(cat "$tmp/dev-stage-failure/start.rc") == not-attempted &&
        $(cat "$tmp/dev-stage-failure/status") == incomplete ]] || die 'failed stage attempted insertion'
    receipt_sealed start_seal "$tmp/dev-stage-failure" start.sha256
    receipt_sealed development_stage_seal "$tmp/dev-stage-failure" stage.sha256
    rm "$stage_root/tmp/wave7-coldboot-attempt"
    start "$tmp/dev-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/unexposed-receipt" "$tmp/witness" 30 "$tmp/dev-start" "$admission"
    [[ $(cat "$tmp/dev-insertions") == insertion ]] || die 'wrong insertion count'
    cmp "$admission/$dev_module.ko" "$stage_root/tmp/wave7-development/$dev_hash.ko"
    [[ $(cat "$tmp/dev-start/status") == started-development-diagnostic &&
       $(development_result "$tmp/dev-start" "$stock_boot") == "$fixture_boot" ]] || die 'development result not admitted'
    receipt_sealed start_seal "$tmp/dev-start" start.sha256
    receipt_sealed development_stage_seal "$tmp/dev-start" stage.sha256
    local ap_before="$tmp/ap-unexposed" ap_start="$tmp/ap-dev-start" ap_hash ap_note
    ap_hash=$(field "$tmp/ap-dev-pins" module_sha256)
    ap_note=$(field "$tmp/ap-dev-pins" module_note_sha256)
    cp -a "$tmp/unexposed-receipt" "$ap_before"
    cp "$ap_pins/"{pins.txt,pins.sha256} "$ap_before/"
    sed -i "s/^payload_sha256=.*/payload_sha256=$(field "$ap_pins/pins.txt" payload_sha256)/" "$ap_before/observation.txt"
    observation_seal "$ap_before" >"$ap_before/observation.sha256"
    {
        cat "$ap_before/observation.txt"
        sed -n -e 's/^development_profile=powered-idle$/development_profile=coldboot-ap/' \
            -e "s/$dev_module/$ap_module/g" -e "s/$dev_hash/$ap_hash/g" -e "s/$dev_note/$ap_note/g" \
            -e '/^development_\|^COLD_BOOT_IRQ_SNAPSHOT_PASS \|^COLD_BOOT_LIVE_LOG_READY$\|^ABOUT_TO_INSMOD /p' "$tmp/dev-output"
        printf 'development_wave7_rf_sha256=%s\nCOLD_BOOT_AP_DEVELOPMENT_START_PASS\n' "$rf_hash"
    } >"$tmp/ap-dev-output"
    start "$tmp/dev-campaign" fixture "$lease" "$ap_pins" "$tmp/stock" "$ap_before" "$tmp/witness" 30 "$ap_start" "$ap_admission"
    [[ $(verify_started "$ap_pins" "$tmp/stock" "$fixture_hold" "$ap_start") == "$fixture_boot" ]] ||
        die 'AP replacement start rejected'
    cmp "$ap_admission/$ap_module.ko" "$stage_root/tmp/wave7-development/$ap_hash.ko"
    sed -i '/^development_wave7_rf_sha256=/d' "$ap_start/start.stdout"
    start_seal "$ap_start" >"$ap_start/start.sha256"
    reject verify_started "$ap_pins" "$tmp/stock" "$fixture_hold" "$ap_start"
    reject start_result "$tmp/dev-start" "$stock_boot"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/dev-start"
    reject observe running "$tmp/failing-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/dev-start" "$tmp/powered-running"
    [[ ! -e "$tmp/powered-running" ]] || die 'powered trial reached running observation'
    mv "$tmp/dev-start/start.stderr" "$tmp/dev-stderr"
    reject receipt_sealed start_seal "$tmp/dev-start" start.sha256
    mv "$tmp/dev-stderr" "$tmp/dev-start/start.stderr"
    printf 'changed\n' >>"$tmp/dev-start/development-pins.txt"
    reject receipt_sealed start_seal "$tmp/dev-start" start.sha256
    cp "$tmp/dev-pins" "$tmp/dev-start/development-pins.txt"
    cp "$tmp/dev-start/stage.stdout" "$tmp/stage-good"
    sed 's/^staged_sha256=.*/staged_sha256=wrong/' "$tmp/stage-good" >"$tmp/dev-start/stage.stdout"
    reject development_result "$tmp/dev-start" "$stock_boot"
    reject receipt_sealed start_seal "$tmp/dev-start" start.sha256
    cp "$tmp/stage-good" "$tmp/dev-start/stage.stdout"
    for x in development_loaded_note development_boot development_module_sha256; do
        sed "s/^$x=.*/$x=wrong/" "$tmp/dev-output" >"$tmp/dev-start/start.stdout"
        reject development_result "$tmp/dev-start" "$stock_boot"
    done
    sed 's/^POWERED_DIAGNOSTIC_COMPLETED$/COLD_BOOT_START_PASS/' "$tmp/dev-output" >"$tmp/dev-start/start.stdout"
    reject development_result "$tmp/dev-start" "$stock_boot"
    sed '/^ABOUT_TO_INSMOD /p' "$tmp/dev-output" >"$tmp/dev-start/start.stdout"
    reject development_result "$tmp/dev-start" "$stock_boot"
    printf 'Wave7 powered diagnostic retained\n' >"$tmp/powered-log"
    local state=0
    bash "$remote" coldboot-powered-state-test "$tmp/powered-log" || state=$?
    [[ $state == 2 ]] || die 'generic retention accepted as completion'
    printf 'Wave7 powered diagnostic completed; epoch retained\n' >"$tmp/powered-log"
    # Large logs must not make grep -q terminate its producer under pipefail.
    awk 'BEGIN { for (i=0;i<10000;i++) print "unrelated kernel record" }' >>"$tmp/powered-log"
    bash "$remote" coldboot-powered-state-test "$tmp/powered-log"
    printf 'Wave7 powered diagnostic failed: fixture\n' >>"$tmp/powered-log"
    reject bash "$remote" coldboot-powered-state-test "$tmp/powered-log"
    local native_module=wireless_ath12k_coldboot_native
    local native_admission="$tmp/native-development" native_hash native_note original_note
    cp -a "$admission" "$native_admission"
    mv "$native_admission/$dev_module.ko" "$native_admission/$native_module.ko"
    printf 'replacement native bytes\n' >"$native_admission/$native_module.ko"
    printf 'coldboot\n' >"$native_admission/module-profile.txt"
    printf 'cold_boot=1\npowered_diagnostic=0\npowered_idle_trial=0\n' >"$native_admission/module-config.txt"
    printf '{"modules":{"wireless_ath12k_coldboot_native":{}}}\n' >"$native_admission/module-closure.json"
    development_module_seal "$native_admission" >"$native_admission/module.sha256"
    development_pins "$tmp/pins" "$native_admission" >"$tmp/native-dev-pins"
    native_hash=$(field "$tmp/native-dev-pins" module_sha256)
    native_note=$(field "$tmp/native-dev-pins" module_note_sha256)
    original_note=$(field "$tmp/pins/pins.txt" module_note_sha256)
    [[ $native_note != "$original_note" ]] || die 'fixture must distinguish loaded and original notes'
    local loaded_root="$tmp/loaded-root"
    mkdir -p "$loaded_root/sys/module/$native_module/notes" "$loaded_root/tmp/wave7-development"
    cp "$native_admission/$native_module.ko" "$loaded_root/tmp/wave7-development/$native_hash.ko"
    cp "$native_admission/module.note" "$loaded_root/sys/module/$native_module/notes/.note.gnu.build-id"
    loaded_fixture() { bash "$remote" coldboot-loaded-artifact-test "$loaded_root" "$native_module" "$original_note" "$@"; }
    loaded_fixture "$native_hash" "$native_note"
    reject loaded_fixture
    reject loaded_fixture "$native_hash" "$original_note"
    reject loaded_fixture "$native_hash"
    printf 'changed\n' >>"$loaded_root/tmp/wave7-development/$native_hash.ko"
    reject loaded_fixture "$native_hash" "$native_note"
    rm "$loaded_root/tmp/wave7-development/$native_hash.ko"
    ln -s "$native_admission/$native_module.ko" "$loaded_root/tmp/wave7-development/$native_hash.ko"
    reject loaded_fixture "$native_hash" "$native_note"
    cp "$tmp/pins/module.note" "$loaded_root/sys/module/$native_module/notes/.note.gnu.build-id"
    loaded_fixture
    reject loaded_fixture "$native_hash" "$native_note"
    printf '%s\n' 'WAVE7 DEVELOPMENT ADMISSION/ONE-SHOT FIXTURE PASS'

    cp -a "$tmp/failed-start" "$tmp/start-fixture"
    cp "$tmp/unexposed-receipt/observation.txt" "$tmp/start-fixture/start.stdout"
    printf 'COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start %s\nCOLD_BOOT_LIVE_LOG_READY\nABOUT_TO_MODPROBE wireless_ath12k_coldboot_native\nCOLD_BOOT_IRQ_SNAPSHOT_PASS post-start %s\nstart_boot_id=%s\nCOLD_BOOT_START_PASS\n' "$fixture_boot" "$fixture_boot" "$fixture_boot" >>"$tmp/start-fixture/start.stdout"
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
    for x in pre-start post-start; do
        sed "/^COLD_BOOT_IRQ_SNAPSHOT_PASS $x /d" "$tmp/start.good" >"$tmp/start-fixture/start.stdout"
        start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
        reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    done
    sed '/^COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start /p' "$tmp/start.good" >"$tmp/start-fixture/start.stdout"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    sed 's/^COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start /COLD_BOOT_IRQ_SNAPSHOT_PASS TEMP /; s/^COLD_BOOT_IRQ_SNAPSHOT_PASS post-start /COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start /; s/^COLD_BOOT_IRQ_SNAPSHOT_PASS TEMP /COLD_BOOT_IRQ_SNAPSHOT_PASS post-start /' "$tmp/start.good" >"$tmp/start-fixture/start.stdout"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
    sed "s/^COLD_BOOT_IRQ_SNAPSHOT_PASS post-start .*/COLD_BOOT_IRQ_SNAPSHOT_PASS post-start 66666666-7777-8888-9999-aaaaaaaaaaaa/" "$tmp/start.good" >"$tmp/start-fixture/start.stdout"
    start_seal "$tmp/start-fixture" >"$tmp/start-fixture/start.sha256"
    reject verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/start-fixture"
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
    local chain_before="$tmp/unexposed-receipt" chain_start="$tmp/start-fixture"
    local chain_running="$tmp/running" chain_diag="$tmp/chain-diagnostic"
    git -C "$here" rev-parse HEAD >"$chain_before/harness-revision"
    observation_seal "$chain_before" >"$chain_before/observation.sha256"
    digest "$chain_before/observation.sha256" >"$chain_start/unexposed.sha256"
    start_seal "$chain_start" >"$chain_start/start.sha256"
    for x in stock.sha256 lease.txt hold.json harness-revision; do
        cp "$chain_before/$x" "$chain_running/$x"
    done
    digest "$chain_start/start.sha256" >"$chain_running/start-evidence.sha256"
    observation_seal "$chain_running" >"$chain_running/observation.sha256"
    diagnose "$tmp/diagnostic-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$chain_before" 30 "$chain_diag"
    local -a chain=("$tmp/pins" "$tmp/stock" "$chain_before" "$chain_start" "$chain_running" "$chain_diag")
    [[ $(measurement_chain "${chain[@]}") == "$(measurement_pins "$tmp/pins" "$chain_running")" ]] ||
        die 'valid archived chain rejected'
    cp "$chain_diag/diagnostic.stdout" "$tmp/chain-diagnostic.good"
    sed -i '/^COLD_BOOT_IRQ_SNAPSHOT_PASS diagnostic /d' "$chain_diag/diagnostic.stdout"
    diagnostic_seal "$chain_diag" >"$chain_diag/diagnostic.sha256"
    reject measurement_chain "${chain[@]}"
    cp "$tmp/chain-diagnostic.good" "$chain_diag/diagnostic.stdout"
    diagnostic_seal "$chain_diag" >"$chain_diag/diagnostic.sha256"
    mv "$chain_diag/diagnostic.stdout" "$tmp/chain-log"
    ln -s "$tmp/chain-log" "$chain_diag/diagnostic.stdout"
    reject measurement_chain "${chain[@]}"
    rm "$chain_diag/diagnostic.stdout"
    mv "$tmp/chain-log" "$chain_diag/diagnostic.stdout"
    printf 'none\n' >"$chain_running/start-evidence.sha256"
    observation_seal "$chain_running" >"$chain_running/observation.sha256"
    reject measurement_chain "${chain[@]}"
    digest "$chain_start/start.sha256" >"$chain_running/start-evidence.sha256"
    observation_seal "$chain_running" >"$chain_running/observation.sha256"
    measurement_chain "${chain[@]}" >/dev/null
    # A coldboot replacement is not a powered diagnostic. Exercise the
    # actual start and observe transactions, then the archived chain.
    cp "$tmp/dev-output" "$tmp/powered-output"
    sed -e 's/^development_profile=powered-idle$/development_profile=coldboot/' \
        -e "s/$dev_module/$native_module/g" -e "s/$dev_hash/$native_hash/g" \
        -e 's/^POWERED_DIAGNOSTIC_COMPLETED$/COLD_BOOT_DEVELOPMENT_START_PASS/' \
        "$tmp/powered-output" >"$tmp/dev-output"
    sed 's/\*coldboot-development-start\*powered-idle\*)/*coldboot-development-start*coldboot*)/' \
        "$tmp/dev-campaign" >"$tmp/native-campaign"
    chmod +x "$tmp/native-campaign"
    start "$tmp/native-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$chain_before" "$tmp/witness" 30 "$tmp/native-start" "$native_admission"
    [[ $(verify_started "$tmp/pins" "$tmp/stock" "$fixture_hold" "$tmp/native-start") == "$fixture_boot" ]] ||
        die 'native replacement start rejected'
    sed "s/^loaded_module_note_sha256=.*/loaded_module_note_sha256=$native_note/" \
        "$chain_running/observation.txt" >"$tmp/native-running-output"
    printf 'loaded_development_sha256=%s\n' "$native_hash" >>"$tmp/native-running-output"
    printf 'ipq5332=/fixture/ipq\nqcn6432=/fixture/qcn\n' >>"$tmp/native-running-output"
    cat >"$tmp/native-observe-campaign" <<'FIXTURE'
#!/bin/bash
set -eu
[ "$1" = hardware-run ] && [ "$4" = ssh ] || exit 99
cat >/dev/null
command=${!#}
hash=$(sed -n 's/^module_sha256=//p' "${0%/*}/native-dev-pins")
note=$(sed -n 's/^module_note_sha256=//p' "${0%/*}/native-dev-pins")
[[ $command == *"coldboot-observe running "* && $command == *" $hash $note" ]] || exit 99
cat "${0%/*}/native-running-output"
FIXTURE
    chmod +x "$tmp/native-observe-campaign"
    observe running "$tmp/native-observe-campaign" fixture "$lease" "$tmp/pins" "$tmp/stock" "$tmp/native-start" "$tmp/native-running"
    local native_values
    native_values=$(measurement_pins "$tmp/pins" "$tmp/native-running")
    [[ $native_values == *" $native_hash $native_note" ]] || die 'replacement measurement missing actual loaded identity'
    local -a native_chain=("$tmp/pins" "$tmp/stock" "$chain_before" "$tmp/native-start" "$tmp/native-running" "$chain_diag")
    [[ $(measurement_chain "${native_chain[@]}") == "$native_values" ]] || die 'native replacement chain rejected'
    cp "$tmp/native-running/observation.txt" "$tmp/native-running-good"
    sed -i "s/^loaded_module_note_sha256=.*/loaded_module_note_sha256=$original_note/" "$tmp/native-running/observation.txt"
    observation_seal "$tmp/native-running" >"$tmp/native-running/observation.sha256"
    reject measurement_pins "$tmp/pins" "$tmp/native-running"
    cp "$tmp/native-running-good" "$tmp/native-running/observation.txt"
    sed -i '/^loaded_development_sha256=/d' "$tmp/native-running/observation.txt"
    observation_seal "$tmp/native-running" >"$tmp/native-running/observation.sha256"
    reject measurement_pins "$tmp/pins" "$tmp/native-running"
    cp "$tmp/native-running-good" "$tmp/native-running/observation.txt"
    sed -i 's/^source=.*/source=4444444444444444444444444444444444444444/' "$tmp/native-running/development-pins.txt"
    observation_seal "$tmp/native-running" >"$tmp/native-running/observation.sha256"
    reject measurement_chain "${native_chain[@]}"
    cp "$tmp/native-dev-pins" "$tmp/native-running/development-pins.txt"
    observation_seal "$tmp/native-running" >"$tmp/native-running/observation.sha256"
    measurement_chain "${native_chain[@]}" >/dev/null
    printf '%s\n' 'WAVE7 NATIVE REPLACEMENT RUNNING/MEASUREMENT FIXTURE PASS'
    cat >"$tmp/ap-phy-info" <<'PHY'
Wiphy phy0
    wiphy index: 0
    Supported interface modes:
         * managed
         * AP
    Band 1:
        Frequencies:
            * 2412.0 MHz [1] (20.0 dBm)
            * 2417.0 MHz [2] (20.0 dBm) (no IR)
            * 2422.0 MHz [3] (disabled)
            * 2427.0 MHz [4] (20.0 dBm) (no 20MHz)
            * 5260.0 MHz [52] (20.0 dBm) (radar detection)
PHY
    bash "$remote" coldboot-ap-channel-test "$tmp/ap-phy-info" phy0 0 2412
    for x in 2417 2422 2427 5260 2432; do
        reject bash "$remote" coldboot-ap-channel-test "$tmp/ap-phy-info" phy0 0 "$x"
    done
    reject bash "$remote" coldboot-ap-channel-test "$tmp/ap-phy-info" phy1 0 2412
    reject bash "$remote" coldboot-ap-channel-test "$tmp/ap-phy-info" phy0 1 2412
    sed 's/\* AP$/\* monitor/; /Band 1:/a\        * AP' "$tmp/ap-phy-info" >"$tmp/ap-phy-no-role"
    reject bash "$remote" coldboot-ap-channel-test "$tmp/ap-phy-no-role" phy0 0 2412
    sed '/2412.0 MHz/p' "$tmp/ap-phy-info" >"$tmp/ap-phy-duplicate"
    reject bash "$remote" coldboot-ap-channel-test "$tmp/ap-phy-duplicate" phy0 0 2412
    cat >"$tmp/ap-reg-info" <<'REG'
global
country PL: DFS-ETSI
phy#0 (self-managed)
country PL: DFS-ETSI
phy#1 (self-managed)
country 00: DFS-UNSET
REG
    bash "$remote" coldboot-ap-country-test "$tmp/ap-reg-info" 0 PL
    reject bash "$remote" coldboot-ap-country-test "$tmp/ap-reg-info" 1 PL
    reject bash "$remote" coldboot-ap-country-test "$tmp/ap-reg-info" 2 PL
    sed 's/phy#0 (self-managed)/phy#0/' "$tmp/ap-reg-info" >"$tmp/ap-reg-unmanaged"
    reject bash "$remote" coldboot-ap-country-test "$tmp/ap-reg-unmanaged" 0 PL
    cat >"$tmp/companion-phy-info" <<'COMPANION_PHY'
Wiphy phy1
    wiphy index: 1
    Supported interface modes:
        * AP
    Frequencies:
        * 2412 MHz [1] (disabled)
        * 5180 MHz [36] (14.0 dBm)
        * 5200 MHz [40] (23.0 dBm) (no IR)
        * 5975 MHz [5] (disabled)
COMPANION_PHY
    bash "$remote" coldboot-ap-channel-test "$tmp/companion-phy-info" phy1 1 5180 companion
    sed 's/ (no IR)//' "$tmp/companion-phy-info" >"$tmp/companion-multiple"
    reject bash "$remote" coldboot-ap-channel-test "$tmp/companion-multiple" phy1 1 5180 companion
    sed 's/\[36\]/[37]/' "$tmp/companion-phy-info" >"$tmp/companion-channel"
    reject bash "$remote" coldboot-ap-channel-test "$tmp/companion-channel" phy1 1 5180 companion
    ap_rf_selection /fixture/qcn /fixture/ipq /fixture/qcn 5180 PL HE20
    reject ap_rf_selection /fixture/ipq /fixture/ipq /fixture/qcn 5180 PL HE20
    reject ap_rf_selection /fixture/qcn /fixture/ipq /fixture/qcn 5180 PL HT20
    reject ap_rf_selection /fixture/qcn /fixture/ipq /fixture/qcn 5180 US HE20
    reject ap_rf_selection /fixture/qcn /fixture/ipq /fixture/qcn 5975 PL HE20
    cat >"$tmp/ap-preflight-campaign" <<'FIXTURE'
#!/bin/bash
set -eu
[ "$1" = hardware-run ] && [ "$4" = ssh ] || exit 99
cat >/dev/null
command=${!#}
hash=$(sed -n 's/^module_sha256=//p' "${0%/*}/native-dev-pins")
note=$(sed -n 's/^module_note_sha256=//p' "${0%/*}/native-dev-pins")
[[ $command == *"coldboot-ap-preflight "* && $command == *" $hash $note phy0 2412 PL" ]] || exit 99
cat "${0%/*}/ap-preflight-output"
FIXTURE
    chmod +x "$tmp/ap-preflight-campaign"
    printf 'ap_preflight_boot=%s\nwiphy_name=phy0\nwiphy_index=0\nphysical_parent=/fixture/ipq\nfrequency_mhz=2412\nwidth_mhz=20\ncountry=PL\nchannel_observation=* 2412 MHz [1] (20.0 dBm)\nCOLD_BOOT_AP_PREFLIGHT_PASS\n' "$fixture_boot" >"$tmp/ap-preflight-output"
    ap_preflight "$tmp/ap-preflight-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" phy0 2412 PL "$tmp/ap-preflight"
    [[ $(cat "$tmp/ap-preflight/status") == observed-ap-preflight ]] || die 'valid preflight rejected'
    (cd "$tmp/ap-preflight"; sha256sum -c preflight.sha256 >/dev/null)
    sed -i 's/^country=PL$/country=00/' "$tmp/ap-preflight-output"
    reject ap_preflight "$tmp/ap-preflight-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" phy0 2412 PL "$tmp/ap-preflight-wrong"
    [[ $(cat "$tmp/ap-preflight-wrong/status") == incomplete ]] || die 'foreign AP preflight admitted'
    printf '%s\n' 'WAVE7 READ-ONLY AP PREFLIGHT FIXTURE PASS'

    # Real host transaction, simulated transport; inspect the exact
    # script sent over stdin, never log it or include it in the receipt.
    cat >"$tmp/ap-credentials.json" <<'CREDENTIAL_TEST'
{"ssid":"fixture $HOME\nAP_CREDENTIALS_JSON\n","key":"synthetic-fixture-key$(echo literal)"}
CREDENTIAL_TEST
    chmod 600 "$tmp/ap-credentials.json"
    cat >"$tmp/ap-configure-campaign" <<'FIXTURE'
#!/bin/bash
set -euo pipefail
[[ $1 == hardware-run && $4 == ssh && ${!#} == *"coldboot-ap-configure "* ]] || exit 99
root=${0%/*}
script=$(cat)
# Credential JSON is transported in the script body, not the argv or log.
! [[ $* == *synthetic-fixture-key* ]] || exit 99
grep -Fxq 'ap_credentials() {' <<<"$script" || exit 99
grep -Fxq 'ap_config_program() {' <<<"$script" || exit 99
credentials=$(awk '/^ap_credentials\(\) \{/ {inside=1} inside {print} /^}$/ && inside {exit}' <<<"$script")
[[ $(printf '%s\n' "$credentials" ap_credentials | sh -eu) == "$(jq -ac . "$root/ap-credentials.json")" ]] || exit 99
# The actual selection is checked by the host and by the target.
[[ ${!#} == *" phy0 2412 PL HT20 "* ]] || exit 99
printf 'called\n' >>"$root/ap-configure-calls"
cat "$root/ap-configure-output"
[[ ! -e $root/ap-configure-fail ]] || exit 7
FIXTURE
    chmod +x "$tmp/ap-configure-campaign"
    {
        printf 'boot_id=%s\ninterface=wave7-diag-ap0\nrole=AP\nwiphy_name=phy0\nwiphy_index=0\nphysical_parent=/fixture/ipq\nfrequency_mhz=2412\nwidth_mhz=20\nchannel=1\ncountry=PL\nhtmode=HT20\nmac=02:12:34:56:78:9a\nmode=diagnostic-ram\nifindex=17\nwdev=0x1\nwired_port=lan1\nipq5332=/fixture/ipq\nqcn6432=/fixture/qcn\n' "$fixture_boot"
        printf 'kernel_note_sha256=%s\nmodule_note_sha256=%s\npayload_sha256=%s\nkernel_release=%s\nmodule=%s\n' \
            "$(field "$tmp/pins/pins.txt" kernel_note_sha256)" "$(field "$tmp/native-running/observation.txt" loaded_module_note_sha256)" \
            "$(field "$tmp/pins/pins.txt" payload_sha256)" "$(field "$tmp/pins/pins.txt" release)" "$(field "$tmp/pins/pins.txt" module)"
        printf 'loaded_development_sha256=%s\n' "$native_hash"
        printf 'ap_config_binding=matched\nCOLD_BOOT_AP_CONFIGURE_PASS\n'
    } >"$tmp/ap-configure-output"
    ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" HT20 "$tmp/ap-credentials.json" "$tmp/ap-configured"
    [[ $(cat "$tmp/ap-configured/status") == observed-ap-configured ]] || die 'valid AP configuration receipt rejected'
    receipt_sealed ap_configure_seal "$tmp/ap-configured" configure.sha256 || die 'AP attempt seal mismatch'
    local -a config_chain=("$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/ap-configured")
    local original_identity
    original_identity=$(ap_configured_identity "${config_chain[@]}") || die 'valid configured AP chain rejected'
    [[ $original_identity == "$(ap_identity_key "$tmp/ap-configure-output")" ]] || die 'configured AP projection differs'
    [[ ! -e $tmp/ap-configured/wpa_group_rekey.txt ]] || die 'default AP receipt changed legacy file set'
    jq -c '. + {wpa_group_rekey:30}' "$tmp/ap-credentials.json" >"$tmp/ap-credentials-rekey.json"
    chmod 600 "$tmp/ap-credentials-rekey.json"
    cp "$tmp/ap-credentials.json" "$tmp/ap-credentials-default.json"
    cp "$tmp/ap-credentials-rekey.json" "$tmp/ap-credentials.json"
    printf 'wpa_group_rekey=30\n' >>"$tmp/ap-configure-output"
    ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" \
        "$tmp/ap-preflight" HT20 "$tmp/ap-credentials-rekey.json" "$tmp/ap-configured-rekey"
    [[ $(cat "$tmp/ap-configured-rekey/wpa_group_rekey.txt") == 30 &&
       $(ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/ap-configured-rekey" | \
            rg -Fx 'wpa_group_rekey=30') == wpa_group_rekey=30 ]] || die 'opt-in group rekey was not pinned'
    receipt_sealed ap_configure_seal "$tmp/ap-configured-rekey" configure.sha256 || die 'rekey AP attempt seal mismatch'
    cp "$tmp/ap-credentials-default.json" "$tmp/ap-credentials.json"
    sed -i '/^wpa_group_rekey=30$/d' "$tmp/ap-configure-output"
    cp -a "$tmp/ap-configured-rekey" "$tmp/config-rekey-removed"
    rm "$tmp/config-rekey-removed/wpa_group_rekey.txt"
    ap_configure_seal "$tmp/config-rekey-removed" >"$tmp/config-rekey-removed/configure.sha256"
    reject ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/config-rekey-removed"
    cp -a "$tmp/ap-configured" "$tmp/config-rekey-inserted"
    printf '30\n' >"$tmp/config-rekey-inserted/wpa_group_rekey.txt"
    ap_configure_seal "$tmp/config-rekey-inserted" >"$tmp/config-rekey-inserted/configure.sha256"
    reject ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/config-rekey-inserted"
    cp -a "$tmp/ap-configured-rekey" "$tmp/config-rekey-disagrees"
    printf '60\n' >"$tmp/config-rekey-disagrees/wpa_group_rekey.txt"
    ap_configure_seal "$tmp/config-rekey-disagrees" >"$tmp/config-rekey-disagrees/configure.sha256"
    reject ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/config-rekey-disagrees"
    # A seal protects bytes, not semantic provenance; also exercise
    # consistently resealed foreign/incomplete receipts.
    local variant
    for variant in hold selection rekey-selection boot replacement parent radio-group missing-wdev duplicate-ifindex missing-binding wrong-binding failed; do
        cp -a "$tmp/ap-configured" "$tmp/config-$variant"
        case "$variant" in
            hold) jq -c '.owner="foreign"' "$tmp/ap-configured/hold.json" >"$tmp/config-$variant/hold.json" ;;
            selection) printf '%064d\n' 0 >"$tmp/config-$variant/selection.sha256" ;;
            rekey-selection) printf '60\n' >"$tmp/config-$variant/wpa_group_rekey.txt" ;;
            boot) sed -i 's/^boot_id=.*/boot_id=abcdefab-1234-1234-1234-123456789abc/' "$tmp/config-$variant/configure.txt" ;;
            replacement) sed -i '/^loaded_development_sha256=/d' "$tmp/config-$variant/configure.txt" ;;
            parent) sed -i 's|^physical_parent=.*|physical_parent=/fixture/qcn|' "$tmp/config-$variant/configure.txt" ;;
            radio-group) sed -i 's|^qcn6432=.*|qcn6432=/foreign|' "$tmp/config-$variant/configure.txt" ;;
            missing-wdev) sed -i '/^wdev=/d' "$tmp/config-$variant/configure.txt" ;;
            duplicate-ifindex) printf 'ifindex=17\n' >>"$tmp/config-$variant/configure.txt" ;;
            missing-binding) sed -i '/^ap_config_binding=/d' "$tmp/config-$variant/configure.txt" ;;
            wrong-binding) sed -i 's/^ap_config_binding=.*/ap_config_binding=unmatched/' "$tmp/config-$variant/configure.txt" ;;
            failed) printf '7\n' >"$tmp/config-$variant/remote.rc" ;;
        esac
        ap_configure_seal "$tmp/config-$variant" >"$tmp/config-$variant/configure.sha256"
        reject ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/config-$variant"
    done
    reject ap_configured_identity "$tmp/pins" "$tmp/running" "$tmp/ap-preflight" "$tmp/ap-configured"
    reject ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight-wrong" "$tmp/ap-configured"
    cp -a "$tmp/ap-configured" "$tmp/config-replaced"
    sed -i 's/^wdev=.*/wdev=0x2/' "$tmp/config-replaced/configure.txt"
    ap_configure_seal "$tmp/config-replaced" >"$tmp/config-replaced/configure.sha256"
    [[ $(ap_configured_identity "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" "$tmp/config-replaced") != "$original_identity" ]] ||
        die 'replacement WDEV not represented in AP identity'
    printf '%s\n' 'WAVE7 CONFIGURED AP RECEIPT JOIN FIXTURE PASS'

    # Exercise the actual outer proof plus shared negotiated-security
    # measurement. All remote observations are fixture transport; the
    # mock cannot fall through to a real SSH implementation.
    local proof_bin="$tmp/proof-bin" proof_lease
    mkdir "$proof_bin"
    mkdir "$(dirname "$(dirname "$lease")")/lease.traffic"
    proof_lease="$(dirname "$(dirname "$lease")")/lease.traffic/lease.txt"
    sed 's/^devices=Wave7$/devices=Wave7,Wyse/' "$lease" >"$proof_lease"
    printf '%s\n' "$original_identity" >"$proof_bin/identity"
    cat >"$proof_bin/ssh" <<'SSH_FIXTURE'
#!/bin/bash
set -euo pipefail
root=${0%/*}
command=${!#}
script=$(cat)
case "$command" in
    *"coldboot-ap-active-identity "*)
        [[ $command == *" wave7-diag-ap0 phy0 2412 PL" ]] || exit 99
        printf 'capture\n' >>"$root/calls"
        n=$(grep -c '^capture$' "$root/calls")
        case "$(cat "$root/scenario"):$n" in
            wrong-before:1|wrong-after:2) sed 's/^wdev=.*/wdev=0x2/' "$root/identity" ;;
            unbound-before:1|unbound-after:2) sed '/^ap_config_binding=/d' "$root/identity" ;;
            *) cat "$root/identity" ;;
        esac
        ;;
    *"bash -s -- preflight redox-lab-peer-"*)
        printf 'preflight\n' >>"$root/calls"
        [[ ! -e $root/associated ]]
        printf 'wired=2: eno1 10.1.0.221/16\n'
        ;;
    *"bash -s -- prepare redox-lab-peer-"*)
        printf 'prepare\n' >>"$root/calls"
        touch "$root/associated"
        printf 'WYSE LAB PEER PREPARED\n'
        ;;
    *"bash -s -- restore redox-lab-peer-"*)
        printf 'restore\n' >>"$root/calls"
        rm "$root/associated"
        printf 'wired=2: eno1 10.1.0.221/16\nWYSE LAB PEER RESTORED\n'
        ;;
    *)
        [[ -e $root/associated ]] || exit 99
        printf 'measure\n' >>"$root/calls"
        if [[ $script == *'wireless_module_inventory /proc/modules'* ]]; then
            printf 'fixture inventory\n'
        elif [[ $script == *'station get'* ]]; then
            if [[ $command == *'sh -s -- wave7-diag-ap0 '* ]]; then
                printf 'Station 02:12:34:56:78:9b (on wave7-diag-ap0)\n'
            elif [[ $command == *'bash -s -- wlp2s0 '* ]]; then
                printf 'Station 02:12:34:56:78:9a (on wlp2s0)\n'
            else exit 99; fi
            printf '\tauthorized: yes\n\tauthenticated: yes\n\tassociated: yes\n\tMFP: yes\n'
        elif [[ $script == *'wpa_cli'* ]]; then
            printf 'bssid=02:12:34:56:78:9a\naddress=02:12:34:56:78:9b\nfreq=2412\nwpa_state=COMPLETED\nkey_mgmt=SAE\npairwise_cipher=CCMP\ngroup_cipher=CCMP\n'
        elif [[ $script == *'iw dev "$1" link'* ]]; then
            printf 'Connected to 02:12:34:56:78:9a (on wlp2s0)\n\tfreq: 2412\n'
        elif [[ $script == *'iw dev "$1" info'* ]]; then
            if [[ $command == *'sh -s -- wave7-diag-ap0' ]]; then
                printf 'Interface wave7-diag-ap0\n\tifindex 17\n\twdev 0x1\n\taddr 02:12:34:56:78:9a\n\ttype AP\n\twiphy 0\n'
            elif [[ $command == *'bash -s -- wlp2s0'* ]]; then
                printf 'Interface wlp2s0\n\tifindex 71\n\twdev 0x9\n\taddr 02:12:34:56:78:9b\n\ttype managed\n\twiphy 1\n'
            else exit 99; fi
            printf '\tchannel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz\n'
        else
            printf 'unexpected fixture command: %s\n' "$command" >&2
            exit 99
        fi
        ;;
esac
SSH_FIXTURE
    chmod +x "$proof_bin/ssh"
    local scenario proof_output proof_status
    for scenario in success wrong-before wrong-after unbound-before unbound-after; do
        printf '%s\n' "$scenario" >"$proof_bin/scenario"
        : >"$proof_bin/calls"
        proof_output="$tmp/proof-$scenario"
        local -a proof_args=(coldboot-lab-check "$proof_output" "$proof_lease"
            "${config_chain[@]}" none wave7-diag-ap0 wlp2s0 02:12:34:56:78:9a 2412 20 SAE CCMP CCMP yes)
        if [[ $scenario == success ]]; then
            PATH="$proof_bin:$PATH" "$here/wave7-native-proof.sh" "${proof_args[@]}" >"$tmp/proof-$scenario.log" 2>&1 ||
                { cat "$tmp/proof-$scenario.log"; die 'configured AP outer proof fixture failed'; }
            proof_status='diagnostic-checked'
        else
            if PATH="$proof_bin:$PATH" "$here/wave7-native-proof.sh" "${proof_args[@]}" >"$tmp/proof-$scenario.log" 2>&1; then
                die "accepted $scenario AP owner"
            fi
            proof_status=incomplete
        fi
        local -a proof_results=("$proof_output"/wave7-coldboot-check-*)
        [[ ${#proof_results[@]} == 1 && $(cat "${proof_results[0]}/status") == "$proof_status" ]] ||
            die "incorrect $scenario proof status"
        [[ ! -e $proof_bin/associated ]] || die 'fixture peer not restored'
        case "$scenario" in
            success)
                cmp -s "${proof_results[0]}/configured-identity.txt" "$proof_bin/identity" ||
                    die 'configured identity not retained'
                rg -Fxq restore "$proof_bin/calls" || die 'successful peer not restored'
                sha256sum -c --status "${proof_results[0]}/native-proof-inputs.sha256"
                ;;
            wrong-before|unbound-before)
                [[ $(cat "$proof_bin/calls") == capture ]] ||
                    die 'wrong initial WDEV reached peer mutation'
                rg -Fq 'live AP differs from original configuration' "$tmp/proof-$scenario.log"
                ;;
            wrong-after|unbound-after)
                rg -Fxq restore "$proof_bin/calls" || die 'failed proof skipped peer restoration'
                rg -Fq 'native AP owner changed during measurement' "$tmp/proof-$scenario.log"
                ;;
        esac
    done
    printf '%s\n' 'WAVE7 CONFIGURED AP OUTER MEASUREMENT FIXTURE PASS'


    if rg -q 'synthetic-fixture-key' "$tmp/ap-configured"; then die 'credential entered AP receipt'; fi
    # An interrupted or inconsistent observation remains incomplete;
    # invalid earlier evidence never reaches the transport.
    touch "$tmp/ap-configure-fail"
    reject ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" HT20 "$tmp/ap-credentials.json" "$tmp/ap-configure-failed"
    [[ $(cat "$tmp/ap-configure-failed/remote.rc") == 7 && $(cat "$tmp/ap-configure-failed/status") == incomplete ]] || die 'failed AP attempt accepted'
    receipt_sealed ap_configure_seal "$tmp/ap-configure-failed" configure.sha256 || die 'failed AP attempt not retained'
    rm "$tmp/ap-configure-fail"
    sed -i 's/^wiphy_index=0$/wiphy_index=1/' "$tmp/ap-configure-output"
    reject ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" HT20 "$tmp/ap-credentials.json" "$tmp/ap-configure-foreign"
    [[ $(cat "$tmp/ap-configure-foreign/status") == incomplete ]] || die 'foreign AP accepted'
    reject ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight-wrong" HT20 "$tmp/ap-credentials.json" "$tmp/ap-configure-no-preflight"
    [[ ! -e $tmp/ap-configure-no-preflight ]] || die 'invalid AP preflight reached mutation'
    cp -a "$tmp/ap-preflight" "$tmp/ap-preflight-corrupt"
    printf 'changed\n' >>"$tmp/ap-preflight-corrupt/preflight.txt"
    reject ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight-corrupt" HT20 "$tmp/ap-credentials.json" "$tmp/ap-configure-corrupt"
    local invalid_rekey
    for invalid_rekey in '"30"' '30.5' true null 29 86401; do
        printf '{"ssid":"fixture","key":"synthetic-fixture-key","wpa_group_rekey":%s}\n' "$invalid_rekey" >"$tmp/ap-invalid-rekey.json"
        chmod 600 "$tmp/ap-invalid-rekey.json"
        reject ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" \
            "$tmp/ap-preflight" HT20 "$tmp/ap-invalid-rekey.json" "$tmp/ap-configure-invalid-rekey"
        [[ ! -e $tmp/ap-configure-invalid-rekey ]] || die 'invalid group rekey reached receipt creation'
    done
    chmod 644 "$tmp/ap-credentials.json"
    reject ap_configure "$tmp/ap-configure-campaign" fixture "$lease" "$tmp/pins" "$tmp/native-running" "$tmp/ap-preflight" HT20 "$tmp/ap-credentials.json" "$tmp/ap-configure-public-secret"
    [[ $(wc -l <"$tmp/ap-configure-calls") == 4 ]] || die 'invalid AP attempt reached transport'
    printf '%s\n' 'WAVE7 AP CONFIGURATION RECEIPT FIXTURE PASS'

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
    printf 'diagnostic-restored\n' >"$recovery/status"
    digest "$tmp/stock/stock.txt" >"$recovery/original-stock.sha256"
    printf '%s\n' "$fixture_boot" >"$recovery/diagnostic-boot.txt"
    printf '%s\n' "$fixture_hold" >"$recovery/hold.json"
    restore_seal "$recovery" >"$recovery/restoration.sha256"
    receipt_sealed restore_seal "$recovery" restoration.sha256 || die 'restoration seal rejected'
    [[ $(nand_restored_boot "$tmp/stock" "$recovery" "$fixture_hold") == 33333333-4444-5555-6666-777777777777 ]] || die 'valid restored boot rejected'
    reject nand_restored_boot "$tmp/stock" "$recovery" changed-hold
    printf 'changed\n' >>"$recovery/power-evidence"
    reject receipt_sealed restore_seal "$recovery" restoration.sha256
    reject nand_restored_boot "$tmp/stock" "$recovery" "$fixture_hold"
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
    # New diagnostic images must actually contain the corrected automatic
    # boot policy. The live manifest binds both file bytes and enable link.
    local policy_root="$tmp/policy-root" sysctl_path service_path
    mkdir -p "$policy_root"/etc/{sysctl.d,rc.d,init.d}
    sysctl_path="$policy_root/etc/sysctl.d/99-wave7-coldboot.conf"
    service_path="$policy_root/etc/rc.d/S99wave7-firstboot-failsafe"
    printf 'fixture init script\n' >"$policy_root/etc/init.d/wave7-firstboot-failsafe"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    printf 'kernel.panic=0\n' >"$sysctl_path"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    ln -s ../init.d/wave7-firstboot-failsafe "$service_path"
    bash "$remote" coldboot-policy-manifest "$policy_root" >"$tmp/policy-manifest"
    rg -Fx 'symlink etc/rc.d/S99wave7-firstboot-failsafe -> ../init.d/wave7-firstboot-failsafe' "$tmp/policy-manifest" >/dev/null
    printf 'kernel.panic=3\n' >"$sysctl_path"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    printf 'kernel.panic=0\n' >"$sysctl_path"
    mv "$sysctl_path" "$sysctl_path.real"
    ln -s 99-wave7-coldboot.conf.real "$sysctl_path"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    rm "$sysctl_path"
    mv "$sysctl_path.real" "$sysctl_path"
    rm "$service_path"
    cp "$policy_root/etc/init.d/wave7-firstboot-failsafe" "$service_path"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    rm "$service_path"
    ln -s ../init.d/./wave7-firstboot-failsafe "$service_path"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    rm "$service_path"
    ln -s ../init.d/wave7-firstboot-failsafe "$service_path"
    bash "$remote" coldboot-policy-manifest "$policy_root" | cmp -s - "$tmp/policy-manifest"
    local ap_profile="$policy_root/lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin"
    local ap_selector="$policy_root/etc/wave7/native-radio-firmware-ap.sha256"
    local ap_helper="$policy_root/lib/functions/wave7-native-ap.sh"
    mkdir -p "${ap_profile%/*}" "${ap_selector%/*}" "${ap_helper%/*}"
    (
        # Verify the exact modinfo record boundary independently of Kbuild.
        modinfo() { [[ $1 == -F && $2 == wave7_rf_sha256 ]] && cat "$3"; }
        : >"$tmp/module-rf"
        module_rf_pin "$policy_root" "$tmp/module-rf"
        printf '%s\n' "$rf_hash" >"$tmp/module-rf"
        reject module_rf_pin "$policy_root" "$tmp/module-rf"
        truncate -s 76 "$ap_profile"
        reject bash "$remote" coldboot-policy-manifest "$policy_root"
        reject module_rf_pin "$policy_root" "$tmp/module-rf"
        digest "$ap_profile" >"$tmp/module-rf"
        module_rf_pin "$policy_root" "$tmp/module-rf" | grep -Fxq "wave7_rf_sha256=$(digest "$ap_profile")"
        digest "$ap_profile" >>"$tmp/module-rf"
        reject module_rf_pin "$policy_root" "$tmp/module-rf"
    )
    printf '%s  IPQ5332/hw1.0/wave7-rf-v1.bin\n' "$(digest "$ap_profile")" >"$ap_selector"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    printf 'helper fixture\n' >"$ap_helper"
    bash "$remote" coldboot-policy-manifest "$policy_root" >"$tmp/policy-ap"
    (cat "$tmp/policy-manifest"; cd "$policy_root"; sha256sum etc/wave7/native-radio-firmware-ap.sha256) |
        cmp -s - "$tmp/policy-ap"
    local -a waveform=(bash "$remote" coldboot-ap-waveform "$policy_root")
    reject "${waveform[@]}" 2412 PL HT20
    printf 'W7RF\001\001\001\000PL\000\000' | dd of="$ap_profile" conv=notrunc status=none
    reject "${waveform[@]}" 2412 PL HT20
    printf '%s  IPQ5332/hw1.0/wave7-rf-v1.bin\n' "$(digest "$ap_profile")" >"$ap_selector"
    "${waveform[@]}" 2412 PL HT20
    reject "${waveform[@]}" 2412 PL HE20
    reject "${waveform[@]}" 2412 US HT20
    reject "${waveform[@]}" 2417 PL HT20
    printf 'W7RF\001\002\015\000PL\000\000' | dd of="$ap_profile" conv=notrunc status=none
    printf '%s  IPQ5332/hw1.0/wave7-rf-v1.bin\n' "$(digest "$ap_profile")" >"$ap_selector"
    "${waveform[@]}" 2472 PL HE20
    "${waveform[@]}" 2472 PL HT20
    reject "${waveform[@]}" 2472 PL HE40
    printf 'W7RF\002\002\015\000PL\000\000' | dd of="$ap_profile" conv=notrunc status=none
    printf '%s  IPQ5332/hw1.0/wave7-rf-v1.bin\n' "$(digest "$ap_profile")" >"$ap_selector"
    reject "${waveform[@]}" 2472 PL HE20
    printf 'W7RF\002\002\001\000PL\000\000' | dd of="$ap_profile" conv=notrunc status=none
    printf '%s  IPQ5332/hw1.0/wave7-rf-v1.bin\n' "$(digest "$ap_profile")" >"$ap_selector"
    "${waveform[@]}" 2412 PL HT20
    "${waveform[@]}" 2412 PL HE20
    reject "${waveform[@]}" 2412 PL HE40
    reject "${waveform[@]}" 2412 DE HT20
    truncate -s 75 "$ap_profile"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    truncate -s 76 "$ap_profile"
    printf '\n' >>"$ap_selector"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    printf 'W7RF\003\002\044\001PL\123\000W7\001\001' >"$ap_profile"
    truncate -s 84 "$ap_profile"
    printf '%s  IPQ5332/hw1.0/wave7-rf-v1.bin\n' "$(digest "$ap_profile")" >"$ap_selector"
    [[ $(bash "$remote" coldboot-ap-record-kind "$ap_profile") == companion ]]
    "${waveform[@]}" 5180 PL HE20
    reject "${waveform[@]}" 5180 PL HT20
    reject "${waveform[@]}" 5180 US HE20
    reject "${waveform[@]}" 5200 PL HE20
    reject "${waveform[@]}" 5975 PL HE20
    reject "${waveform[@]}" 2412 PL HE20
    truncate -s 76 "$ap_profile"
    reject bash "$remote" coldboot-ap-record-kind "$ap_profile"
    rm "$ap_helper" "$ap_selector" "$ap_profile"
    ln -s invalid "$ap_helper"
    reject bash "$remote" coldboot-policy-manifest "$policy_root"
    rm "$ap_helper"
    bash "$remote" coldboot-policy-manifest "$policy_root" | cmp -s - "$tmp/policy-manifest"
    # The actual shell wrapper must subscribe before invoking its
    # callback, preserve emitted records and stop only its own readers.
    sed '/^case "${1:-}" in$/,$d' "$remote" >"$tmp/live-log-functions"
    # Run the actual read-only snapshot function on a synthetic procfs.
    local irq_proc="$tmp/irq-proc"
    mkdir -p "$irq_proc/sys/kernel/random"
    printf '%s\n' "$fixture_boot" >"$irq_proc/sys/kernel/random/boot_id"
    printf '12.34 56.78\n' >"$irq_proc/uptime"
    printf '           CPU0       CPU1\n 42:          1          2    GICv3  42 Level  ce0\n' >"$irq_proc/interrupts"
    printf '           CPU0       CPU1\n   NET_RX:          3          4\n' >"$irq_proc/softirqs"
    cat >"$tmp/irq-fixture" <<'IRQ_FIXTURE'
#!/usr/bin/env bash
set -euo pipefail
source "$1"
coldboot_irq_snapshot "$2" "$3" "$4"
IRQ_FIXTURE
    bash "$tmp/irq-fixture" "$tmp/live-log-functions" "$fixture_boot" pre-start "$irq_proc" >"$tmp/irq-pre"
    rg -Fx "COLD_BOOT_IRQ_SNAPSHOT_PASS pre-start $fixture_boot" "$tmp/irq-pre" >/dev/null
    rg -Fx ' 42:          1          2    GICv3  42 Level  ce0' "$tmp/irq-pre" >/dev/null
    rg -Fx '   NET_RX:          3          4' "$tmp/irq-pre" >/dev/null
    reject bash "$tmp/irq-fixture" "$tmp/live-log-functions" 66666666-7777-8888-9999-aaaaaaaaaaaa post-start "$irq_proc"
    : >"$irq_proc/softirqs"
    reject bash "$tmp/irq-fixture" "$tmp/live-log-functions" "$fixture_boot" diagnostic "$irq_proc"
    if rg -q '^COLD_BOOT_IRQ_SNAPSHOT_PASS' "$tmp/rejected"; then die 'empty counter capture admitted'; fi
    rm "$irq_proc/interrupts"
    reject bash "$tmp/irq-fixture" "$tmp/live-log-functions" "$fixture_boot" diagnostic "$irq_proc"
    if rg -q '^COLD_BOOT_IRQ_SNAPSHOT_PASS' "$tmp/rejected"; then die 'incomplete counter capture admitted'; fi
    cat >"$tmp/live-log-fixture" <<'LOG_FIXTURE'
#!/usr/bin/env bash
set -euo pipefail
source "$1"
root=$2
mode=$3
logread() {
    [[ $* == '-f -l 1' ]] || return 99
    [[ $mode != no-subscription ]] || return 1
    printf 'kernel: fixture initial record\n'
    IFS= read -r event <"$root/event"
    printf 'kernel: %s\n' "$event"
    printf 'written\n' >"$root/ack"
    # Block until the wrapper terminates this subscription.
    IFS= read -r unused <"$root/stop"
}
insert() {
    printf 'insertion\n' >"$root/inserted"
    printf 'ABOUT_TO_MODPROBE wireless_ath12k_coldboot_native\n'
    printf 'fixture probe event\n' >"$root/event"
    IFS= read -r ack <"$root/ack"
    [[ $ack == written ]]
    [[ $mode != failed-insertion ]] || return 7
}
coldboot_live_log insert
LOG_FIXTURE
    local mode log_root code
    for mode in success failed-insertion no-subscription; do
        log_root="$tmp/live-log-$mode"
        mkdir "$log_root"
        mkfifo "$log_root/event" "$log_root/ack" "$log_root/stop"
        code=0
        timeout 15s bash "$tmp/live-log-fixture" "$tmp/live-log-functions" "$log_root" "$mode" >"$log_root/stdout" 2>"$log_root/stderr" || code=$?
        if [[ $mode == no-subscription ]]; then
            [[ $code != 0 && $code != 124 && ! -e "$log_root/inserted" ]] ||
                die 'failed log subscription permitted module insertion'
        else
            if [[ $mode == success ]]; then [[ $code == 0 ]] || die 'successful insertion failed'
            else [[ $code == 7 ]] || die 'insertion failure was lost'; fi
            [[ $(cat "$log_root/stdout") == $'COLD_BOOT_LIVE_LOG_READY\nABOUT_TO_MODPROBE wireless_ath12k_coldboot_native' ]] ||
                die 'insertion occurred without prior live log admission'
            rg -Fx 'kernel: fixture initial record' "$log_root/stderr" >/dev/null
            rg -Fx 'kernel: fixture probe event' "$log_root/stderr" >/dev/null
        fi
    done
    nand_io_test "$tmp"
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
    nand-stage) shift; nand_stage "$@" ;;
    nand-arm) shift; nand_arm "$@" ;;
    nand-arm-verify) shift; nand_arm_verify "$@" ;;
    nand-cleanup) shift; nand_cleanup "$@" ;;
    nand-batch-state) shift; nand_batch_state "$@" ;;
    observe) shift; observe "$@" ;;
    start) [[ $# == 10 ]] || usage; shift; start "$@" ;;
    development-start) [[ $# == 11 ]] || usage; shift; start "$@" ;;
    development-pins) [[ $# == 3 ]] || usage; shift; development_pins "$@" ;;
    diagnose) shift; diagnose "$@" ;;
    hold-check)
        [[ $# == 2 ]] || usage
        hold_check "$2"
        ;;
    ap-preflight) shift; ap_preflight "$@" ;;
    ap-configure) shift; ap_configure "$@" ;;
    ap-configured-identity) shift; ap_configured_identity "$@" ;;
    ap-identity-key) shift; ap_identity_key "$@" ;;
    measurement-chain) shift; measurement_chain "$@" ;;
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
