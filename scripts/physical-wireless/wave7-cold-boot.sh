#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Read-only diagnostic evidence. Never start, unbind, reboot or reset a radio.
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
wave7-cold-boot.sh observe unexposed|running CAMPAIGN WORKER LEASE PINS_RECEIPT STOCK_RECEIPT PREVIOUS_OR_none NEW_RECEIPT
wave7-cold-boot.sh restored CAMPAIGN WORKER LEASE STOCK_RECEIPT DIAGNOSTIC_RECEIPT_OR_none NEW_RECEIPT
wave7-cold-boot.sh measurement-pins PINS_RECEIPT RUNNING_RECEIPT
wave7-cold-boot.sh hold-check LEASE
wave7-cold-boot.sh self-test [SCRATCH]

Prepare consumes the exact #272-verified RAM FIT, root, linked kernel
and config. It extracts observation pins; it does not independently
admit an image. Observe reuses those sealed pins and only reads the target.
Neither operation is a cold-reset witness or permission to start.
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
pin_seal() (
    cd "$1"
    sha256sum pins.txt config kernel.note module.note payload.sha256 inputs.sha256 \
        notes/kernel-notes.txt notes/module-notes.txt
)
read_pins() {
    local root=$1 pins="$1/pins.txt" cfg="$1/config" value
    local release module knote modhash mnote confighash payload
    [[ $(cat "$root/status") == observation-pins ]] || die 'observation pins not sealed'
    [[ $(pin_seal "$root") == "$(cat "$root/pins.sha256")" ]] || die 'observation pin seal mismatch'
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
    sha256sum pins.txt pins.sha256 stock.sha256 lease.txt hold.json harness-revision observation.txt observation.stderr
)
observation_policy() {
    [[ $(rg -Fxc 'sysfs_policy=observed-read-only' "$1") == 1 &&
       $(rg -Fxc 'dt_policy=observed-coldboot' "$1") == 1 &&
       $(rg -Fxc 'linux_reboot_policy=observed-disabled' "$1") == 1 ]]
}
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
    if [[ $phase == running ]]; then
        [[ $(cat "$previous/status") == observed-unexposed ]] || die 'original unexposed observation required'
        [[ $(observation_seal "$previous") == "$(cat "$previous/observation.sha256")" ]] ||
            die 'original observation seal mismatch'
        if ! cmp -s "$pins/pins.txt" "$previous/pins.txt" ||
           ! cmp -s "$pins/pins.sha256" "$previous/pins.sha256"; then
            die 'artifact changed after pre-exposure observation'
        fi
        [[ $(digest "$stock/stock.txt") == "$(cat "$previous/stock.sha256")" ]] || die 'stock baseline changed'
        [[ $hold == "$(cat "$previous/hold.json")" ]] || die 'recovery hold changed'
        observation_policy "$previous/observation.txt" || die 'original admission policy missing'
        prior=$(field "$previous/observation.txt" boot_id)
        boot_value "$prior" || die 'invalid original diagnostic boot'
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
       $(field "$out/observation.txt" kernel_note_sha256) == "$knote" &&
       $(field "$out/observation.txt" module_sha256) == "$modhash" &&
       $(field "$out/observation.txt" config_sha256) == "$confighash" &&
       $(field "$out/observation.txt" payload_sha256) == "$payload" &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$out/observation.txt") == 1 ]] || die 'incomplete diagnostic observation'
    if [[ $phase == running ]]; then
        [[ $actual == "$prior" && $(field "$out/observation.txt" loaded_module_note_sha256) == "$mnote" ]] ||
            die 'running diagnostic owner differs'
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
    [[ $(observation_seal "$running") == "$(cat "$running/observation.sha256")" ]] ||
        die 'diagnostic observation seal mismatch'
    if ! cmp -s "$pins/pins.txt" "$running/pins.txt" || ! cmp -s "$pins/pins.sha256" "$running/pins.sha256"; then
        die 'diagnostic artifact differs from running observation'
    fi
    observation_policy "$running/observation.txt" || die 'running diagnostic admission policy missing'
    id=$(field "$running/observation.txt" boot_id)
    stock=$(field "$running/observation.txt" stock_boot_id)
    boot_value "$id" && boot_value "$stock" && [[ $id != "$stock" ]] || die 'invalid original diagnostic boot'
    [[ $(field "$running/observation.txt" phase) == running &&
       $(field "$running/observation.txt" kernel_note_sha256) == "$knote" &&
       $(field "$running/observation.txt" module_sha256) == "$modhash" &&
       $(field "$running/observation.txt" loaded_module_note_sha256) == "$mnote" &&
       $(field "$running/observation.txt" config_sha256) == "$confighash" &&
       $(field "$running/observation.txt" payload_sha256) == "$payload" &&
       $(rg -Fxc COLD_BOOT_OBSERVATION_PASS "$running/observation.txt") == 1 ]] ||
        die 'diagnostic observation does not bind actual artifact'
    printf '%s\n' "$stock $id $release $knote $module $modhash $mnote $confighash $payload"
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
openwrt_revision=1111111111111111111111111111111111111111
wireless_revision=2222222222222222222222222222222222222222
PINS
    printf 'observation-pins\n' >"$tmp/pins/status"
    pin_seal "$tmp/pins" >"$tmp/pins/pins.sha256"
    read_pins "$tmp/pins" >/dev/null
    mkdir "$tmp/running"
    cp "$tmp/pins/pins.txt" "$tmp/pins/pins.sha256" "$tmp/running/"
    for x in stock.sha256 lease.txt hold.json harness-revision observation.stderr; do printf 'fixture\n' >"$tmp/running/$x"; done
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
    restored)
        [[ $# == 7 ]] || usage
        lease_check "$3" "$4"
        diagnostic_boot=none
        if [[ $6 != none ]]; then
            [[ $(cat "$6/status") == observed-unexposed || $(cat "$6/status") == observed-running ]] ||
                die 'original diagnostic observation required'
            [[ $(observation_seal "$6") == "$(cat "$6/observation.sha256")" ]] ||
                die 'original diagnostic observation seal mismatch'
            [[ $(digest "$5/stock.txt") == "$(cat "$6/stock.sha256")" ]] ||
                die 'original stock baseline differs'
            diagnostic_boot=$(field "$6/observation.txt" boot_id)
            boot_value "$diagnostic_boot" || die 'invalid original diagnostic boot'
        fi
        "$here/wave7-smoke.sh" verify-restored "$2" "$3" "$4" "$5" "$7"
        if [[ $(field "$7/stock.txt" boot_id) == "$diagnostic_boot" ]]; then
            printf 'incomplete\n' >"$7/status"
            die 'restored stock still has the diagnostic boot ID'
        fi
        # The shared receipt attests stock identity, not power removal.
        ;;
    prepare) shift; prepare "$@" ;;
    observe) shift; observe "$@" ;;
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
