#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# The caller holds exclusive access to Wyse during physical actions.
set -euo pipefail
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
source "$here/lib.sh"
release=6.18.64-wireless-redox-wyse
stock=7.4.0-rc1-2-cachyos-rc
driver=wireless_mt7925_native
bdf=0000:02:00.0
patch_hash=8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1
ram_hash=23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120

usage() {
    echo "usage: $0 verify-stock|boot|verify-native|exercise|scan|installation|restore BASIS SCRATCH [MODULE]" >&2
    exit 2
}
boot_selection() {
    jq -e --arg selected "$2" '
        (map(select(.isDefault)) | length == 1 and .[0].id=="wifi7-lab.conf") and
        (map(select(.isSelected)) | length == 1 and .[0].id==$selected)
    ' "$1" >/dev/null
}
# Read the first terminal event after a request. Keep the stream open across
# requests so extra completions remain visible to the final count checks.
await_terminal() {
    local expected=$1 event
    while IFS= read -r -t 5 -u "$scan_fd" event; do
        printf '%s\n' "$event" >> "$eventlog"
        case "$event" in
            *"scan finished:"*|*"scan aborted:"*)
                [[ $event == *"scan $expected:"* ]] && return 0
                break ;;
        esac
    done
    cat "$eventlog" >&2
    return 1
}
if [[ ${1:-} == self-test ]]; then
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    cat > "$tmp/boot.json" <<'JSON'
[{"id":"wifi7-lab.conf","isDefault":true,"isSelected":false},
 {"id":"wireless-redox-wyse.conf","isDefault":false,"isSelected":true}]
JSON
    boot_selection "$tmp/boot.json" wireless-redox-wyse.conf
    if boot_selection "$tmp/boot.json" wifi7-lab.conf; then die "Wrong selected entry accepted"; fi
    jq 'map(.isDefault=true)' "$tmp/boot.json" > "$tmp/wrong.json"
    if boot_selection "$tmp/wrong.json" wireless-redox-wyse.conf; then die "Multiple defaults accepted"; fi
    eventlog="$tmp/events"
    exec {scan_fd}<<<$'scan started\nscan finished: 2412\nscan aborted: 5180\nscan aborted: 5955'
    await_terminal finished
    await_terminal aborted
    if await_terminal finished 2>/dev/null; then die "Wrong scan terminal accepted"; fi
    if await_terminal aborted 2>/dev/null; then die "Closed event stream accepted"; fi
    exec {scan_fd}<&-
    [[ $(rg -c 'scan (finished|aborted):' "$eventlog") == 3 ]] || die "Event stream lost"
    echo "WYSE SMOKE SELF-TEST PASS"
    exit
fi
[[ $# == 3 || $# == 4 ]] || usage
action=$1
basis=$(realpath -e "$2")
root=$(realpath -e "$3")
[[ -d $root && -s $basis/physical-qualification.sha256 ]] || die "Missing qualified basis or scratch"
(cd "$basis"; sha256sum -c --status physical-qualification.sha256)
(cd "$basis/native-kernel"; sha256sum -c --status "$basis/native-abi.sha256")
digest() { sha256sum "$1" | cut -d ' ' -f1; }
image_hash=$(digest "$basis/native-kernel/arch/x86/boot/bzImage")
config_hash=$(digest "$basis/native-kernel/.config")
initramfs_hash=$(digest "$basis/installed-boot/initramfs-$release.img")
entry_hash=$(digest "$basis/stage/wireless-redox-wyse.conf")
root_uuid=$(sed -n 's/^root_uuid=//p' "$basis/stage/stock-snapshot.txt")
esp_uuid=$(sed -n 's/^boot_partuuid=//p' "$basis/stage/stock-snapshot.txt")

verify() {
    local expected=$1 selected=$2
    wyse "$expected" "$release" "$stock" "$image_hash" "$initramfs_hash" "$entry_hash" "$root_uuid" "$esp_uuid" "$config_hash" "$bdf" > "$root/$expected-state.txt" <<'REMOTE'
set -euo pipefail
expected=$1
release=$2
stock=$3
test "$(uname -r)" = "$expected"
test "$(uname -m)" = x86_64
test "$(lsblk -dnro UUID "$(findmnt -no SOURCE /)")" = "$7"
test "$(lsblk -dnro PARTUUID "$(findmnt -no SOURCE /boot)")" = "$8"
test "$(sha256sum "/boot/vmlinuz-$release" | cut -d ' ' -f1)" = "$4"
test "$(sha256sum "/boot/initramfs-$release.img" | cut -d ' ' -f1)" = "$5"
test "$(sha256sum /boot/loader/entries/wireless-redox-wyse.conf | cut -d ' ' -f1)" = "$6"
test "$(cat /sys/class/net/eno1/carrier)" = 1
read -r peer _ local_ip _ <<< "$SSH_CONNECTION"
ip route get "$peer" from "$local_ip" | tee /dev/stderr | rg -q ' dev eno1( |$)'
pci="/sys/bus/pci/devices/${10}"
test "$(cat "$pci/vendor")" = 0x14c3
test "$(cat "$pci/device")" = 0x7925
test "$(cat "$pci/subsystem_vendor")" = 0x103c
test "$(cat "$pci/subsystem_device")" = 0x8c38
if test "$expected" = "$release"; then
    test "$(zcat /proc/config.gz | sha256sum | cut -d ' ' -f1)" = "$9"
    test ! -e "$pci/driver"
    for mod in cfg80211 mac80211 mt7925e wireless_mt7925_native wireless_production_test; do
        test ! -d "/sys/module/$mod"
    done
    test ! -d /sys/class/ieee80211 || test -z "$(find /sys/class/ieee80211 -mindepth 1 -maxdepth 1 -print -quit)"
else
    test "$(basename "$(readlink "$pci/driver")")" = mt7925e
fi
printf 'boot_id=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
uname -a
findmnt -no SOURCE,FSTYPE,OPTIONS /
findmnt -no SOURCE,FSTYPE,OPTIONS /boot
lspci -nnk -s "${10}"
ip -br addr
sha256sum "/usr/lib/modules/$stock/build/.config" /boot/loader/loader.conf \
    /boot/loader/entries/wifi7-lab.conf /boot/vmlinuz-linux-cachyos-rc /boot/initramfs-linux-cachyos-rc.img
REMOTE
    rg '^[0-9a-f]{64}  /' "$basis/stage/stock-snapshot.txt" > "$root/expected-stock.sha256"
    rg '^[0-9a-f]{64}  /' "$root/$expected-state.txt" | cmp - "$root/expected-stock.sha256"
    wyse > "$root/$expected-entries.json" <<'REMOTE'
set -eu
bootctl list --json=short
REMOTE
    boot_selection "$root/$expected-entries.json" "$selected"
}
firmware() {
    wyse "$patch_hash" "$ram_hash" "$release" > "$root/firmware.sha256" <<'REMOTE'
set -euo pipefail
release=$3
hash_firmware() {
    local name=$1 expected=$2 actual file
    # Pinned firmware_loader/main.c tries every directory for the raw
    # name, then Zstd, then XZ. A higher-priority override must not escape
    # the exact image hash check.
    local suffix dir
    local -a dirs=(/lib/firmware/updates/"$release" /lib/firmware/updates
        /lib/firmware/"$release" /lib/firmware)
    file=
    for suffix in '' .zst .xz; do
        for dir in "${dirs[@]}"; do
            if test -f "$dir/mediatek/mt7925/$name$suffix"; then
                file="$dir/mediatek/mt7925/$name$suffix"
                break 2
            fi
        done
    done
    test -n "$file"
    case "$file" in
        *.zst) actual=$(zstd -dc "$file" | sha256sum | cut -d ' ' -f1);;
        *.xz) actual=$(xz -dc "$file" | sha256sum | cut -d ' ' -f1);;
        *) actual=$(sha256sum "$file" | cut -d ' ' -f1);;
    esac
    printf '%s  %s\n' "$actual" "$name"
    test "$actual" = "$expected"
}
# The audited firmware tree must be the effective standard firmware path.
test -z "$(cat /sys/module/firmware_class/parameters/path)"
hash_firmware WIFI_MT7925_PATCH_MCU_1_1_hdr.bin "$1"
hash_firmware WIFI_RAM_CODE_MT7925_1_1.bin "$2"
REMOTE
    cat "$root/firmware.sha256"
}

case "$action" in
    verify-stock)
        [[ $# == 3 ]] || usage
        verify "$stock" wifi7-lab.conf
        firmware
        echo "WYSE STOCK AND FIRMWARE VERIFICATION PASS"
        ;;
    boot)
        [[ $# == 3 ]] || usage
        verify "$stock" wifi7-lab.conf
        firmware
        cp "$root/$stock-state.txt" "$root/preboot-stock-state.txt"
        wyse <<'REMOTE'
set -eu
sudo -n bootctl set-oneshot wireless-redox-wyse.conf
sudo -n bootctl status --no-pager
sync
sudo -n systemctl reboot --no-block
REMOTE
        ;;
    verify-native)
        [[ $# == 3 ]] || usage
        verify "$release" wireless-redox-wyse.conf
        test -s "$root/preboot-stock-state.txt"
        test "$(sed -n 's/^boot_id=//p' "$root/$release-state.txt")" != "$(sed -n 's/^boot_id=//p' "$root/preboot-stock-state.txt")"
        firmware
        echo "WYSE NATIVE READY FOR PCI SMOKE"
        ;;
    exercise|scan|installation)
        [[ $# == 4 ]] || usage
        verify "$release" wireless-redox-wyse.conf
        firmware
        module=$(realpath -e "$4")
        [[ $(modinfo -F name "$module") == "$driver" ]] || die "Wrong module"
        vermagic=$(modinfo -F vermagic "$module")
        [[ ${vermagic%% *} == "$release" ]] || die "Wrong module release"
        llvm-readelf -h "$module" > "$root/module-elf.txt"
        rg -q 'Machine:.*X86-64' "$root/module-elf.txt" || die "Wrong module architecture"
        modinfo -F alias "$module" > "$root/module-aliases.txt"
        rg -iq '^pci:v000014c3d00007925' "$root/module-aliases.txt" || die "Missing MT7925 PCI alias"
        # Resolve dependencies from the exact qualified stage, in loader
        # order. Reject install commands and paths outside this inventory.
        dependencies=$(modinfo -F depends "$module")
        : > "$root/dependency-plan.txt"
        IFS=, read -ra deps <<< "$dependencies"
        for dep in "${deps[@]}"; do
            [[ $dep =~ ^[a-zA-Z0-9_]+$ ]] || die "Invalid module dependency"
            modprobe -d "$basis/stage" -S "$release" --show-depends --ignore-install "$dep" >> "$root/dependency-plan.txt"
        done
        awk '!seen[$0]++' "$root/dependency-plan.txt" > "$root/dependency-plan.unique"
        : > "$root/dependency-payloads.txt"
        while read -r op path extra; do
            [[ $op == insmod && -z $extra && $path == "$basis/stage/lib/modules/$release/"* ]] ||
                die "Unexpected dependency resolver action"
            relative=${path#"$basis/stage/lib/modules/$release/"}
            [[ $relative =~ ^[a-zA-Z0-9_./-]+$ && $relative != *..* ]] || die "Invalid dependency path"
            dep_name=$(modinfo -F name "$path")
            [[ $dep_name =~ ^[a-zA-Z0-9_]+$ ]] || die "Invalid dependency identity"
            dep_hash=$(digest "$path")
            rg -Fxq "$dep_hash  ./$relative" "$basis/stage/modules.sha256" ||
                die "Dependency not part of qualified module inventory"
            printf '%s %s %s\n' "$dep_hash" "$dep_name" "$relative" >> "$root/dependency-payloads.txt"
        done < "$root/dependency-plan.unique"
        cat "$root/dependency-payloads.txt"
        deps_hash=$(digest "$root/dependency-payloads.txt")
        hash=$(digest "$module")
        printf '%s  %s\n' "$hash" "$module" > "$root/physical-module.sha256"
        remote=$(wyse <<'REMOTE'
set -eu
basename "$(mktemp -d /tmp/wyse-native-smoke.XXXXXXXX)"
REMOTE
)
        [[ $remote =~ ^wyse-native-smoke\.[a-zA-Z0-9]+$ ]] || die "Invalid remote scratch"
        cleanup_transfer() {
            wyse "$remote" <<'REMOTE'
set -eu
rm -f -- "/tmp/$1/driver.ko" "/tmp/$1/dependencies.txt" "/tmp/$1/scan-events.log"
rmdir -- "/tmp/$1"
REMOTE
        }
        trap cleanup_transfer EXIT
        ssh -o BatchMode=yes acer "ssh -o BatchMode=yes wyse-eth 'cat > /tmp/$remote/driver.ko'" < "$module"
        ssh -o BatchMode=yes acer "ssh -o BatchMode=yes wyse-eth 'cat > /tmp/$remote/dependencies.txt'" < "$root/dependency-payloads.txt"
        {
            declare -f await_terminal
            cat <<'REMOTE'
set -euo pipefail
export LC_ALL=C
module="/tmp/$1/driver.ko"
driver=$3
bdf=$4
pci="/sys/bus/pci/devices/$bdf"
test "$(uname -r)" = "$5"
test "$(sha256sum "$module" | cut -d ' ' -f1)" = "$2"
test "$(sha256sum "/tmp/$1/dependencies.txt" | cut -d ' ' -f1)" = "$6"
release=$5
plan="/tmp/$1/dependencies.txt"
test ! -e "$pci/driver"
test ! -d "/sys/module/$driver"
no_family() {
    local reply
    if reply=$(sudo -n iw phy 2>&1); then
        printf 'Unexpected active family: %s\n' "$reply" >&2
        return 1
    fi
    rg -Fx 'nl80211 not found.' <<< "$reply"
}
no_wiphy() {
    test ! -d /sys/class/ieee80211 ||
        test -z "$(find /sys/class/ieee80211 -mindepth 1 -maxdepth 1 -print -quit)"
}
cursor=$(sudo -n journalctl -k -b -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p')
test -n "$cursor"
loaded=()
monitor=
record_dir=/lib/firmware/wireless-redox
record="$record_dir/wyse-mt7925-installation-v1"
record_owned=no
record_dir_owned=no
cleanup() {
    local rc=$? i
    trap - EXIT
    if [[ -n $monitor ]]; then
        kill "$monitor" 2>/dev/null || true
        wait "$monitor" || true
    fi
    # Never force an unload, or suppress a retained/quarantined owner.
    if test -d "/sys/module/$driver"; then
        if test -L "$pci/driver" &&
            test "$(basename "$(readlink "$pci/driver")")" = "$driver"; then
            printf '%s\n' "$bdf" | sudo -n tee "/sys/bus/pci/drivers/$driver/unbind" >/dev/null || rc=1
        fi
        sudo -n rmmod "$driver" || rc=1
    fi
    for ((i=${#loaded[@]}-1;i>=0;i--)); do
        sudo -n rmmod "${loaded[i]}" || rc=1
    done
    if [[ $record_owned == yes ]]; then
        sudo -n rm -f -- "$record" || rc=1
    fi
    if [[ $record_dir_owned == yes ]]; then
        sudo -n rmdir -- "$record_dir" || rc=1
    fi
    sudo -n journalctl -k -b --after-cursor="$cursor" --no-pager -o cat || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
check_bound() {
    local phy path
    if ! test -L "$pci/driver" || ! test "$(basename "$(readlink "$pci/driver")")" = "$driver"; then
        printf 'Native driver did not bind the PCI function\n' >&2
        return 1
    fi
    local -a phys=(/sys/class/ieee80211/*)
    test "${#phys[@]}" = 1
    test -e "${phys[0]}"
    path=$(realpath "${phys[0]}")
    test -L "${phys[0]}/device"
    test "$(realpath "${phys[0]}/device")" = "$(realpath "$pci")"
    phy=$(basename "$path")
    printf 'PCI_WIPHY %s %s\n' "$bdf" "$phy"
    test "$(cat "${phys[0]}/name")" = "$phy"
    cat "${phys[0]}"/{index,macaddress,addresses}
    sudo -n iw phy "$phy" info
    sudo -n iw dev
    test "$(cat /sys/class/net/eno1/carrier)" = 1
}
no_family
no_wiphy
while read -r hash name relative; do
    file="/usr/lib/modules/$release/$relative"
    test "$(sha256sum "$file" | cut -d ' ' -f1)" = "$hash"
    test "$(modinfo -F name "$file")" = "$name"
    if test -d "/sys/module/$name"; then
        test "$(cat "/sys/module/$name/srcversion")" = "$(modinfo -F srcversion "$file")"
    else
        sudo -n insmod "$file"
        loaded+=("$name")
    fi
    printf 'QUALIFIED_DEPENDENCY %s %s\n' "$name" "$hash"
done < "$plan"
if [[ $7 == installation ]]; then
    # Never overwrite administrator evidence or an effective override.
    test -z "$(cat /sys/module/firmware_class/parameters/path)"
    for dir in /lib/firmware/updates/"$release" /lib/firmware/updates \
        /lib/firmware/"$release" /lib/firmware; do
        for suffix in '' .zst .xz; do
            candidate="$dir/wireless-redox/wyse-mt7925-installation-v1$suffix"
            test ! -e "$candidate" && test ! -L "$candidate"
        done
    done
    test ! -L "$record_dir"
    if [[ ! -d $record_dir ]]; then
        sudo -n mkdir -- "$record_dir"
        record_dir_owned=yes
    fi
    write_record() {
        # The entire test uses only empty (receive-only) records. A malformed
        # input must fail before any device-owned resources are acquired.
        record_owned=yes
        printf '%s\n' "$@" | sudo -n tee "$record" >/dev/null
        sudo -n chmod 0644 "$record"
    }
    rejected_record() {
        local expected=$1 before log
        before=$(sudo -n journalctl -k -b -n 1 --show-cursor --no-pager -o cat |
            sed -n 's/^-- cursor: //p')
        test -n "$before"
        # Registration may succeed even when a particular PCI probe fails.
        sudo -n insmod "$module"
        test ! -e "$pci/driver"
        no_wiphy
        sudo -n rmmod "$driver"
        no_family
        log=$(sudo -n journalctl -k -b --after-cursor="$before" --no-pager -o cat)
        rg -Fq "$expected" <<< "$log"
        if rg -q 'firmware boot and receive-only regulatory transaction acknowledged|probe retained|retirement failed|BUG:|WARNING: CPU:|Oops:|Kernel panic' <<< "$log"; then
            return 1
        fi
    }
    write_record 'wireless-redox-wyse-installation-v1' 'PL invalid 1000 2000'
    rejected_record 'MT7925 installation record malformed or foreign'
    echo MALFORMED_INSTALLATION_REJECTED
    now=$(date +%s%3N)
    write_record 'wireless-redox-wyse-installation-v1' "PL unknown $((now-2000)) $((now-1000))"
    rejected_record 'MT7925 installation record outside validity or invalid'
    echo EXPIRED_INSTALLATION_REJECTED
    write_record 'wireless-redox-wyse-installation-v1' "PL unknown $((now-60000)) $((now+900000))"
    sudo -n cat "$record"
fi
sudo -n insmod "$module"
check_bound
printf 'FIRST_BIND_PASS\n'
if [[ $7 == scan || $7 == installation ]]; then
    eventlog="/tmp/$1/scan-events.log"
    : > "$eventlog"
    coproc SCAN_EVENTS { exec timeout 240s sudo -n stdbuf -oL iw event -t 2>&1; }
    monitor=$SCAN_EVENTS_PID
    exec {scan_fd}<&"${SCAN_EVENTS[0]}"
    phy=$(basename /sys/class/ieee80211/*)
    sudo -n iw phy "$phy" interface add wrscan0 type managed
    sudo -n udevadm settle --timeout=10
    # Use the actual PCI-owned netdev after predictable-name udev rules.
    local_names=("$pci"/net/*)
    test "${#local_names[@]}" = 1
    netdev=$(basename "${local_names[0]}")
    test -d "$pci/net/$netdev"
    test "$netdev" != eno1
    printf 'NATIVE_NETDEV %s\n' "$netdev"
    if sudo -n nmcli -g GENERAL.STATE device show "$netdev"; then
        sudo -n nmcli device set "$netdev" managed no
    fi
    sudo -n ip link set "$netdev" up
    sudo -n iw dev "$netdev" info
    echo NATIVE_INTERFACE_PASS
    if sudo -n iw dev "$netdev" scan freq 2412 ssid TEST_ACTIVE_SCAN_NOT_ADMITTED; then
        echo UNEXPECTED_ACTIVE_SCAN_ACCEPTED >&2
        exit 1
    fi
    echo ACTIVE_SCAN_REJECTED
    # iw scan returns success even for an asynchronous scan abort.
    finish_scan() {
        timeout 15s sudo -n iw dev "$netdev" scan freq "$@" passive
        await_terminal finished
    }
    abort_scan() {
        sudo -n iw dev "$netdev" scan trigger freq 2412 2437 2462 5500 5520 5745 5765 passive
        sudo -n iw dev "$netdev" scan abort
        await_terminal aborted
    }
    finish_scan 2412 2437 2462
    echo NATIVE_SCAN_24_PASS
    finish_scan 5500 5520 5745 5765
    echo NATIVE_SCAN_5_PASS
    finish_scan 5180 5200 5220 5240
    echo NATIVE_SCAN_LOW5_PASS
    finish_scan 5955 5975 5995 6015
    echo NATIVE_SCAN_6_PASS
    sudo -n iw dev "$netdev" scan dump
    abort_scan
    finish_scan 2412
    echo NATIVE_SCAN_CANCEL_RESTART_PASS
    # Exercise more than one seven-bit native sequence space. An abort
    # event must be observed before the next request can be admitted.
    for ((i=1;i<=140;i++)); do
        if (( i % 4 == 0 )); then
            abort_scan
        else
            frequency=2412
            case $((i % 3)) in
                1) frequency=5180;;
                2) frequency=5995;;
            esac
            finish_scan "$frequency"
        fi
        printf 'NATIVE_SCAN_CYCLE %03d PASS\n' "$i"
    done
    kill "$monitor"
    wait "$monitor" || true
    monitor=
    cat <&"$scan_fd" >> "$eventlog"
    exec {scan_fd}<&-
    cat "$eventlog"
    sudo -n ip link set "$netdev" down
    echo NATIVE_SCAN_WRAP_PASS
fi
printf '%s\n' "$bdf" | sudo -n tee "/sys/bus/pci/drivers/$driver/unbind" >/dev/null
test ! -e "$pci/driver"
no_wiphy
printf 'FIRST_UNBIND_PASS\n'
printf '%s\n' "$bdf" | sudo -n tee "/sys/bus/pci/drivers/$driver/bind" >/dev/null
check_bound
printf 'REBIND_PASS\n'
printf '%s\n' "$bdf" | sudo -n tee "/sys/bus/pci/drivers/$driver/unbind" >/dev/null
test ! -e "$pci/driver"
no_wiphy
printf 'SECOND_UNBIND_PASS\n'
sudo -n rmmod "$driver"
test ! -d "/sys/module/$driver"
test ! -e "$pci/driver"
no_wiphy
no_family
test "$(cat /sys/class/net/eno1/carrier)" = 1
printf 'FINAL_UNLOAD_PASS\n'
REMOTE
        } | wyse "$remote" "$hash" "$driver" "$bdf" "$release" "$deps_hash" "$action" 2>&1 | tee "$root/physical-bind.log"
        if [[ $action == scan || $action == installation ]]; then
            for marker in NATIVE_INTERFACE_PASS ACTIVE_SCAN_REJECTED NATIVE_SCAN_24_PASS NATIVE_SCAN_5_PASS NATIVE_SCAN_LOW5_PASS NATIVE_SCAN_6_PASS NATIVE_SCAN_CANCEL_RESTART_PASS NATIVE_SCAN_WRAP_PASS; do
                rg -Fxq "$marker" "$root/physical-bind.log" || die "Missing $marker"
            done
            [[ $(rg -c '^NATIVE_SCAN_CYCLE [0-9]{3} PASS$' "$root/physical-bind.log") == 140 ]] ||
                die "Incomplete scan sequence exercise"
            [[ $(rg -ic 'scan aborted:' "$root/physical-bind.log") == 36 ]] ||
                die "Incorrect terminal abort count"
            [[ $(rg -ic 'scan finished:' "$root/physical-bind.log") == 110 ]] ||
                die "Incorrect terminal completion count"
        fi
        if [[ $action == installation ]]; then
            for marker in MALFORMED_INSTALLATION_REJECTED EXPIRED_INSTALLATION_REJECTED; do
                rg -Fxq "$marker" "$root/physical-bind.log" || die "Missing $marker"
            done
            [[ $(rg -c 'MT7925 installation record accepted: 0 spectral ranges' "$root/physical-bind.log") == 2 ]] ||
                die "Explicit record was not consumed by both physical probes"
        fi
        for marker in FIRST_BIND_PASS FIRST_UNBIND_PASS REBIND_PASS SECOND_UNBIND_PASS FINAL_UNLOAD_PASS; do
            rg -Fxq "$marker" "$root/physical-bind.log" || die "Missing $marker"
        done
        [[ $(rg -c 'MT7925 native firmware boot and receive-only regulatory transaction acknowledged' "$root/physical-bind.log") == 2 ]] ||
            die "Missing firmware transaction receipts"
        [[ $(rg -c 'MT7925 native retired: .*faulted false' "$root/physical-bind.log") == 2 ]] ||
            die "Missing retirement receipts"
        if rg -q 'terminal quarantine|retirement failed|probe failed|probe retained|retained native device|containment requested|BUG:|WARNING: CPU:|Oops:|Kernel panic|I/O error, dev' "$root/physical-bind.log"; then
            die "Native driver or kernel fault"
        fi
        echo "WYSE NATIVE PCI FIRMWARE BIND REBIND UNLOAD PASS"
        ;;
    restore)
        [[ $# == 3 ]] || usage
        # A normal reboot consumes no new selector; the permanent stock
        # entry must still be the default. Do not force module removal.
        wyse > "$root/pre-restore-entries.json" <<'REMOTE'
set -eu
bootctl list --json=short
REMOTE
        boot_selection "$root/pre-restore-entries.json" wireless-redox-wyse.conf
        wyse "$release" <<'REMOTE'
set -eu
test "$(uname -r)" = "$1"
sync
sudo -n systemctl reboot --no-block
REMOTE
        ;;
    *) usage;;
esac
