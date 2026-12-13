#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Stateful peer lifecycle fixture; actual nmcli offline settings parser.
# Never connects to NetworkManager, a radio or a remote host.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d "${1:-/tmp}/wyse-lab-peer-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
name=redox-lab-peer-12345678-1234-1234-1234-123456789abc
original=a9542556-7900-4532-8830-96f9599a6a7e
clone=98765432-4321-4321-4321-cba987654321
foreign=11111111-1111-1111-1111-111111111111
fixture_bssid=02:12:34:56:78:9a
# Synthetic source profile intentionally has old fixed channel, addresses,
# routes and DNS; the trial must neither keep them nor modify the source.
command nmcli --offline connection add type wifi con-name original \
    connection.uuid "$original" ifname wlp2s0 ssid fixture \
    connection.autoconnect no 802-11-wireless.band a 802-11-wireless.channel 36 \
    802-11-wireless-security.key-mgmt sae 802-11-wireless-security.psk fixture-password \
    ipv4.method manual ipv4.addresses 192.0.2.3/24 ipv4.gateway 192.0.2.1 \
    ipv4.dns 192.0.2.2 ipv4.routes '198.51.100.0/24 192.0.2.1' >"$scratch/source"
cp "$scratch/source" "$scratch/source.original"
reset() {
    rm -f "$scratch"/{clone,active,fail,wrong-link,changed-wired,fail-list,fail-ip}
    printf '2412\n' >"$scratch/frequency"
}
reset

# These stand in only for live NM and kernel state. Modifications are
# actually parsed by the installed NM implementation, not a string matcher.
# Intentional transport mock: sudo() below also intercepts mutating calls.
# shellcheck disable=SC2032
nmcli() {
    case "$*" in
        '-t -e no -f NAME,UUID connection show')
            [[ ! -e $scratch/fail-list ]] || return 1
            printf 'original:%s\n' "$original"
            if [[ -e $scratch/clone ]]; then printf '%s:%s\n' "$name" "$clone"; fi
            ;;
        '-t -e no -f UUID,DEVICE connection show --active')
            if [[ -e $scratch/active ]]; then printf '%s:wlp2s0\n' "$(cat "$scratch/active")"; fi
            ;;
        '-t -f DEVICE,TYPE,STATE,CONNECTION device status')
            printf 'eno1:ethernet:connected:Lab Ethernet\n'
            if [[ -e $scratch/active ]]; then printf 'wlp2s0:wifi:connected:%s\n' "$name"
            else printf 'wlp2s0:wifi:disconnected:\n'; fi
            ;;
        "-g connection.autoconnect,802-11-wireless-security.key-mgmt connection show uuid $original")
            printf 'no\nsae\n' ;;
        *) printf 'unexpected nmcli query: %s\n' "$*" >&2; return 99 ;;
    esac
}
sudo() {
    [[ $1 == -n && $2 == nmcli ]] || return 99
    shift 2
    case "$*" in
        "connection clone --temporary uuid $original $name")
            [[ ! -e $scratch/clone ]] || return 99
            command nmcli --offline connection modify connection.id "$name" connection.uuid "$clone" \
                <"$scratch/source" >"$scratch/clone"
            ;;
        "connection modify --temporary uuid $clone "*)
            shift 5
            command nmcli --offline connection modify "$@" <"$scratch/clone" >"$scratch/modified" || return 1
            mv "$scratch/modified" "$scratch/clone"
            ;;
        '-t -e no -f BSSID,FREQ device wifi list ifname wlp2s0 --rescan yes')
            printf '%s:%s\n' "$fixture_bssid" "$(cat "$scratch/frequency")" ;;
        "--wait 30 connection up uuid $clone ifname wlp2s0")
            [[ ! -e $scratch/fail ]] || return 1
            printf '%s\n' "$clone" >"$scratch/active"
            ;;
        "connection delete uuid $clone")
            rm -f "$scratch/clone"
            if [[ $(cat "$scratch/active" 2>/dev/null || true) == "$clone" ]]; then
                rm "$scratch/active"
            fi
            ;;
        *) printf 'unexpected mutation: %s\n' "$*" >&2; return 99 ;;
    esac
}
iw() {
    [[ $* == 'dev wlp2s0 link' ]] || return 99
    if [[ -e $scratch/active ]]; then
        local mac=$fixture_bssid
        [[ ! -e $scratch/wrong-link ]] || mac=02:12:34:56:78:9b
        printf 'Connected to %s (on wlp2s0)\n\tfreq: %s\n' "$mac" "$(cat "$scratch/frequency")"
    else printf 'Not connected.\n'; fi
}
ip() {
    case "$*" in
        '-o -4 address show dev eno1 scope global')
            if [[ -e $scratch/active && -e $scratch/changed-wired ]]; then
                printf '2: eno1 inet 10.1.0.222/16 scope global dynamic eno1\n'
            else printf '2: eno1 inet 10.1.0.221/16 scope global dynamic eno1\n'; fi
            ;;
        '-o -4 address show dev wlp2s0')
            [[ ! -e $scratch/fail-ip ]] || return 1
            if [[ -e $scratch/active && -e $scratch/clone ]]; then
                awk -F= '/^address1=/{print "71: wlp2s0 inet " $2 " scope global wlp2s0"}' "$scratch/clone"
            fi
            ;;
        '-o -6 address show dev wlp2s0') ;;
        '-j address show dev wlp2s0'|'-j -4 route show') printf '[]\n' ;;
        *) printf 'unexpected ip query: %s\n' "$*" >&2; return 99 ;;
    esac
}
sleep() { :; }
invoke() (
    # shellcheck source=./wyse-lab-peer.sh
    source "$here/wyse-lab-peer.sh" "$@"
)
reject() {
    if invoke "$@" >"$scratch/rejected" 2>&1; then
        printf 'unexpected success: %s\n' "$*" >&2
        exit 1
    fi
}
clean() {
    [[ ! -e $scratch/clone && ! -e $scratch/active ]]
    cmp -s "$scratch/source" "$scratch/source.original"
}
invoke preflight "$name"
invoke prepare "$name" "$fixture_bssid" 2412 check >"$scratch/check"
rg -Fxq 'WYSE LAB PEER PREPARED' "$scratch/check"
rg -Fxq 'method=disabled' "$scratch/clone"
if rg -q '^address1=|^gateway=|^dns=|^route[0-9]+=|^channel=|^band=' "$scratch/clone"; then exit 1; fi
rg -Fxq 'pmf=3' "$scratch/clone"
rg -Fxq 'autoconnect=false' "$scratch/clone"
reject preflight "$name"
invoke restore "$name"
clean
printf '5975\n' >"$scratch/frequency"
invoke prepare "$name" "$fixture_bssid" 5975 run 192.168.76.43 >"$scratch/run"
rg -Fxq 'address1=192.168.76.43/24' "$scratch/clone"
rg -Fxq 'never-default=true' "$scratch/clone"
if rg -q '^address1=192.0.2.3/24|^gateway=|^dns=|^route[0-9]+=' "$scratch/clone"; then exit 1; fi
invoke restore "$name"
clean
invoke restore "$name" # idempotent after a lost clone reply/no mutation
clean

reset; touch "$scratch/wrong-link"
reject prepare "$name" "$fixture_bssid" 2412 check
invoke restore "$name"
clean
reset; printf '2437\n' >"$scratch/frequency"
reject prepare "$name" "$fixture_bssid" 2412 check
invoke restore "$name"
clean
reset; touch "$scratch/fail"
reject prepare "$name" "$fixture_bssid" 2412 check
invoke restore "$name"
clean
reset; touch "$scratch/changed-wired"
reject prepare "$name" "$fixture_bssid" 2412 check
invoke restore "$name"
clean
reset; touch "$scratch/fail-ip"
reject prepare "$name" "$fixture_bssid" 2412 check
reject restore "$name"
rm "$scratch/fail-ip"
invoke restore "$name"
clean
reset; touch "$scratch/fail-list"
reject preflight "$name"
reject restore "$name"
clean
reset; printf '%s\n' "$foreign" >"$scratch/active"
reject preflight "$name"
reject restore "$name"
[[ $(cat "$scratch/active") == "$foreign" && ! -e $scratch/clone ]]
reset
invoke prepare "$name" "$fixture_bssid" 2412 check >/dev/null
printf '%s\n' "$foreign" >"$scratch/active"
reject restore "$name"
[[ $(cat "$scratch/active") == "$foreign" && -e $scratch/clone ]]
rm "$scratch/active"
invoke restore "$name"
clean
reject prepare "$name" "$fixture_bssid" 2412 run 192.168.76.250
reject prepare "$name" "$fixture_bssid" 2412 run 192.168.76.999
clean
printf 'WYSE LAB PEER LIFECYCLE SELF-TEST PASS (offline settings and mocked transport)\n'
