#!/usr/bin/env bash
set -euo pipefail
repo=$1
basis=$2
root=$3
module=$4
script="$repo/scripts/physical-wireless/wyse-smoke.sh"
source "$repo/scripts/physical-wireless/lib.sh"
current_release() {
    wyse <<'REMOTE'
uname -r
REMOTE
}
await_release() {
    local expected=$1 i actual
    for ((i=0;i<60;i++)); do
        if actual=$(current_release 2>/dev/null) && [[ $actual == "$expected" ]]; then
            return 0
        fi
        sleep 3
    done
    return 1
}
booted=no
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ $booted == yes ]]; then
        if await_release 6.18.64-wireless-redox-wyse; then
            "$script" restore "$basis" "$root" || rc=1
            await_release 7.4.0-rc1-2-cachyos-rc || rc=1
        else
            # Only inspect/verify; never force another boot or unload.
            [[ $(current_release) == 7.4.0-rc1-2-cachyos-rc ]] || rc=1
        fi
    fi
    "$script" verify-stock "$basis" "$root" || rc=1
    wyse <<'REMOTE' || rc=1
set -eu
test ! -e /lib/firmware/wireless-redox/wyse-mt7925-installation-v1
test ! -L /lib/firmware/wireless-redox/wyse-mt7925-installation-v1
REMOTE
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$script" verify-stock "$basis" "$root"
wyse <<'REMOTE'
set -eu
date -Is
test -z "$(cat /sys/module/firmware_class/parameters/path)"
for dir in /lib/firmware/updates/6.18.64-wireless-redox-wyse /lib/firmware/updates /lib/firmware/6.18.64-wireless-redox-wyse /lib/firmware; do
    for suffix in '' .zst .xz; do
        file="$dir/wireless-redox/wyse-mt7925-installation-v1$suffix"
        test ! -e "$file" && test ! -L "$file"
    done
done
sudo -n true
REMOTE
booted=yes
"$script" boot "$basis" "$root"
await_release 6.18.64-wireless-redox-wyse
"$script" verify-native "$basis" "$root"
"$script" exercise "$basis" "$root" "$module"
