#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
[[ $# == 10 ]] || die "Usage: $0 NEW_RECEIPT LEASE GCC_ABI GCC_KO CE_ABI CE_KO EXPECTED_WIRED_INTERFACE ROUTER_IPV4 LAB_SSID observe|ahb-halt|both-halt"
out=$(realpath -m "$1")
lease=$(realpath "$2")
abi=$(realpath "$3")
candidate=$(realpath -e "$4")
ce_abi=$(realpath "$5")
ce_candidate=$(realpath -e "$6")
iface=$7 router=$8 ssid=$9 mode=${10}
[[ $mode == observe || $mode == ahb-halt || $mode == both-halt ]] || die "invalid experiment mode"
if ! token "$iface" || ! ipv4 "$router" || ! token "$ssid"; then die "invalid lab target"; fi
[[ -s $lease && -f $lease ]] || die "lease receipt required"
rg -q '^devices=(.*,)?Wave7(,.*)?$' "$lease" || die "Wave7 lease required"
rg -q '^scope=.*unbind/rebind' "$lease" || die "stock cycle must be explicitly leased"
if [[ $mode == both-halt ]]; then
    rg -q '^scope=.*both host CE halts' "$lease" || die "both host halts need explicit lease scope"
elif [[ $mode == ahb-halt ]]; then
    rg -q '^scope=.*AHB host CE halt' "$lease" || die "AHB host halt needs explicit lease scope"
fi
[[ $(cat "$abi/status") == abi-shape-and-export-preflight-not-loaded ]] || die "stock ABI preflight required"
sha=$(cat "$abi/candidate.sha256")
boot=$(head -1 "$abi/live-start.txt")
[[ $sha =~ ^[0-9a-f]{64}$ && $boot =~ ^[0-9a-f-]{36}$ ]] || die "invalid ABI receipt"
[[ $(sha256sum "$candidate" | awk '{print $1}') == "$sha" ]] || die "candidate changed"
[[ $(cat "$ce_abi/status") == abi-shape-and-export-preflight-not-loaded ]] || die "CE ABI preflight required"
[[ $(head -1 "$ce_abi/live-start.txt") == "$boot" ]] || die "different CE qualification boot"
ce_sha=$(cat "$ce_abi/candidate.sha256")
[[ $ce_sha =~ ^[0-9a-f]{64}$ && $(sha256sum "$ce_candidate" | awk '{print $1}') == "$ce_sha" ]] || die "CE candidate changed"
[[ $(modinfo -F name "$candidate") == wireless_wave7_fence_capture &&
   $(modinfo -F name "$ce_candidate") == wireless_wave7_stock_ce ]] || die "unexpected observer module"
[[ -s $ce_abi/stock-ce-core.txt && -s $ce_abi/stock-ce-symbols.txt &&
   -s $ce_abi/stock-qmi-core.txt && -s $ce_abi/stock-qmi-symbols.txt ]] || die "stock core ABI qualification required"
# Obsolete modules exported the AP-inaccessible raw transport.
params=$(modinfo -p "$candidate") || die "cannot inspect candidate parameters"
if rg -q "^qualify_raw:" <<< "$params"; then die "retired raw-access candidate"; fi
# Refuse to operate over a wireless or unexpected management path.
[[ ! -e /sys/class/net/$iface/phy80211 && ! -d /sys/class/net/$iface/wireless ]] || die "wireless management route"
route=$(ip -j route get "$router" oif "$iface")
source_ip=$(jq -er '.[0].prefsrc' <<< "$route")
ipv4 "$source_ip" || die "missing wired source address"
jq -e --arg iface "$iface" 'length==1 and .[0].dev==$iface' <<< "$route" >/dev/null || die "unexpected route"
mkdir -- "$out"
printf 'incomplete\n' > "$out/status"
cp -- "$lease" "$out/lease.txt"
printf '%s\n' "$route" > "$out/route.json"
scratch=$(mktemp -d "$out/.scratch.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cp "$candidate" "$scratch/capture.ko"
cp "$ce_candidate" "$scratch/ce.ko"
cp "$(dirname "$0")/wave7-fence-stock-cycle-remote.sh" "$scratch/cycle.sh"
# Run inside campaign hardware-run, which validates the live exclusive lease.
# Recheck the exact boot and remote module digest before changing the AP.
tar -C "$scratch" -cf - capture.ko ce.ko cycle.sh |
    ssh -b "$source_ip" -o HostName="$router" -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt "set -eu; d=\$(mktemp -d /tmp/wave7-fence-cycle.XXXXXX); trap 'rm -rf -- \"\$d\"' EXIT; tar -xf - -C \"\$d\"; sh \"\$d/cycle.sh\" \"\$d/capture.ko\" $boot $sha $ssid \"\$d/ce.ko\" $ce_sha $mode" \
        > "$out/cycle.txt" 2> "$out/stderr"
rg -qx 'stock-cycle-restored-not-fenced' "$out/cycle.txt" || die "missing restoration receipt"
printf 'stock-cycle-restored-not-fenced\n' > "$out/status"
