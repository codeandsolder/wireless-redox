#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
[[ $# == 8 ]] || die "Usage: $0 RECEIPT LEASE CANDIDATE BOOT WIRED_INTERFACE ROUTER_IPV4 LAB_SSID observe|halt|tcl|sources|tcl-block|rx-gates|mlo|mlo-idle|tqm-idle|fw-observe|fw-early|fw-tqm|fw-tqm-hold|fw-tqm-idle|fw-rxmlo|fw-rxmlo-hold|fw-rxmlo-idle|fw-tqmmlo-hold|fw-peer-idle|fw-parser-flush|fw-reo-flush|fw-sequencer|fw-block-request|fw-tqm-cache|fw-cache-lane|fw-cache-trace|fw-teardown"
out=$(realpath -m "$1")
lease=$(realpath -e "$2")
candidate=$(realpath -e "$3")
boot=$4 iface=$5 router=$6 ssid=$7 mode=$8
[[ $mode == observe || $mode == halt || $mode == tcl || $mode == sources || $mode == tcl-block || $mode == rx-gates || $mode == mlo || $mode == mlo-idle || $mode == tqm-idle || $mode == fw-observe || $mode == fw-early || $mode == fw-tqm || $mode == fw-tqm-hold || $mode == fw-tqm-idle || $mode == fw-rxmlo || $mode == fw-rxmlo-hold || $mode == fw-rxmlo-idle || $mode == fw-tqmmlo-hold || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache || $mode == fw-cache-lane || $mode == fw-cache-trace || $mode == fw-teardown ]] || die "wrong mode"
[[ $boot =~ ^[0-9a-f-]{36}$ ]] || die "invalid boot"
if ! token "$iface" || ! ipv4 "$router" || ! token "$ssid"; then die "invalid lab target"; fi
rg -q '^devices=(.*,)?Wave7(,.*)?$' "$lease" || die "Wave7 lease required"
rg -q '^scope=.*stock module replacement.*group unbind/rebind' "$lease" || die "explicit group replacement lease required"
if [[ $mode != observe && $mode != fw-early && $mode != fw-tqm && $mode != fw-tqm-hold && $mode != fw-rxmlo && $mode != fw-rxmlo-hold && $mode != fw-tqmmlo-hold && $mode != fw-cache-lane && $mode != fw-cache-trace ]]; then
    rg -q '^scope=.*both host CE halts' "$lease" || die "explicit CE halt lease required"
fi
if [[ $mode == sources || $mode == tcl-block || $mode == rx-gates || $mode == mlo || $mode == mlo-idle || $mode == tqm-idle || $mode == fw-observe || $mode == fw-tqm-idle || $mode == fw-rxmlo-idle || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*all common UMAC host source halts' "$lease" || die "explicit all-source halt lease required"
elif [[ $mode == tcl ]]; then
    rg -q '^scope=.*host TCL local halt' "$lease" || die "explicit TCL halt lease required"
fi
if [[ $mode == tcl-block || $mode == rx-gates || $mode == mlo || $mode == mlo-idle || $mode == tqm-idle || $mode == fw-observe || $mode == fw-tqm-idle || $mode == fw-rxmlo-idle || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*TCL aggregate halt' "$lease" || die "explicit TCL aggregate halt lease required"
fi
if [[ $mode == rx-gates || $mode == mlo || $mode == mlo-idle || $mode == tqm-idle || $mode == fw-observe || $mode == fw-tqm-idle || $mode == fw-rxmlo-idle || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*RXDMA0 receive gate halts' "$lease" || die "explicit receive gate lease required"
fi
if [[ $mode == mlo ]]; then
    rg -q '^scope=.*MLO output and input gate halts.*WBM general disable' "$lease" || die "explicit MLO halt lease required"
fi
if [[ $mode == mlo-idle || $mode == tqm-idle || $mode == fw-tqm-idle || $mode == fw-rxmlo-idle || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*MLO output and input gate halts.*normal UMAC idle request.*restore original request' "$lease" || die "explicit reversible idle request lease required"
fi
if [[ $mode == tqm-idle ]]; then
    rg -q '^scope=.*TQM prefetch block.*restore TQM control' "$lease" || die "explicit reversible TQM lease required"
fi
if [[ $mode == fw-observe ]]; then
    rg -q '^scope=.*MLO output and input gate halts.*read-only firmware diagnostic' "$lease" || die "explicit firmware observation lease required"
fi
if [[ $mode == fw-early ]]; then
    rg -q '^scope=.*read-only firmware diagnostic before and after OFF and join' "$lease" || die "explicit early firmware observation lease required"
fi
if [[ $mode == fw-tqm ]]; then
    rg -q '^scope=.*reversible pre-OFF firmware TQM prefetch block.*restore TQM control' "$lease" || die "explicit firmware TQM trial lease required"
fi
if [[ $mode == fw-tqm-hold || $mode == fw-tqm-idle ]]; then
    rg -q '^scope=.*paired firmware TQM prefetch block through OFF.*stock reset' "$lease" || die "explicit held TQM trial lease required"
fi
if [[ $mode == fw-rxmlo ]]; then
    rg -q '^scope=.*paired firmware TQM prefetch block through OFF.*reversible RXDMA/REO MLO enable bit.*restore all ring enables.*stock reset' "$lease" || die "explicit firmware RXDMA trial lease required"
fi
if [[ $mode == fw-rxmlo-hold || $mode == fw-rxmlo-idle || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*paired firmware TQM prefetch block through OFF.*RXDMA/REO MLO enable bit held through OFF.*stock reset' "$lease" || die "explicit held firmware RXDMA trial lease required"
fi
if [[ $mode == fw-tqmmlo-hold || $mode == fw-peer-idle || $mode == fw-teardown || $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer || $mode == fw-block-request || $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*paired firmware TQM prefetch block through OFF.*TQM MLO ring enables held through OFF.*stock reset' "$lease" || die "explicit held TQM MLO trial lease required"
fi
if [[ $mode == fw-parser-flush || $mode == fw-reo-flush || $mode == fw-sequencer ]]; then
    rg -q '^scope=.*ordinary WBM parser cache-1 flush.*restore parser control' "$lease" || die "explicit reversible parser flush lease required"
fi
if [[ $mode == fw-reo-flush ]]; then
    rg -q '^scope=.*ordinary pre-OFF REO entire-cache command.*retain original command and status ring.*stock reset' "$lease" || die "explicit REO entire-cache lease required"
fi
if [[ $mode == fw-sequencer ]]; then
    rg -q '^scope=.*read-only common idle sequencer transition capture' "$lease" || die "explicit sequencer observation lease required"
fi
if [[ $mode == fw-block-request ]]; then
    rg -q '^scope=.*real REO/TQM idle request mux.*restore original request mux.*no acknowledgement override' "$lease" || die "explicit request mux diagnostic lease required"
fi
if [[ $mode == fw-tqm-cache ]]; then
    rg -q '^scope=.*firmware-exact TQM entire-cache flush.*retain original DMA owners.*restore flush control' "$lease" || die "explicit TQM cache flush lease required"
fi
if [[ $mode == fw-cache-lane || $mode == fw-cache-trace ]]; then
    rg -q '^scope=.*paired firmware TQM prefetch block through OFF.*RXDMA/REO MLO enable bit held through OFF.*TQM MLO ring enables held through OFF.*pre-OFF original WLFW TQM cache command.*restore flush control.*stock reset' "$lease" || die "explicit pre-OFF firmware cache lane lease required"
fi
if [[ $mode == fw-cache-trace ]]; then
    rg -q '^scope=.*concurrent read-only host cache transition capture' "$lease" || die "explicit concurrent cache trace lease required"
fi
if [[ $mode == fw-teardown ]]; then
    rg -q '^scope=.*wait for original per-pdev WMI MLO teardown completion before OFF' "$lease" || die "explicit WMI teardown barrier lease required"
fi
[[ $(modinfo -F name "$candidate") == ath12k ]] || die "wrong candidate"
modinfo -p "$candidate" | rg -q '^wave7_group_probe:' || die "missing lab probe parameter"
[[ ! -e /sys/class/net/$iface/phy80211 && ! -d /sys/class/net/$iface/wireless ]] || die "wireless management route"
route=$(ip -j route get "$router" oif "$iface")
source_ip=$(jq -er '.[0].prefsrc' <<< "$route")
ipv4 "$source_ip" || die "missing wired source"
jq -e --arg iface "$iface" 'length==1 and .[0].dev==$iface' <<< "$route" >/dev/null
mkdir -- "$out"
printf 'incomplete\n' > "$out/status"
cp -- "$lease" "$out/lease.txt"
printf '%s\n' "$route" > "$out/route.json"
sha=$(sha256sum "$candidate" | awk '{print $1}')
printf '%s\n' "$sha" > "$out/candidate.sha256"
scratch=$(mktemp -d "$out/.scratch.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cp "$candidate" "$scratch/candidate.ko"
cp "$(dirname "$0")/wave7-stock-group-cycle-remote.sh" "$scratch/cycle.sh"
tar -C "$scratch" -cf - candidate.ko cycle.sh |
    ssh -b "$source_ip" -o HostName="$router" -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt "set -eu; d=\$(mktemp -d /tmp/wave7-group.XXXXXX); trap 'rm -rf -- \"\$d\"' EXIT; tar -xf - -C \"\$d\"; sh \"\$d/cycle.sh\" \"\$d/candidate.ko\" $boot $sha $ssid $mode" > "$out/cycle.txt" 2> "$out/stderr"
rg -qx 'stock-group-cycle-restored-not-fenced' "$out/cycle.txt" || die "missing restoration receipt"
uv run --no-project python "$(dirname "$0")/wave7-stock-group-verify.py" "$out/cycle.txt" "$mode" > "$out/qualification.txt"
printf 'stock-group-cycle-restored-not-fenced\n' > "$out/status"
