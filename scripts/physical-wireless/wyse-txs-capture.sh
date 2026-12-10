#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run under a campaign hardware lease for Wyse and its stock AP peer.
set -euo pipefail
source "$(dirname "$0")/lib.sh"
[[ $# == 6 || $# == 8 ]] || die "Usage: $0 OUTPUT_ROOT LEASE_RECEIPT PROFILE INTERFACE UNUSED_IPV4 PEER_IPV4 [2.4_GHZ_BSSID EXPECTED_MHZ]"
root=$1
receipt=$2
profile=$3
iface=$4
address=$5
peer=$6
bssid=${7:-none}
freq=${8:-none}
if [[ $# == 8 ]]; then
    [[ $bssid =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || die "Invalid BSSID"
    [[ $freq =~ ^[0-9]{4}$ ]] && ((freq >= 2400 && freq <= 2500)) || die "Expected 2.4 GHz frequency in MHz"
    bssid=${bssid,,}
fi
safe_args "$profile" "$iface" "$address" "$peer"
ipv4 "$address" && ipv4 "$peer" || die "Invalid IPv4 address"
[[ "$address" != "$peer" && "${address%.*}" == "${peer%.*}" ]] || die "Expected distinct addresses on the lab /24"
[[ -s $receipt ]] || die "Missing hardware lease receipt"
mkdir -p "$root"
out=$(mktemp -d "$root/txs-XXXXXXXX")
cp "$receipt" "$out/lease.txt"
printf 'incomplete\n' > "$out/status"
{
    printf '%s\n' "exec sudo -n bash -s -- \"\$@\" <<'WIRELESS_CAPTURE_ROOT'"
    cat "$(dirname "$0")/wyse-txs-capture-root.sh"
    printf '%s\n' WIRELESS_CAPTURE_ROOT
} | wyse "$profile" "$iface" "$address" "$peer" "$bssid" "$freq" | tee "$out/capture.txt"
printf 'measured-and-restored\n' > "$out/status"
printf '%s\n' "$out"
