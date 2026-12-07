#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/smps-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for f in vht ht he chan cfg rx; do
    tar --zstd -xOf "$archive" "backports-7.2/net/mac80211/$f.c" > "$work/$f.c"
done
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-ht.h > "$work/ht.h"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-vht.h > "$work/vht.h"
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/nl80211.h"
tar --zstd -xOf "$archive" backports-7.2/include/net/mac80211.h > "$work/mac80211.h"
sed -n '/^enum ieee80211_smps_mode {/,/^};/p; /^enum ieee80211_sta_rx_bandwidth {/,/^};/p' "$work/mac80211.h" > "$work/modes.inc"
sed -n '/^enum nl80211_smps_mode {/,/^};/p' "$work/nl80211.h" >> "$work/modes.inc"
sed -n '/^#define WLAN_HT_SMPS_CONTROL_/p' "$work/ht.h" > "$work/wire.inc"
sed -n '/^enum ieee80211_vht_opmode_bits {/,/^};/p' "$work/vht.h" >> "$work/wire.inc"
sed -n '/^enum nl80211_smps_mode$/ { N; /ieee80211_smps_mode_to_smps_mode/ { p; :loop; n; p; /^}/!b loop; }; }' "$work/ht.c" > "$work/smps-uapi.inc"
sed -n '/^\s*switch (mgmt->u.action.ht_smps.smps_control) {/,/^\s*}/p' "$work/rx.c" > "$work/smps-rx.inc"
# The first switch in the original TX function is the wire encoding.
sed -n '/^int ieee80211_send_smps_action(/,/^}/p' "$work/ht.c" | sed -n '/^\s*switch (smps) {/,/^\s*}/p' > "$work/smps-tx.inc"
sed -n '/^\s*if (smps_mode == IEEE80211_SMPS_AUTOMATIC) {/,/^\s*}/p' "$work/cfg.c" > "$work/smps-auto.inc"
sed -n '/^u32 __ieee80211_vht_handle_opmode(/,/^}/p' "$work/vht.c" > "$work/vht.inc"
sed -n '/^void ieee80211_recalc_smps_chanctx(/,/^}/p' "$work/chan.c" > "$work/chan.inc"
sed -n '/^bool ieee80211_prepare_rx_omi_bw(/,/^}/p; /^void ieee80211_finalize_rx_omi_bw(/,/^}/p' "$work/he.c" > "$work/he.inc"
for f in modes wire smps-uapi smps-rx smps-tx smps-auto vht chan he; do
    test -s "$work/$f.inc"
done
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/smps_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example smps_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original SMPS, VHT and HE operating-mode transcript lines.\n' "$(wc -l < "$work/c-values")"
