#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Replay the original Linux HT SMPS and VHT operating-mode projections.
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
for source in include/linux/ieee80211-ht.h include/linux/ieee80211-vht.h include/net/mac80211.h include/uapi/linux/nl80211.h net/mac80211/ht.c net/mac80211/rx.c net/mac80211/vht.c; do
    tar --zstd -xOf "$archive" "backports-7.2/$source" > "$work/$(basename "$source")"
done
{
    sed -n '/^#define WLAN_HT_SMPS_CONTROL_/p' "$work/ieee80211-ht.h"
    sed -n '/^enum ieee80211_vht_opmode_bits {/,/^};/p' "$work/ieee80211-vht.h"
    sed -n '/^enum ieee80211_smps_mode {/,/^};/p' "$work/mac80211.h"
    sed -n '/^enum nl80211_smps_mode {/,/^};/p' "$work/nl80211.h"
} > "$work/constants.inc"
# Preserve the original switch, UAPI conversion, and VHT field extraction.
sed -n '/switch (mgmt->u.action.ht_smps.smps_control) {/,/^[[:space:]]*}/p' "$work/rx.c" > "$work/smps-switch.inc"
{
    printf 'enum nl80211_smps_mode\n'
    sed -n '/^ieee80211_smps_mode_to_smps_mode(/,/^}/p' "$work/ht.c"
} > "$work/uapi.inc"
sed -n '/nss = opmode & IEEE80211_OPMODE_NOTIF_RX_NSS_MASK;/,/nss += 1;/p' "$work/vht.c" > "$work/nss.inc"
# Match the entire width switch including the nested if/else.
sed -n '/switch (opmode & IEEE80211_OPMODE_NOTIF_CHANWIDTH_MASK) {/,/^[[:space:]]*}/p' "$work/vht.c" > "$work/width-switch.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/smps_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cd "$repo"
cargo +nightly-2026-11-26 run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example smps_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    diff -u "$work/c-values" "$work/rust-values" | head -80
    exit 1
fi
printf 'Matched %s original C SMPS and VHT projection fixtures.\n' "$(wc -l < "$work/c-values")"
