#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Compare the checked native TTLM codec and switch scheduling with pinned C.
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/tid-link-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for source in include/linux/ieee80211-eht.h include/net/mac80211.h net/mac80211/ieee80211_i.h net/mac80211/mlme.c; do
    tar --zstd -xOf "$archive" "backports-7.2/$source" > "$work/$(basename "$source")"
done
{
    sed -n '/^#define IEEE80211_TTLM_/p; /^struct ieee80211_ttlm_elem {/,/^} __packed;/p' "$work/ieee80211-eht.h"
    sed -n '/^#define IEEE80211_TTLM_NUM_TIDS/p; /^struct ieee80211_neg_ttlm {/,/^};/p' "$work/mac80211.h"
    sed -n '/^struct ieee80211_adv_ttlm_info {/,/^};/p' "$work/ieee80211_i.h"
    sed -n '/^#define IEEE80211_ADV_TTLM_/p' "$work/mlme.c"
} > "$work/constants.inc"
{
    sed -n '/^static inline bool ieee80211_tid_to_link_map_size_ok(/,/^}/p' "$work/ieee80211-eht.h"
    sed -n '/^static u16 ieee80211_get_ttlm(/,/^}/p' "$work/mlme.c"
    printf 'static int\n'
    sed -n '/^ieee80211_parse_adv_t2l(/,/^}/p' "$work/mlme.c"
    printf 'static int\n'
    sed -n '/^ieee80211_parse_neg_ttlm(/,/^}/p' "$work/mlme.c"
    sed -n '/^static void ieee80211_process_adv_ttlm(/,/^}/p' "$work/mlme.c"
} > "$work/functions.inc"
# Compile in a stable relative coordinate; generated includes are in the
# isolated scratch directory and are removed after the comparison.
(
    cd "$work"
    cp "$repo/scripts/reference/tid_link_oracle.c" oracle.c
    "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-maybe-uninitialized -c oracle.c -o oracle.o
    "$@" oracle.o -o oracle
)
cd "$repo"
cargo +nightly-2026-11-26 run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example tid_link_reference -- "$work/cases" > "$work/rust-values"
"$work/oracle" < "$work/cases" > "$work/c-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    diff -u "$work/c-values" "$work/rust-values" | head -80
    exit 1
fi
printf 'Matched %s original C TTLM wire and scheduling fixtures.\n' "$(wc -l < "$work/cases")"
