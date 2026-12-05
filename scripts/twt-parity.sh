#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports-7.2.tar.zst required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/twt-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-he.h > "$work/he.h"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-s1g.h > "$work/s1g.h"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
tar --zstd -xOf "$archive" backports-7.2/drivers/net/wireless/mediatek/mt76/mt7915/mac.c > "$work/mac.c"
sed -n '/^#define IEEE80211_TWT_/p; /^enum ieee80211_twt_setup_cmd {/,/^};/p; /^struct ieee80211_twt_params {/,/^} __packed;/p; /^struct ieee80211_twt_setup {/,/^} __packed;/p' "$work/he.h" > "$work/twt-wire.inc"
sed -n '/^enum ieee80211_s1g_actioncode {/,/^};/p' "$work/s1g.h" >> "$work/twt-wire.inc"
{
    printf 'enum {\n'
    sed -n '/^[[:space:]]*WLAN_EID_S1G_TWT =/p; /^[[:space:]]*WLAN_CATEGORY_S1G =/p' "$work/ieee80211.h"
    printf '};\n'
} >> "$work/twt-wire.inc"
sed -n '/^static int mt7915_mac_check_twt_req(/,/^}/p' "$work/mac.c" > "$work/twt-mt7915.inc"
# Compile in private scratch using relative compiler coordinates, not random
# absolute paths that would defeat the shared compiler cache.
cp -- "$repo/scripts/reference/twt_oracle.c" "$work/twt_oracle.c"
(
    cd "$work"
    "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I. -c twt_oracle.c -o oracle.o
    "$@" oracle.o -o oracle
)
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example twt_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original TWT individual wire and mt7915 geometry transcript lines.\n' "$(wc -l < "$work/c-values")"
