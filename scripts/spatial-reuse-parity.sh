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
work=$(mktemp -d "$scratch/spatial-reuse-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-he.h > "$work/he.h"
tar --zstd -xOf "$archive" backports-7.2/include/net/cfg80211.h > "$work/cfg.h"
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/uapi.h"
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/he.c > "$work/he.c"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/nl80211.c > "$work/nl.c"
{
    sed -n '/^struct ieee80211_he_spr {/,/^} __packed;/p; /^#define IEEE80211_HE_SPR_/p' "$work/he.h"
    sed -n '/^struct ieee80211_he_obss_pd {/,/^};/p' "$work/cfg.h"
    sed -n '/^enum nl80211_obss_pd_attributes {/,/^};/p' "$work/uapi.h"
} > "$work/types.inc"
{
    printf 'static inline u8\n'
    sed -n '/^ieee80211_he_spr_size(/,/^}/p' "$work/he.h"
    printf 'static void\n'
    sed -n '/^ieee80211_he_spr_ie_to_bss_conf(/,/^}/p' "$work/he.c"
    sed -n '/^static int nl80211_parse_he_obss_pd(/,/^}/p' "$work/nl.c"
} > "$work/functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/spatial_reuse_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example spatial_reuse_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original HE spatial-reuse IE and AP control decisions.\n' "$(wc -l < "$work/c-values")"
