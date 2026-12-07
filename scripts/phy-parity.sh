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
work=$(mktemp -d "$scratch/phy-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/wireless.c"
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/util.c > "$work/mac80211.c"
tar --zstd -xOf "$archive" backports-7.2/include/net/cfg80211.h > "$work/cfg80211.h"
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/nl80211.h"
sed -n '/^enum rate_info_flags {/,/^};/p; /^enum rate_info_bw {/,/^};/p; /^struct rate_info {/,/^};/p' "$work/cfg80211.h" > "$work/rate-structs.inc"
sed -n '/^enum nl80211_band {/,/^};/p; /^enum nl80211_he_gi {/,/^};/p; /^enum nl80211_he_ru_alloc {/,/^};/p; /^enum nl80211_eht_gi {/,/^};/p; /^enum nl80211_eht_ru_alloc {/,/^};/p' "$work/nl80211.h" > "$work/rate-enums.inc"
sed -n '/^static u32 cfg80211_calculate_bitrate_ht(/,/^}/p; /^static u32 cfg80211_calculate_bitrate_vht(/,/^}/p; /^static u32 cfg80211_calculate_bitrate_he(/,/^}/p; /^static u32 _cfg80211_calculate_bitrate_eht_uhr(/,/^}/p; /^static u32 cfg80211_calculate_bitrate_eht(/,/^}/p' "$work/wireless.c" > "$work/rate-functions.inc"
sed -n '/^int ieee80211_frame_duration(/,/^}/p' "$work/mac80211.c" > "$work/duration.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/phy_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example phy_reference < "$work/c-values"
