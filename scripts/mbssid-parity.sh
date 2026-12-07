#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Replay native Multiple-BSSID profile reconstruction against pinned scan.c.
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mbssid-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/scan.c > "$work/scan.c"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-eht.h > "$work/eht.h"
tar --zstd -xOf "$archive" backports-7.2/include/net/cfg80211.h > "$work/cfg80211.h"
sed -n '/^#define IEEE80211_ML_CONTROL_/p; /^#define IEEE80211_MLC_BASIC_PRES_/p; /^#define IEEE80211_MLC_PREQ_PRES_/p; /^#define IEEE80211_MLC_RECONF_PRES_/p; /^struct ieee80211_multi_link_elem {/,/^} __packed;/p; /^struct ieee80211_mle_basic_common_info {/,/^} __packed;/p; /^struct ieee80211_mle_preq_common_info {/,/^} __packed;/p; /^struct ieee80211_mle_tdls_common_info {/,/^} __packed;/p; /^static inline u8 ieee80211_mle_get_mld_id(/,/^}/p; /^static inline bool ieee80211_mle_size_ok(/,/^}/p; /^static inline bool ieee80211_mle_type_ok(/,/^}/p' "$work/eht.h" > "$work/mle.inc"
sed -n '/^static inline void cfg80211_gen_new_bssid(/,/^}/p' "$work/cfg80211.h" > "$work/bssid.inc"
sed -n '/^cfg80211_find_elem_match(/,/^}/p' "$work/scan.c" | sed '1i const struct element *' > "$work/find.inc"
sed -n '/^bool cfg80211_is_element_inherited(/,/^}/p; /^static size_t cfg80211_copy_elem_with_frags(/,/^}/p; /^cfg80211_gen_new_ie(/,/^}/p; /^\*cfg80211_get_profile_continuation(/,/^}/p; /^size_t cfg80211_merge_profile(/,/^}/p; /^cfg80211_parse_mbssid_data(/,/^}/p' "$work/scan.c" | sed -e '/^cfg80211_gen_new_ie(/i size_t' -e '/^\*cfg80211_get_profile_continuation(/i static const struct element' -e '/^cfg80211_parse_mbssid_data(/i static void' > "$work/scan.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mbssid_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example mbssid_reference -- "$work/input" > "$work/rust-values"
"$work/oracle" < "$work/input" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 16,384 original cfg80211 Multiple-BSSID advertisement transcripts."
