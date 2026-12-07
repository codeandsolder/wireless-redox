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
work=$(mktemp -d "$scratch/rnr-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/scan.c > "$work/scan.c"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
sed -n '/^#define IEEE80211_AP_INFO_TBTT_HDR_/p; /^#define IEEE80211_TBTT_INFO_TYPE_/p; /^#define IEEE80211_RNR_TBTT_PARAMS_/p; /^#define IEEE80211_RNR_MLD_PARAMS_/p; /^struct ieee80211_neighbor_ap_info {/,/^} __packed;/p; /^struct ieee80211_rnr_mld_params {/,/^} __packed;/p; /^struct ieee80211_tbtt_info_7_8_9 {/,/^} __packed;/p; /^struct ieee80211_tbtt_info_ge_11 {/,/^} __packed;/p' "$work/ieee80211.h" > "$work/rnr-wire.inc"
sed -n '/^bool cfg80211_iter_rnr(/,/^}/p; /^struct tbtt_info_iter_data {/,/^};/p; /^static enum cfg80211_rnr_iter_ret$/ { N; /cfg802121_mld_ap_rnr_iter/ { p; :loop; n; p; /^}/!b loop; }; }; /^static u8$/ { N; /cfg80211_rnr_info_for_mld_ap/ { p; :loop2; n; p; /^}/!b loop2; }; }' "$work/scan.c" > "$work/rnr-functions.inc"
sed -n '/^bool ieee80211_operating_class_to_band(/,/^}/p' "$work/util.c" >> "$work/rnr-functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/rnr_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example rnr_reference -- "$work/fixtures" > "$work/rust-values"
"$work/oracle" < "$work/fixtures" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original RNR wire, MLD callback and operating-class transcript lines.\n' "$(wc -l < "$work/c-values")"
