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
work=$(mktemp -d "$scratch/mu-edca-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-he.h > "$work/he.h"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee.h"
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/mlme.c > "$work/mlme.c"
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/parse.c > "$work/parse.c"
sed -n '/^struct ieee80211_he_mu_edca_param_ac_rec {/,/^} __packed;/p; /^struct ieee80211_mu_edca_param_set {/,/^} __packed;/p' "$work/he.h" > "$work/structs.inc"
sed -n '/^[[:space:]]*WLAN_EID_EXT_HE_MU_EDCA =/p' "$work/ieee.h" > "$work/eid.inc"
# The first break is the mode gate; extract through the actual case tail.
sed -n '/^[[:space:]]*case WLAN_EID_EXT_HE_MU_EDCA:/,/^[[:space:]]*case WLAN_EID_EXT_HE_CAPABILITY:/{ /case WLAN_EID_EXT_HE_CAPABILITY:/d; p; }' "$work/parse.c" > "$work/case.inc"
{ printf 'static bool\n'; sed -n '/^_ieee80211_sta_wmm_params(/,/^}/p' "$work/mlme.c"; } > "$work/wmm.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mu_edca_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cd "$repo"
cargo +nightly-2026-11-26 run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example mu_edca_reference -- "$work/cases" > "$work/rust-values"
"$work/oracle" < "$work/cases" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original C MU-EDCA parser and WMM projection fixtures.\n' "$(wc -l < "$work/cases")"
