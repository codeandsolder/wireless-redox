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
work=$(mktemp -d "$scratch/regulatory-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/chan.c > "$work/chan.c"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/reg.c > "$work/reg.c"
tar --zstd -xOf "$archive" backports-7.2/include/net/regulatory.h > "$work/regulatory.h"
tar --zstd -xOf "$archive" backports-7.2/include/net/cfg80211.h > "$work/cfg80211.h"
sed -n '/^struct ieee80211_freq_range {/,/^};/p; /^struct ieee80211_power_rule {/,/^};/p; /^struct ieee80211_wmm_ac {/,/^};/p; /^struct ieee80211_wmm_rule {/,/^};/p; /^struct ieee80211_reg_rule {/,/^};/p' "$work/regulatory.h" > "$work/reg-structs.inc"
sed -n '/^struct cfg80211_per_bw_puncturing_values {/,/^static bool cfg80211_edmg_chandef_valid/{ /^static bool cfg80211_edmg_chandef_valid/d; p; }' "$work/chan.c" > "$work/puncturing.inc"
sed -n '/^static inline bool$/{N;/cfg80211_chandef_identical(/{p;:loop;n;p;/^}/!b loop;}}' "$work/cfg80211.h" > "$work/compat.inc"
sed -n '/^int nl80211_chan_width_to_mhz(/,/^}/p; /^int cfg80211_chandef_primary(/,/^}/p' "$work/chan.c" >> "$work/compat.inc"
awk '/^check_chandef_primary_compat\(/{print previous; copying=1} /^EXPORT_SYMBOL\(cfg80211_chandef_compatible\)/{copying=0} copying{print} {previous=$0}' "$work/chan.c" >> "$work/compat.inc"
# Exact original function text, including the split return-type declaration.
sed -n '/^static unsigned int$/{N;/reg_get_max_bandwidth_from_range/{p;:loop;n;p;/^}/!b loop;}}; /^unsigned int reg_get_max_bandwidth(/,/^}/p; /^static bool is_valid_reg_rule(/,/^}/p; /^static void reg_wmm_rules_intersect(/,/^}/p; /^static int reg_rules_intersect(/,/^}/p' "$work/reg.c" > "$work/rules.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/regulatory_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example regulatory_oracle > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched original C: 2,359,296 puncturing cases, 192 automatic-bandwidth cases, and 36,864 rule intersections.\n'
tail -n 1 "$work/rust-values"
