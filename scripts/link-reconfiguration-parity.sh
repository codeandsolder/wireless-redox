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
work=$(mktemp -d "$scratch/link-reconfiguration-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-eht.h > "$work/eht.h"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/nl80211.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/nl80211.c > "$work/nl80211.c"
sed -n '/^#define IEEE80211_ML_CONTROL_/p; /^#define IEEE80211_MLC_/p; /^#define IEEE80211_MLD_MAX_NUM_LINKS/p; /^#define IEEE80211_MLE_STA_RECONF_CONTROL_/p; /^enum ieee80211_protected_eht_actioncode {/,/^};/p; /^struct ieee80211_multi_link_elem {/,/^} __packed;/p; /^struct ieee80211_mle_.*common_info {/,/^} __packed;/p; /^struct ieee80211_mle_per_sta_profile {/,/^} __packed;/p' "$work/eht.h" > "$work/reconf-wire.inc"
{
    printf 'enum {\n'
    sed -n '/^[[:space:]]*WLAN_CATEGORY_PROTECTED_EHT =/p; /^[[:space:]]*WLAN_EID_EXT_EHT_MULTI_LINK =/p' "$work/ieee80211.h"
    printf '};\n'
} >> "$work/reconf-wire.inc"
sed -n '/^static inline bool ieee80211_mle_size_ok(/,/^}/p; /^static inline bool ieee80211_mle_type_ok(/,/^}/p; /^static inline bool ieee80211_mle_reconf_sta_prof_size_ok(/,/^}/p' "$work/eht.h" > "$work/reconf-functions.inc"
sed -n '/^enum nl80211_commands {/,/^};/p' "$work/nl80211.h" > "$work/reconf-commands.inc"
sed -n '/^static int nl80211_assoc_ml_reconf(/,/^}/p' "$work/nl80211.c" | sed -n '/if ((add_links & req.rem_links)/,/^[[:space:]]*}/p' > "$work/reconf-masks.inc"
test -s "$work/reconf-masks.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/link_reconfiguration_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example link_reconfiguration_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original reconfiguration geometry/mask transcript lines.\n' "$(wc -l < "$work/c-values")"
