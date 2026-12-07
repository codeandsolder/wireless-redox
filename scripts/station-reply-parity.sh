#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
ref=$(realpath "${1:?prepared OpenWrt reference directory required}")
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/station-reply-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
"$repo/scripts/reference/prepare-openwrt-nl80211.sh" --verify "$ref"
cp "$ref/include/uapi/linux/nl80211.h" "$work/uapi.h"
cp "$ref/include/net/cfg80211.h" "$work/cfg80211.h"
cp "$ref/net/wireless/nl80211.c" "$work/nl80211.c"
sed -n '/^enum rate_info_flags {/,/^};/p; /^enum rate_info_bw {/,/^};/p; /^struct rate_info {/,/^};/p' "$work/cfg80211.h" > "$work/rate-types.inc"
sed -n '/^bool nl80211_put_sta_rate(/,/^}/p; /^static bool nl80211_put_signal(/,/^}/p' "$work/nl80211.c" > "$work/rate.inc"
# Preserve the original encoder through its scalar station-info attributes
# and original nesting/cleanup. Omit only the unmodeled per-TID, association
# IE, MLO metadata and detailed per-link blocks, which are absent in every
# oracle fixture. No attribute ordering or validity logic is rewritten.
# Original scalar common encoder, with only the unmodeled per-TID
# block omitted. Association IEs and MLO fields remain zero in all fixtures.
{
    sed -n '/^static int nl80211_put_sta_info_common(/,/^}/p' "$work/nl80211.c" |
    awk '
      /^	if \(sinfo->pertid\)/ {drop=1; next}
      /^	nla_nest_end\(msg, sinfoattr\);/ {drop=0}
      !drop {print}
    '
    sed -n '/^static int nl80211_put_sta_mlo_params(/,/^}/p; /^static int nl80211_send_station(/,/^}/p' "$work/nl80211.c"
} > "$work/station.inc"
# Verify both extraction boundaries using the awk prerequisite already
# needed by the extractor. A missing marker is a hard failure.
awk '
  /PUT_SINFO_U64\(RX_DROP_MISC/ {drop_misc=1}
  /^nla_put_failure:/ {failure_label=1}
  END {
    if (!drop_misc || !failure_label) {
      print "Incomplete original station encoder extraction"
      exit 1
    }
  }
' "$work/station.inc" >&2
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/station_reply_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-unused-variable -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example station_reply_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original station reply records byte-for-byte.\n' "$(wc -l < "$work/c-values")"
