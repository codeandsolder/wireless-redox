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
work=$(mktemp -d "$scratch/station-reply-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/uapi.h"
tar --zstd -xOf "$archive" backports-7.2/include/net/cfg80211.h > "$work/cfg80211.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/nl80211.c > "$work/nl80211.c"
sed -n '/^enum rate_info_flags {/,/^};/p; /^enum rate_info_bw {/,/^};/p; /^struct rate_info {/,/^};/p' "$work/cfg80211.h" > "$work/rate-types.inc"
sed -n '/^bool nl80211_put_sta_rate(/,/^}/p; /^static bool nl80211_put_signal(/,/^}/p' "$work/nl80211.c" > "$work/rate.inc"
# Preserve the original encoder through its scalar station-info attributes
# and original nesting/cleanup. Omit only the unmodeled per-TID, association
# IE, MLO metadata and detailed per-link blocks, which are absent in every
# oracle fixture. No attribute ordering or validity logic is rewritten.
sed -n '/^static int nl80211_send_station(/,/^}/p' "$work/nl80211.c" |
awk '
  /^\tif \(sinfo->pertid\)/ {drop=1; next}
  /^\tnla_nest_end\(msg, sinfoattr\);/ {drop=0}
  /^\tif \(sinfo->assoc_req_ies_len/ {drop=2; next}
  drop==2 && /^\tcfg80211_sinfo_release_content\(sinfo\);/ {drop=0}
  !drop {print}
' > "$work/station.inc"
# Verify both extraction boundaries using the awk prerequisite already
# needed by the extractor. A missing marker is a hard failure.
awk '
  /PUT_SINFO_U64\(RX_DROP_MISC/ {drop_misc=1}
  /^ nla_put_failure:/ {failure_label=1}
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
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original station reply records byte-for-byte.\n' "$(wc -l < "$work/c-values")"
