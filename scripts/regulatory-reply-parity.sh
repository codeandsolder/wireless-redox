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
work=$(mktemp -d "$scratch/regulatory-reply-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/uapi.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/nl80211.c > "$work/nl80211.c"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/reg.c > "$work/reg.c"
sed -n '/^static unsigned int$/{N;/reg_get_max_bandwidth_from_range/{p;:loop;n;p;/^}/!b loop;}}; /^unsigned int reg_get_max_bandwidth(/,/^}/p' "$work/reg.c" > "$work/bandwidth.inc"
sed -n '/^static int nl80211_put_regdom(/,/^}/p; /^static int nl80211_get_reg_do(/,/^}/p; /^static int nl80211_send_regdom(/,/^}/p; /^static bool nl80211_reg_change_event_fill(/,/^}/p; /^void nl80211_common_reg_change_event(/,/^}/p' "$work/nl80211.c" > "$work/functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/regulatory_reply_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example regulatory_reply_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original regulatory reply/event records byte-for-byte.\n' "$(wc -l < "$work/c-values")"
