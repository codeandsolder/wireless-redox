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
work=$(mktemp -d "$scratch/discovery-dump-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/nl80211.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/nl80211.c > "$work/nl80211.c"
sed -n '/^struct nl80211_dump_wiphy_state {/,/^};/p' "$work/nl80211.c" > "$work/dump-state.inc"
sed -n '/^static int nl80211_dump_wiphy_parse(/,/^}/p; /^static int nl80211_dump_wiphy(/,/^}/p; /^static int nl80211_dump_wiphy_done(/,/^}/p; /^static int nl80211_dump_interface(/,/^}/p' "$work/nl80211.c" > "$work/dump-functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/discovery_dump_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I. -fwrapv
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example discovery_dump_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original discovery dump selector and record-set decisions.\n' "$(wc -l < "$work/c-values")"
