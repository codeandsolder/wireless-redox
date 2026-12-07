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
work=$(mktemp -d "$scratch/rate-quality-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/rc80211_minstrel_ht.c > "$work/minstrel.c"
sed -n '/\/\* Ignore packet that was sent with noAck flag \*\//,/^[[:space:]]*if (mp->hw->max_rates > 1)/{ /if (mp->hw->max_rates > 1)/d; p; }' "$work/minstrel.c" > "$work/account.inc"
test -s "$work/account.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/rate_quality_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare
link_oracle "$work" oracle "$@"
cd "$repo"
cargo +nightly-2026-11-26 run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example rate_quality_reference -- "$work/cases" > "$work/rust-values"
"$work/oracle" < "$work/cases" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original C rate-chain accounting fixtures.\n' "$(wc -l < "$work/cases")"
