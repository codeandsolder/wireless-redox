#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Replay identical traces through original Linux C and native Rust.
# Usage: archive scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports-7.2.tar.zst required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/reorder-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/rx.c > "$work/rx.c"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
sed -n '/^static inline bool ieee80211_sn_less(/,/^}/p; /^static inline u16 ieee80211_sn_add(/,/^}/p; /^static inline u16 ieee80211_sn_inc(/,/^}/p; /^static inline u16 ieee80211_sn_sub(/,/^}/p' "$work/ieee80211.h" > "$work/reorder_helpers.inc"
sed -n '/^static inline bool ieee80211_rx_reorder_ready(/,/^}/p; /^static void ieee80211_release_reorder_frame(/,/^}/p; /^static void ieee80211_release_reorder_frames(/,/^}/p; /^#define HT_RX_REORDER_BUF_TIMEOUT /p; /^static void ieee80211_sta_reorder_release(/,/^}/p; /^static bool ieee80211_sta_manage_reorder_buf(/,/^}/p' "$work/rx.c" >> "$work/reorder_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/reorder_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example reorder_trace -- generate > "$work/input"
"$work/oracle" < "$work/input" > "$work/c-values"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example reorder_trace < "$work/input" > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    # Show the first mismatching operation and a little context, not a huge diff.
    diff -u "$work/c-values" "$work/rust-values" | head -80
    exit 1
fi
printf 'Matched %s original C receive-window trace operations.\n' "$(wc -l < "$work/input")"
