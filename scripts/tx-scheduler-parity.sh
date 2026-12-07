#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Replay identical traces through original Linux WMM/TXQ/AQL and native Rust.
# Usage: [--input trace] archive scratch-dir target-dir compiler [args...]
set -eu
trace=
if [ "${1:-}" = "--input" ]; then
    trace=$(realpath "${2:?trace input required}")
    shift 2
fi
archive=$(realpath "${1:?backports-7.2.tar.zst required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/tx-scheduler-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for name in tx.c sta_info.c wme.c ieee80211_i.h; do
    tar --zstd -xOf "$archive" "backports-7.2/net/mac80211/$name" > "$work/$name"
done
tar --zstd -xOf "$archive" backports-7.2/include/net/mac80211.h > "$work/mac80211.h"
sed -n '/^enum ieee80211_ac_numbers {/,/^};/p' "$work/mac80211.h" > "$work/tx_enum.inc"
{
    sed -n '/^const int ieee802_1d_to_ac\[8\]/,/^};/p' "$work/wme.c"
    sed -n '/^static int wme_downgrade_ac(/,/^}/p; /^static inline u8 ieee80211_fix_reserved_tid(/,/^}/p; /^static u16 ieee80211_downgrade_queue(/,/^}/p' "$work/wme.c"
    sed -n '/^static inline int ieee80211_ac_from_tid(/,/^}/p' "$work/ieee80211_i.h"
    printf 'static inline bool\n'
    sed -n '/^ieee80211_sta_keep_active(/,/^}/p' "$work/ieee80211_i.h"
    printf 'static inline u16\n'
    sed -n '/^ieee80211_info_set_tx_time_est(/,/^}/p' "$work/mac80211.h"
    sed -n '/^static inline s32 ieee80211_sta_deficit(/,/^}/p' "$work/tx.c"
    printf 'static void\n'
    sed -n '/^ieee80211_txq_set_active(/,/^}/p' "$work/tx.c"
    printf 'static bool\n'
    sed -n '/^ieee80211_txq_keep_active(/,/^}/p' "$work/tx.c"
    sed -n '/^struct ieee80211_txq \*ieee80211_next_txq(/,/^}/p; /^void __ieee80211_schedule_txq(/,/^}/p; /^DEFINE_STATIC_KEY_FALSE(aql_disable);/p; /^bool ieee80211_txq_airtime_check(/,/^}/p' "$work/tx.c"
    printf "static bool\n"
    sed -n '/^ieee80211_txq_schedule_airtime_check(/,/^}/p; /^void ieee80211_txq_schedule_start(/,/^}/p' "$work/tx.c"
    sed -n '/^void ieee80211_sta_register_airtime(/,/^}/p; /^void ieee80211_sta_update_pending_airtime(/,/^}/p' "$work/sta_info.c"
} > "$work/tx_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/tx_scheduler_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
cd "$repo"
if [ -n "$trace" ]; then
    cp "$trace" "$work/input"
else
    cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example tx_scheduler_trace -- generate > "$work/input"
fi
"$work/oracle" < "$work/input" > "$work/c-values"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example tx_scheduler_trace < "$work/input" > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    paste "$work/input" "$work/c-values" "$work/rust-values" | awk -F "\t" '$2 != $3 { print NR ": " $1; print "C: " $2; print "Rust: " $3; exit }'
    exit 1
fi
printf 'Matched %s original C WMM/AQL/TXQ trace operations.\n' "$(wc -l < "$work/input")"

