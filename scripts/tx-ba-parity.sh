#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Replay TX BA lifecycle and wire traces through original pinned Linux C.
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/tx-ba-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for source in agg-tx agg-rx ht; do
    tar --zstd -xOf "$archive" "backports-7.2/net/mac80211/$source.c" > "$work/$source.c"
done
for header in include/linux/ieee80211.h include/linux/ieee80211-ht.h include/net/mac80211.h net/mac80211/sta_info.h; do
    tar --zstd -xOf "$archive" "backports-7.2/$header" > "$work/$(basename "$header")"
done
{
    sed -n '/^#define IEEE80211_ADDBA_EXT_/p; /^struct ieee80211_addba_ext_ie {/,/^} __packed;/p; /^#define TU_TO_/p' "$work/ieee80211.h"
    printf 'enum {\n'
    sed -n '/^[[:space:]]*WLAN_CATEGORY_BACK =/p; /^[[:space:]]*WLAN_EID_ADDBA_EXT =/p; /^[[:space:]]*WLAN_REASON_QSTA_NOT_USE =/p; /^[[:space:]]*WLAN_STATUS_SUCCESS =/p' "$work/ieee80211.h"
    printf '};\n'
    sed -n '/^#define IEEE80211_ADDBA_PARAM_/p; /^#define IEEE80211_MAX_AMPDU_BUF_/p; /^enum ieee80211_back_actioncode {/,/^};/p; /^enum ieee80211_back_parties {/,/^};/p' "$work/ieee80211-ht.h"
    sed -n '/^#define ADDBA_RESP_INTERVAL /p; /^#define HT_AGG_STATE_/p; /^enum ieee80211_agg_stop_reason {/,/^};/p' "$work/sta_info.h"
    sed -n '/^enum ieee80211_ampdu_mlme_action {/,/^};/p; /^#define IEEE80211_AMPDU_TX_START_/p; /^struct ieee80211_ampdu_params {/,/^};/p' "$work/mac80211.h"
} > "$work/constants.inc"
{
    sed -n '/^void ieee80211_add_addbaext(/,/^}/p; /^u8 ieee80211_retrieve_addba_ext_data(/,/^}/p' "$work/agg-rx.c"
    sed -n '/^void ieee80211_send_delba(/,/^}/p' "$work/ht.c"
    sed -n '/^static void ieee80211_send_addba_request(/,/^}/p; /^int __ieee80211_stop_tx_ba_session(/,/^}/p; /^static void sta_addba_resp_timer_expired(/,/^}/p; /^static void ieee80211_send_addba_with_timeout(/,/^}/p; /^void ieee80211_tx_ba_session_handle_start(/,/^}/p; /^static void sta_tx_agg_session_timer_expired(/,/^}/p; /^static void ieee80211_agg_tx_operational(/,/^}/p; /^void ieee80211_start_tx_ba_cb(/,/^}/p; /^void ieee80211_stop_tx_ba_cb(/,/^}/p; /^void ieee80211_process_addba_resp(/,/^}/p' "$work/agg-tx.c"
} > "$work/functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/tx_ba_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-unused-variable -I.
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example tx_ba_reference -- "$work/cases" > "$work/rust-values"
"$work/oracle" < "$work/cases" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    diff -u "$work/c-values" "$work/rust-values" | head -80
    exit 1
fi
printf 'Matched %s original C transmit Block Ack lifecycle traces.\n' "$(wc -l < "$work/cases")"
