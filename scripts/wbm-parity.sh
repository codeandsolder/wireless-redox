#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive wave7-patch scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports archive required}")
patch=$(realpath "${2:?Wave 7 patch 752 required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
printf '%s  %s\n' bbf9d889391abb38317f6ff4194a2ee340c177d5ca9949c9addecbb40400a726 "$patch" | sha256sum --check --status
scratch=$(realpath "${3:?scratch directory required}")
target=$(realpath -m "${4:?Cargo target directory required}")
shift 4
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/wbm-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in hal.h dp.h dp.c dp_htt.h wifi7/hal_desc.h; do
    mkdir -p "$work/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum hal_wbm_rel_src_module {/,/^};/p; /^enum hal_wbm_htt_tx_comp_status {/,/^};/p; /^#define BUFFER_ADDR_INFO1_SW_COOKIE[[:space:]]/p' "$work/hal.h" > "$work/wbm_definitions.inc"
sed -n '/^#define ATH12K_CC_PPT_SHIFT[[:space:]]/p; /^#define ATH12K_DP_CC_COOKIE_/p; /^#define ATH12K_MAX_SPT_ENTRIES[[:space:]]/p; /^#define MAX_TQM_RELEASE_REASON[[:space:]]/p; /^#define MAX_FW_TX_STATUS[[:space:]]/p' "$work/dp.h" >> "$work/wbm_definitions.inc"
sed -n '/^#define HAL_WBM_COMPL_TX_INFO/p; /^#define HAL_TX_RATE_STATS_INFO0_/p; /^struct hal_tx_rate_stats {/,/^}/p; /^struct hal_wbm_completion_ring_tx {/,/^}/p' "$work/wifi7/hal_desc.h" >> "$work/wbm_definitions.inc"
sed -n '/^#define HTT_TX_WBM_COMP_INFO1_/p; /^#define HTT_TX_WBM_COMP_INFO2_ACK_RSSI[[:space:]]/p' "$work/dp_htt.h" >> "$work/wbm_definitions.inc"
sed -n '/^static u32 ath12k_dp_cc_cookie_gen(/,/^}/p' "$work/dp.c" > "$work/wbm_helpers.inc"
printf 'static bool\n' >> "$work/wbm_helpers.inc"
sed -n '/^+ath12k_wifi7_tx_completion_is_release(/,/^+}/p' "$patch" | sed 's/^+//' >> "$work/wbm_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wbm_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wbm_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 128 patched terminal predicates, release counters, 1,048,576 wire cookies and 8,192 packed completion records.\n'
