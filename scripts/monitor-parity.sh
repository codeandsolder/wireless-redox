#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/monitor-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
driver=drivers/net/wireless/ath/ath12k
for file in hal.h wifi7/hal_desc.h wifi7/hal_rx.h dp.h dp_mon.h wifi7/hal_rx_desc.h; do
    mkdir -p "$work/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/$driver/$file" > "$work/$file"
done
sed -n '/^#define HAL_TLV_64_/p; /^struct hal_tlv_64_hdr {/,/^}/p; /^struct hal_mon_buf_ring {/,/^}/p' "$work/hal.h" > "$work/monitor_definitions.inc"
sed -n '/^#define HAL_MON_DEST_/p; /^struct hal_mon_dest_desc {/,/^}/p; /^enum hal_mon_end_reason {/,/^};/p' "$work/wifi7/hal_desc.h" >> "$work/monitor_definitions.inc"
printf 'enum {\n' >> "$work/monitor_definitions.inc"
sed -n '/^[[:space:]]*HAL_RX_PPDU_END[[:space:]]*=/p; /^[[:space:]]*HAL_MON_BUF_ADDR[[:space:]]*=/p' "$work/wifi7/hal_desc.h" >> "$work/monitor_definitions.inc"
printf '};\n' >> "$work/monitor_definitions.inc"
sed -n '/^struct hal_rx_rxpcu_classification_overview {/,/^}/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define HAL_RX_PPDU_START_INFO/p; /^#define HAL_RX_PPDU_END_USER_STATS_INFO/p; /^#define HAL_RX_RSSI_LEGACY_INFO/p; /^#define HAL_RX_PPDU_END_DURATION/p; /^#define HAL_RX_CMN_USR_INFO/p; /^#define HAL_RX_USR_INFO/p; /^struct hal_rx_ppdu_start {/,/^}/p; /^struct hal_rx_ppdu_end_user_stats {/,/^}/p; /^struct hal_rx_ppdu_end_user_stats_ext {/,/^}/p; /^struct hal_rx_phyrx_rssi_legacy_info {/,/^}/p; /^struct hal_rx_ppdu_end_duration {/,/^}/p; /^struct hal_phyrx_common_user_info {/,/^}/p; /^struct hal_receive_user_info {/,/^}/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define DP_RXDMA_BUF_COOKIE_BUF_ID[[:space:]]/p; /^#define DP_RX_BUFFER_SIZE[[:space:]]/p' "$work/dp.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define ATH12K_MON_RX_DOT11_OFFSET[[:space:]]/p; /^struct dp_mon_packet_info {/,/^};/p' "$work/dp_mon.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define HAL_RX_MPDU_START_INFO/p; /^struct hal_rx_mpdu_start {/,/^}/p; /^struct hal_rx_msdu_end {/,/^}/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define RX_MPDU_START_INFO4_/p; /^struct rx_mpdu_start_qcn9274 {/,/^}/p' "$work/wifi7/hal_rx_desc.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define RX_MSDU_END_INFO11_DECAP_FORMAT/p; /^#define RX_MSDU_END_INFO13_.*ERR/p' "$work/wifi7/hal_rx_desc.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define ATH12K_MON_RX_PKT_OFFSET[[:space:]]/p' "$work/dp_mon.h" >> "$work/monitor_definitions.inc"
# Extract the original signal structures and both HAL/radiotap field masks.
tar --zstd -xOf "$archive" backports-7.2/include/net/ieee80211_radiotap.h > "$work/radiotap.h"
sed -n '/^#define HAL_RX_USIG_/p; /^struct hal_mon_usig_cmn {/,/^}/p; /^struct hal_mon_usig_tb {/,/^}/p; /^struct hal_mon_usig_mu {/,/^}/p; /^union hal_mon_usig_non_cmn {/,/^}/p; /^struct hal_mon_usig_hdr {/,/^}/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^enum ieee80211_radiotap_eht_usig_common {/,/^};/p; /^enum ieee80211_radiotap_eht_usig_mu {/,/^};/p; /^enum ieee80211_radiotap_eht_usig_tb {/,/^};/p' "$work/radiotap.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define HAL_RX_EHT_SIG_/p; /^struct hal_eht_sig_.* {/,/^}/p; /^union hal_eht_sig_user_field {/,/^}/p; /^enum hal_eht_bw {/,/^};/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define HAL_EHT_RU_26[[:space:]]/,/^void ath12k_wifi7_hal_reo_status_queue_stats/{ /^void /!p; }' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^enum ieee80211_radiotap_eht_known {/,/^};/p; /^enum ieee80211_radiotap_eht_data {/,/^};/p; /^enum ieee80211_radiotap_eht_user_info {/,/^};/p' "$work/radiotap.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define HAL_RX_HE_SIG_/p; /^struct hal_rx_he_sig_.* {/,/^}/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^enum ieee80211_radiotap_he_bits {/,/^};/p; /^enum ieee80211_radiotap_he_mu_bits {/,/^};/p' "$work/radiotap.h" >> "$work/monitor_definitions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/monitor_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example monitor_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched original monitor source/destination layouts, HAL TLV masks, embedded capture reference extents and flags, typed telemetry, MPDU/MSDU fields, U-SIG, EHT-SIG MRU placement fields, HE-SIG-A/B monitor fields, full MAC header validity and layout.\n'
