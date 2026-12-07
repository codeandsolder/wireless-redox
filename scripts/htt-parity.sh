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
work=$(mktemp -d "$scratch/htt-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in dp_htt.h dp_htt.c hal.h dp.h mac.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define HTT_RX_RING_SELECTION_CFG_/p; /^struct htt_rx_ring_selection_cfg_cmd {/,/^}/p; /^struct htt_rx_ring_tlv_filter {/,/^}/p; /^#define HTT_SRNG_SETUP_CMD_/p; /^#define HTT_OPTION_/p; /^#define HTT_TAG_TCL_METADATA_VERSION[[:space:]]/p; /^#define HTT_TCL_METADATA_VER_SZ[[:space:]]/p; /^#define HTT_TARGET_VERSION_/p; /^enum htt_h2t_msg_type {/,/^};/p; /^enum htt_srng_ring_type {/,/^};/p; /^enum htt_srng_ring_id {/,/^};/p; /^struct htt_srng_setup_cmd {/,/^}/p; /^struct htt_ver_req_cmd {/,/^}/p' "$work/dp_htt.h" > "$work/htt_definitions.inc"
sed -n '/^#define HAL_ADDR_LSB_REG_MASK[[:space:]]/p; /^#define HAL_ADDR_MSB_REG_SHIFT[[:space:]]/p; /^#define HAL_SRNG_FLAGS_/p; /^enum hal_ring_type {/,/^};/p; /^struct hal_srng_params {/,/^};/p' "$work/hal.h" >> "$work/htt_definitions.inc"
printf 'enum {\n' >> "$work/htt_definitions.inc"
sed -n '/^[[:space:]]*HAL_SRNG_RING_ID_DMAC_CMN_ID_START = /p; /^[[:space:]]*HAL_SRNG_SW2RXDMA_BUF[01] = /p' "$work/hal.h" >> "$work/htt_definitions.inc"
printf '};\n' >> "$work/htt_definitions.inc"
sed -n '/^#define DP_SW2HW_MACID(/p' "$work/dp.h" >> "$work/htt_definitions.inc"
printf 'static int\n' > "$work/htt_helpers.inc"
sed -n '/^ath12k_dp_tx_get_ring_id_type(/,/^}/p; /^int ath12k_dp_tx_htt_srng_setup(/,/^}/p; /^int ath12k_dp_tx_htt_h2t_ver_req_msg(/,/^}/p; /^int ath12k_dp_tx_htt_rx_filter_setup(/,/^}/p' "$work/dp_htt.c" >> "$work/htt_helpers.inc"
# Original monitor policy definitions and functions, rather than a second
# hand-constructed C encoding of the native filter values.
sed -n '/^enum htt_rx_filter_tlv_flags {/,/^};/p; /^enum htt_rx_.*pkt_filter_tlv_.* {/,/^};/p; /^#define HTT_RX_FP_MGMT_FILTER_FLAGS0 /,/^[[:space:]]*HTT_RX_FILTER_TLV_FLAGS_PPDU_START_USER_INFO)/p' "$work/dp_htt.h" >> "$work/htt_definitions.inc"
sed -n '/^#define HTT_RX_RING_TLV_DROP_THRESHOLD_VALUE/p; /^#define HTT_RX_RING_DEFAULT_DMA_LENGTH/p; /^#define HTT_RX_RING_PKT_TLV_OFFSET/p' "$work/dp_htt.h" >> "$work/htt_definitions.inc"
sed -n '/^#define DP_RXDMA_REFILL_RING_SIZE[[:space:]]/p; /^#define RX_MON_STATUS_BASE_BUF_SIZE[[:space:]]/p; /^#define RX_MON_STATUS_BUF_ALIGN[[:space:]]/p; /^#define RX_MON_STATUS_BUF_RESERVATION[[:space:]]/p; /^#define RX_MON_STATUS_BUF_SIZE[[:space:]]/,/SKB_DATA_ALIGN(sizeof(struct skb_shared_info))))/p' "$work/dp.h" >> "$work/htt_definitions.inc"
sed -n '/^const struct htt_rx_ring_tlv_filter ath12k_mac_mon_status_filter_default = {/,/^};/p' "$work/mac.c" >> "$work/htt_helpers.inc"
sed -n '/^int ath12k_dp_tx_htt_rx_monitor_mode_ring_config(/,/^}/p' "$work/dp_htt.c" >> "$work/htt_helpers.inc"
printf '#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored "-Wsign-compare"\n' >> "$work/htt_helpers.inc"
sed -n '/^static int ath12k_mac_config_mon_status_default(/,/^}/p' "$work/mac.c" >> "$work/htt_helpers.inc"
printf '#pragma GCC diagnostic pop\n' >> "$work/htt_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/htt_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example htt_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 2 original C HTT version requests and 220,320 SRNG setup messages and 6,912 RX selection commands and 48 original monitor mode publications.\n'
