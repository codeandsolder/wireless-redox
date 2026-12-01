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
work=$(mktemp -d "$scratch/rx-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in hal.h wmi.h wifi7/hal_desc.h wifi7/hal_rx.h wifi7/hal_rx.c wifi7/dp_rx.c; do
    mkdir -p "$work/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define BUFFER_ADDR_INFO/p; /^enum hal_wbm_rel_src_module {/,/^};/p; /^enum hal_wbm_rel_desc_type {/,/^};/p; /^enum hal_reo_dest_ring_push_reason {/,/^};/p; /^enum hal_rx_buf_return_buf_manager {/,/^};/p; /^struct ath12k_buffer_addr {/,/^}/p' "$work/hal.h" > "$work/rx_definitions.inc"
sed -n '/^enum ath12k_peer_metadata_version {/,/^};/p' "$work/wmi.h" >> "$work/rx_definitions.inc"
sed -n '/^#define RX_MPDU_DESC_/p; /^#define RX_MSDU_DESC_INFO0_/p; /^struct rx_mpdu_desc {/,/^}/p; /^struct rx_msdu_desc {/,/^}/p; /^#define HAL_REO_DEST_RING_INFO0_/p; /^struct hal_reo_dest_ring {/,/^}/p; /^#define HAL_WBM_RELEASE_RX_/p; /^#define HAL_WBM_RELEASE_INFO0_/p; /^#define HAL_WBM_RELEASE_INFO3_/p; /^struct hal_wbm_release_ring_cc_rx {/,/^}/p; /^struct hal_wbm_release_ring {/,/^}/p' "$work/wifi7/hal_desc.h" >> "$work/rx_definitions.inc"
sed -n '/^struct hal_rx_wbm_rel_info {/,/^};/p' "$work/wifi7/hal_rx.h" >> "$work/rx_definitions.inc"
sed -n '/^void ath12k_wifi7_hal_rx_buf_addr_info_set(/,/^}/p; /^void ath12k_wifi7_hal_rx_buf_addr_info_get(/,/^}/p; /^int ath12k_wifi7_hal_wbm_desc_parse_err(/,/^}/p' "$work/wifi7/hal_rx.c" > "$work/rx_helpers.inc"
sed -n '/^static u16 ath12k_wifi7_dp_rx_get_peer_id(/,/^}/p' "$work/wifi7/dp_rx.c" >> "$work/rx_helpers.inc"
"$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I"$work" -c "$repo/scripts/reference/rx_oracle.c" -o "$work/oracle.o"
"$@" "$work/oracle.o" -o "$work/oracle"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example rx_reference > "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 65,536 refill address descriptors, 262,144 peer metadata records and 65,536 WBM RX parser cases.\n'
