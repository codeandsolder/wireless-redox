#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive patch733 scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
patch=$(realpath "${2:?Wave 7 patch 733 required}")
printf '%s  %s\n' 28ec18371590572a121b6136aa6deb4c5018b6ea74baabc5d797c55a8ca2259b "$patch" | sha256sum --check --status
scratch=$(realpath "${3:?scratch directory required}")
target=$(realpath -m "${4:?Cargo target directory required}")
shift 4
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/rx-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
driver=drivers/net/wireless/ath/ath12k
src="$work/$driver"
for file in hal.h dp.h wmi.h wifi7/hal.h wifi7/hal_qcn9274.c wifi7/hal_desc.h wifi7/hal_rx.h wifi7/hal_rx.c wifi7/dp_rx.c; do
    mkdir -p "$src/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/$driver/$file" > "$src/$file"
done
(cd "$work"; git apply --include="$driver/hal.h" --include="$driver/wifi7/hal.h" --include="$driver/wifi7/hal_qcn9274.c" --include="$driver/wifi7/hal_rx.c" "$patch")
sed -n '/^#define BUFFER_ADDR_INFO/p; /^enum hal_wbm_rel_src_module {/,/^};/p; /^enum hal_wbm_rel_desc_type {/,/^};/p; /^enum hal_reo_dest_ring_push_reason {/,/^};/p; /^enum hal_rx_buf_return_buf_manager {/,/^};/p; /^struct ath12k_buffer_addr {/,/^}/p' "$src/hal.h" > "$work/rx_definitions.inc"
sed -n '/^enum ath12k_peer_metadata_version {/,/^};/p' "$src/wmi.h" >> "$work/rx_definitions.inc"
sed -n '/^#define RX_MPDU_DESC_/p; /^#define RX_MSDU_DESC_INFO0_/p; /^struct rx_mpdu_desc {/,/^}/p; /^struct rx_msdu_desc {/,/^}/p; /^#define HAL_REO_DEST_RING_INFO0_/p; /^struct hal_reo_dest_ring {/,/^}/p; /^#define HAL_WBM_RELEASE_RX_/p; /^#define HAL_WBM_RELEASE_INFO0_/p; /^#define HAL_WBM_RELEASE_INFO3_/p; /^struct hal_wbm_release_ring_cc_rx {/,/^}/p; /^struct hal_wbm_release_ring {/,/^}/p' "$src/wifi7/hal_desc.h" >> "$work/rx_definitions.inc"
sed -n '/^struct hal_rx_wbm_rel_info {/,/^};/p' "$src/wifi7/hal_rx.h" >> "$work/rx_definitions.inc"
sed -n '/^struct ath12k_hw_hal_params {/,/^};/p; /^struct ath12k_hal_tcl_to_wbm_rbm_map[[:space:]]*{/,/^};/p' "$src/hal.h" >> "$work/rx_definitions.inc"
printf 'static inline enum hal_rx_buf_return_buf_manager\n' >> "$work/rx_definitions.inc"
sed -n '/^ath12k_hal_rx_rel_rbm(/,/^}/p' "$src/hal.h" >> "$work/rx_definitions.inc"
sed -n '/^#define DP_TCL_NUM_RING_MAX[[:space:]]/p' "$src/dp.h" >> "$work/rx_definitions.inc"
sed -n '/^#define HAL_WBM_SW_COOKIE_CONV_CFG_WBM2SW/p' "$src/wifi7/hal.h" >> "$work/rx_definitions.inc"
sed -n '/^const struct ath12k_hw_hal_params ath12k_hw_hal_params_qcn9274 = {/,/^};/p; /^const struct ath12k_hw_hal_params ath12k_hw_hal_params_ipq5332 = {/,/^};/p' "$src/wifi7/hal_qcn9274.c" >> "$work/rx_definitions.inc"
for profile in qcn9274 ipq5332; do
    printf 'const struct ath12k_hal_tcl_to_wbm_rbm_map\n' >> "$work/rx_definitions.inc"
    sed -n "/^ath12k_hal_tcl_to_wbm_rbm_map_${profile}\[/,/^};/p" "$src/wifi7/hal_qcn9274.c" >> "$work/rx_definitions.inc"
done
sed -n '/^void ath12k_wifi7_hal_rx_buf_addr_info_set(/,/^}/p; /^void ath12k_wifi7_hal_rx_buf_addr_info_get(/,/^}/p; /^int ath12k_wifi7_hal_wbm_desc_parse_err(/,/^}/p' "$src/wifi7/hal_rx.c" > "$work/rx_helpers.inc"
sed -n '/^static u16 ath12k_wifi7_dp_rx_get_peer_id(/,/^}/p' "$src/wifi7/dp_rx.c" >> "$work/rx_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/rx_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example rx_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 65,536 refill address descriptors, 262,144 peer metadata records and 131,072 patched WBM RX parser cases and both release-ring profiles.\n'
