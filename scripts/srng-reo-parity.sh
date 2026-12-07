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
work=$(mktemp -d "$scratch/srng-reo-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in hal.h hal.c wifi7/hal.h wifi7/hal_desc.h wifi7/hal_rx.c wifi7/dp_rx.c; do
    mkdir -p "$work/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define HAL_TLV_HDR_TAG[[:space:]]/p; /^#define HAL_TLV_HDR_LEN[[:space:]]/p; /^#define HAL_MAX_AVAIL_BLK_RES[[:space:]]/p; /^struct hal_tlv_64_hdr {/,/^}/p; /^struct ath12k_hal_reo_cmd {/,/^};/p' "$work/hal.h" > "$work/srng_reo_definitions.inc"
sed -n '/^#define HAL_REO_CMD_FLG_/p; /^#define HAL_REO_CMD_UPD[012]_/p' "$work/wifi7/hal.h" >> "$work/srng_reo_definitions.inc"
sed -n '/^enum hal_tlv_tag {/,/^};/p; /^enum hal_rx_reo_queue_pn_size {/,/^};/p; /^#define HAL_REO_CMD_HDR_INFO0_/p; /^#define HAL_REO_GET_QUEUE_STATS_INFO0_/p; /^#define HAL_REO_FLUSH_CACHE_INFO0_/p; /^#define HAL_REO_UPD_RX_QUEUE_INFO[012]_/p; /^struct hal_reo_cmd_hdr {/,/^}/p; /^struct hal_reo_get_queue_stats {/,/^}/p; /^struct hal_reo_flush_cache {/,/^}/p; /^struct hal_reo_update_rx_queue {/,/^}/p' "$work/wifi7/hal_desc.h" >> "$work/srng_reo_definitions.inc"
sed -n '/^void \*ath12k_hal_srng_dst_peek(/,/^}/p; /^void \*ath12k_hal_srng_dst_get_next_entry(/,/^}/p; /^int ath12k_hal_srng_dst_num_free(/,/^}/p; /^int ath12k_hal_srng_src_num_free(/,/^}/p; /^void \*ath12k_hal_srng_src_get_next_entry(/,/^}/p; /^void \*ath12k_hal_srng_src_peek(/,/^}/p; /^void \*ath12k_hal_encode_tlv64_hdr(/,/^}/p' "$work/hal.c" > "$work/srng_reo_helpers.inc"
# The update-queue declaration is split after static int.
sed -n '/^static int ath12k_wifi7_hal_reo_cmd_queue_stats(/,/^}/p; /^static int ath12k_wifi7_hal_reo_cmd_flush_cache(/,/^}/p' "$work/wifi7/hal_rx.c" >> "$work/srng_reo_helpers.inc"
printf 'static int\n' >> "$work/srng_reo_helpers.inc"
sed -n '/^ath12k_wifi7_hal_reo_cmd_update_rx_queue(/,/^}/p' "$work/wifi7/hal_rx.c" >> "$work/srng_reo_helpers.inc"
sed -n '/^void ath12k_wifi7_dp_setup_pn_check_reo_cmd(/,/^}/p' "$work/wifi7/dp_rx.c" >> "$work/srng_reo_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/srng_reo_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
cd "$repo"
for domain in rings commands; do
    "$work/oracle" "$domain" > "$work/c-values"
    cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example srng_reo_reference -- "$domain" > "$work/rust-values"
    require_oracle_evidence "$work/c-values" "$work/rust-values"
    cmp "$work/c-values" "$work/rust-values"
done
printf 'Matched 137,216 original C source/destination ring trace steps and 655,360 REO command descriptors (131,072 PN configurations).\n'
