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
for file in hal.h wifi7/hal_desc.h wifi7/hal_rx.h dp.h dp_mon.h; do
    mkdir -p "$work/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/$driver/$file" > "$work/$file"
done
sed -n '/^#define HAL_TLV_64_/p; /^struct hal_tlv_64_hdr {/,/^}/p; /^struct hal_mon_buf_ring {/,/^}/p' "$work/hal.h" > "$work/monitor_definitions.inc"
sed -n '/^#define HAL_MON_DEST_/p; /^struct hal_mon_dest_desc {/,/^}/p; /^enum hal_mon_end_reason {/,/^};/p' "$work/wifi7/hal_desc.h" >> "$work/monitor_definitions.inc"
printf 'enum {\n' >> "$work/monitor_definitions.inc"
sed -n '/^[[:space:]]*HAL_RX_PPDU_END[[:space:]]*=/p; /^[[:space:]]*HAL_MON_BUF_ADDR[[:space:]]*=/p' "$work/wifi7/hal_desc.h" >> "$work/monitor_definitions.inc"
printf '};\n' >> "$work/monitor_definitions.inc"
sed -n '/^struct hal_rx_rxpcu_classification_overview {/,/^}/p' "$work/wifi7/hal_rx.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define DP_RXDMA_BUF_COOKIE_BUF_ID[[:space:]]/p; /^#define DP_RX_BUFFER_SIZE[[:space:]]/p' "$work/dp.h" >> "$work/monitor_definitions.inc"
sed -n '/^#define ATH12K_MON_RX_DOT11_OFFSET[[:space:]]/p; /^struct dp_mon_packet_info {/,/^};/p' "$work/dp_mon.h" >> "$work/monitor_definitions.inc"
"$@" -std=c17 -O2 -Wall -Wextra -Werror -I"$work" -c "$repo/scripts/reference/monitor_oracle.c" -o "$work/oracle.o"
"$@" "$work/oracle.o" -o "$work/oracle"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example monitor_reference > "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched original monitor source/destination layouts, HAL TLV masks and embedded capture reference extents.\n'
