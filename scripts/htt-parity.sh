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
for file in dp_htt.h dp_htt.c hal.h dp.h; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define HTT_SRNG_SETUP_CMD_/p; /^#define HTT_OPTION_/p; /^#define HTT_TAG_TCL_METADATA_VERSION[[:space:]]/p; /^#define HTT_TCL_METADATA_VER_SZ[[:space:]]/p; /^#define HTT_TARGET_VERSION_/p; /^enum htt_h2t_msg_type {/,/^};/p; /^enum htt_srng_ring_type {/,/^};/p; /^enum htt_srng_ring_id {/,/^};/p; /^struct htt_srng_setup_cmd {/,/^}/p; /^struct htt_ver_req_cmd {/,/^}/p' "$work/dp_htt.h" > "$work/htt_definitions.inc"
sed -n '/^#define HAL_ADDR_LSB_REG_MASK[[:space:]]/p; /^#define HAL_ADDR_MSB_REG_SHIFT[[:space:]]/p; /^#define HAL_SRNG_FLAGS_/p; /^enum hal_ring_type {/,/^};/p; /^struct hal_srng_params {/,/^};/p' "$work/hal.h" >> "$work/htt_definitions.inc"
# These are enum members, not standalone macros. Preserve their original values.
printf 'enum { HAL_SRNG_RING_ID_DMAC_CMN_ID_START = 160,\n' >> "$work/htt_definitions.inc"
sed -n '/^[[:space:]]*HAL_SRNG_SW2RXDMA_BUF[01] = /p' "$work/hal.h" >> "$work/htt_definitions.inc"
printf '};\n' >> "$work/htt_definitions.inc"
sed -n '/^#define DP_SW2HW_MACID(/p' "$work/dp.h" >> "$work/htt_definitions.inc"
# DP_SW2HW_MACID can live in dp_cmn.h in a different backport generation.
if ! rg -q '^#define DP_SW2HW_MACID' "$work/htt_definitions.inc"; then
    tar --zstd -xOf "$archive" backports-7.2/drivers/net/wireless/ath/ath12k/dp_cmn.h | sed -n '/^#define DP_SW2HW_MACID(/p' >> "$work/htt_definitions.inc"
fi
printf 'static int\n' > "$work/htt_helpers.inc"
sed -n '/^ath12k_dp_tx_get_ring_id_type(/,/^}/p; /^int ath12k_dp_tx_htt_srng_setup(/,/^}/p; /^int ath12k_dp_tx_htt_h2t_ver_req_msg(/,/^}/p' "$work/dp_htt.c" >> "$work/htt_helpers.inc"
"$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I"$work" -c "$repo/scripts/reference/htt_oracle.c" -o "$work/oracle.o"
"$@" "$work/oracle.o" -o "$work/oracle"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example htt_reference > "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 2 original C HTT version requests and 220,320 SRNG setup messages.\n'
