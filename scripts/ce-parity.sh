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
work=$(mktemp -d "$scratch/ce-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in hal.c hal.h hal_desc.h; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/wifi7/$file" > "$work/$file"
done
sed -n '/^#define HAL_ADDR_LSB_REG_MASK[[:space:]]/p; /^#define HAL_ADDR_MSB_REG_SHIFT[[:space:]]/p' "$work/hal.h" > "$work/ce_definitions.inc"
sed -n '/^#define HAL_CE_SRC_DESC_/p; /^#define HAL_CE_DEST_DESC_/p; /^#define HAL_CE_DST_STATUS_DESC_/p; /^struct hal_ce_srng_src_desc {/,/^}/p; /^struct hal_ce_srng_dest_desc {/,/^}/p; /^struct hal_ce_srng_dst_status_desc {/,/^}/p' "$work/hal_desc.h" >> "$work/ce_definitions.inc"
sed -n '/^void ath12k_wifi7_hal_ce_src_set_desc(/,/^}/p; /^void ath12k_wifi7_hal_ce_dst_set_desc(/,/^}/p; /^u32 ath12k_wifi7_hal_ce_dst_status_get_length(/,/^}/p' "$work/hal.c" > "$work/ce_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/ce_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example ce_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 131,072 CE source, destination and status descriptor cases.\n'
