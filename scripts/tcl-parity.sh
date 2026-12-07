#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive patch758 patch779 scratch target compiler [args...]
set -eu
archive=$(realpath "${1:?archive required}")
sg=$(realpath "${2:?patch 758 required}")
tso=$(realpath "${3:?patch 779 required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
printf '%s  %s\n' d68b588dbc3649937a011a2ad22be1e33d69d75bfcbacf68a4e89931b6a42b34 "$sg" | sha256sum --check --status
printf '%s  %s\n' 1c33da9fc58571f7562bf415b2d27b2f4908ab889edc18edb94809b1c355c90b "$tso" | sha256sum --check --status
scratch=$(realpath "${4:?scratch required}")
target=$(realpath -m "${5:?target required}")
shift 5
: "${1:?compiler required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/tcl-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in hal.h wifi7/hal_tx.h wifi7/hal_desc.h wifi7/hal_tx.c; do
    mkdir -p "$work/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define HAL_ADDR_MSB_REG_SHIFT[[:space:]]/p; /^#define BUFFER_ADDR_INFO/p; /^enum hal_tcl_encap_type {/,/^};/p; /^enum hal_tcl_desc_type {/,/^};/p; /^enum hal_encrypt_type {/,/^};/p; /^struct ath12k_buffer_addr {/,/^}/p' "$work/hal.h" > "$work/tcl_defs.inc"
sed -n '/^struct hal_tx_info {/,/^};/p' "$work/wifi7/hal_tx.h" >> "$work/tcl_defs.inc"
sed -n '/^#define HAL_TCL_DATA_CMD_INFO/p; /^struct hal_tcl_data_cmd {/,/^}/p; /^#define HAL_TX_MSDU_EXT_INFO/p' "$work/wifi7/hal_desc.h" >> "$work/tcl_defs.inc"
sed -n '/^+#define HAL_TX_MSDU_EXT_TSO_INFO/p' "$tso" | sed 's/^+//' >> "$work/tcl_defs.inc"
sed -n '/^+struct hal_tx_msdu_ext_buffer {/,/^+};/p' "$sg" | sed -n '/^[ +]/{s/^.//;p;}' >> "$work/tcl_defs.inc"
# Reconstruct the changed struct from its final patch hunk, retaining context.
sed -n '/^ struct hal_tx_msdu_ext_desc {/,/^ };/p' "$tso" | sed -n '/^[ +]/{s/^.//;p;}' >> "$work/tcl_defs.inc"
sed -n '/^void ath12k_wifi7_hal_tx_cmd_desc_setup(/,/^}/p' "$work/wifi7/hal_tx.c" > "$work/tcl_helpers.inc"
printf 'static void\n' >> "$work/tcl_helpers.inc"
sed -n '/^+ath12k_wifi7_hal_tx_ext_set_buffer(/,/^+}/p' "$sg" | sed 's/^+//' >> "$work/tcl_helpers.inc"
printf 'static void\n' >> "$work/tcl_helpers.inc"
sed -n '/^+ath12k_wifi7_tso_encode(/,/^+}/p' "$tso" | sed 's/^+//' >> "$work/tcl_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/tcl_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example tcl_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 65,536 TCL commands, 8,192 scatter/gather descriptors and 24,576 TSO descriptors.\n'
