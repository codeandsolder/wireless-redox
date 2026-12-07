#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive patch737 scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports archive required}")
patch=$(realpath "${2:?Wave 7 patch 737 required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
printf '%s  %s\n' c2e4dff5bfa73b54a86b5e902547fc07ac4ff56c6adf3239a2942d51d6119676 "$patch" | sha256sum --check --status
scratch=$(realpath "${3:?scratch directory required}")
target=$(realpath -m "${4:?Cargo target directory required}")
shift 4
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/rx-compact-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
driver=drivers/net/wireless/ath/ath12k
for file in hal.h wifi7/hal_rx.h wifi7/hal_rx_desc.h wifi7/hal_qcn9274.c; do
    mkdir -p "$work/$driver/$(dirname "$file")"
    tar --zstd -xOf "$archive" "backports-7.2/$driver/$file" > "$work/$driver/$file"
done
# Patch the actual original helper, not a second hand-written decoder.
(cd "$work"; git apply --include="$driver/wifi7/hal_qcn9274.c" "$patch")
src="$work/$driver"
sed -n '/^enum hal_encrypt_type {/,/^};/p; /^struct hal_rx_desc_data {/,/^};/p' "$src/hal.h" > "$work/compact_definitions.inc"
sed -n '/^#define HAL_RX_MPDU_ERR_/p' "$src/wifi7/hal_rx.h" >> "$work/compact_definitions.inc"
sed -n '/^#define RX_MSDU_END_/p; /^#define RX_MPDU_START_INFO[245]_/p; /^enum rx_desc_decrypt_status_code {/,/^};/p; /^#define QCN9274_[A-Z_]*_SELECT_/p; /^#define QCN9274_MPDU_START_WMASK /,/QCN9274_MPDU_START_SELECT_ADDR4_47_0_QOS_CTRL)/p; /^#define QCN9274_MSDU_END_WMASK /,/QCN9274_MSDU_END_SELECT_INFO13_INFO14)/p; /^struct rx_mpdu_start_qcn9274_compact {/,/^}/p; /^struct rx_msdu_end_qcn9274_compact {/,/^}/p; /^struct hal_rx_desc_qcn9274_compact {/,/^}/p' "$src/wifi7/hal_rx_desc.h" >> "$work/compact_definitions.inc"
awk '
/^(bool|u8|u16|u32|u8 \*|static u32|void) +\*?ath12k_/ {
    if ($0 ~ /_qcn9274\(/ &&
        $0 !~ /copy_end_tlv|set_msdu_len|get_msdu_payload|get_crypto_hdr|get_dot11_hdr|create_config|setup/) {
        emit=1
    }
}
emit {print}
/^}/ {emit=0}
' "$src/wifi7/hal_qcn9274.c" > "$work/compact_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/rx_compact_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example rx_compact_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched compact RX descriptor geometry, qword masks and 65,536 patched first/final metadata extractions.\n'
