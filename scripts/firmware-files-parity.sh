#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/firmware-files-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in core.c hw.h fw.c fw.h; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define ATH12K_BOARD_MAGIC/p; /^#define ATH12K_BOARD_API2_FILE/p; /^struct ath12k_fw_ie {/,/^};/p; /^enum ath12k_bd_ie_board_type {/,/^};/p; /^enum ath12k_bd_ie_regdb_type {/,/^};/p; /^enum ath12k_bd_ie_type {/,/^};/p; /^static inline const char \*ath12k_bd_ie_type_str(/,/^}/p' "$work/hw.h" > "$work/firmware_types.inc"
sed -n '/^#define ATH12K_FIRMWARE_MAGIC/p; /^enum ath12k_fw_ie_type {/,/^};/p; /^enum ath12k_fw_features {/,/^};/p' "$work/fw.h" >> "$work/firmware_types.inc"
sed -n '/^static int __ath12k_core_create_board_name(/,/^}/p; /^static int ath12k_core_parse_bd_ie_board(/,/^}/p; /^static int ath12k_core_fetch_board_data_api_n(/,/^}/p' "$work/core.c" > "$work/board_helpers.inc"
sed -n '/^static int ath12k_fw_request_firmware_api_n(/,/^}/p' "$work/fw.c" > "$work/manifest_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/firmware_files_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" "$work/cases" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example firmware_files_reference < "$work/cases" > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 4,096 original board-name/container selections and 2,048 firmware feature/image manifests.\n'
