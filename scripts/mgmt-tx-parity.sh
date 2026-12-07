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
work=$(mktemp -d "$scratch/mgmt-tx-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum wmi_tlv_tag {/,/^};/p; /^#define WMI_MGMT_SEND_DOWNLD_LEN/p; /^#define WMI_MGMT_LINK_AGNOSTIC_ID/p; /^struct wmi_mgmt_send_cmd {/,/^}/p; /^struct ath12k_wmi_mlo_mgmt_send_params {/,/^}/p; /^struct ath12k_wmi_mgmt_send_tx_params {/,/^}/p' "$work/wmi.h" > "$work/definitions.inc"
sed -n '/^static u32 ath12k_wmi_mgmt_get_freq(/,/^}/p; /^int ath12k_wmi_mgmt_send(/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mgmt_tx_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example mgmt_tx_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 16,384 original C management TX commands.\n'
