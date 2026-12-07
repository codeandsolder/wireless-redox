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
work=$(mktemp -d "$scratch/wmi-beacon-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum wmi_tlv_tag {/,/^};/p; /^enum wmi_cmd_group {/,/^};/p; /^#define WMI_TLV_CMD(/p; /^#define WMI_EMA_BEACON_/p; /^#define WMI_BEACON_PROTECTION_EN_BIT/p; /^struct ath12k_wmi_bcn_tmpl_ema_arg {/,/^}/p; /^struct wmi_bcn_tmpl_cmd {/,/^}/p; /^struct ath12k_wmi_bcn_prb_info_params {/,/^}/p' "$work/wmi.h" > "$work/definitions.inc"
printf 'enum {\n' >> "$work/definitions.inc"
sed -n '/^[[:space:]]*WMI_BCN_TX_CMDID =/,/^[[:space:]]*WMI_BCN_TMPL_CMDID,/p' "$work/wmi.h" >> "$work/definitions.inc"
sed -n '/^[[:space:]]*WMI_MGMT_RX_EVENTID =/,/^[[:space:]]*WMI_OFFLOAD_BCN_TX_STATUS_EVENTID,/p' "$work/wmi.h" >> "$work/definitions.inc"
printf '};\n' >> "$work/definitions.inc"
sed -n '/^int ath12k_wmi_bcn_tmpl(/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_beacon_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-unused-variable -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_beacon_reference > "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 8,192 original C beacon-template commands.\n'
