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
work=$(mktemp -d "$scratch/wmi-regulatory-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c reg.h; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define WMI_TLV_CMD(/p; /^#define WMI_EVT_GRP_START_ID(/p; /^enum wmi_cmd_group {/,/^};/p; /^enum wmi_tlv_cmd_id {/,/^[[:space:]]*WMI_SET_INIT_COUNTRY_CMDID,/p' "$work/wmi.h" > "$work/definitions.inc"
printf '};\n' >> "$work/definitions.inc"
sed -n '/^enum wmi_tlv_event_id {/,/^[[:space:]]*WMI_REG_CHAN_LIST_CC_EXT_EVENTID,/p' "$work/wmi.h" >> "$work/definitions.inc"
printf '};\n' >> "$work/definitions.inc"
sed -n '/^enum wmi_tlv_tag {/,/^};/p; /^#define WMI_CHAN_INFO_/p; /^#define WMI_CHAN_REG_INFO/p; /^#define WMI_APPEND_TO_EXISTING_CHAN_LIST_FLAG/p; /^#define ATH12K_WMI_MAX_NUM_CHAN_PER_CMD/p; /^#define REG_ALPHA2_LEN/p; /^#define WMI_REG_CLIENT_MAX/p; /^#define REG_RULE_/p; /^enum set_init_cc_type {/,/^};/p; /^enum set_init_cc_flags {/,/^};/p; /^struct ath12k_wmi_init_country_arg {/,/^}/p; /^struct wmi_init_country_cmd {/,/^}/p; /^struct wmi_set_current_country_arg {/,/^}/p; /^struct wmi_set_current_country_cmd {/,/^}/p; /^struct ath12k_wmi_channel_arg {/,/^}/p; /^struct ath12k_wmi_scan_chan_list_arg {/,/^}/p; /^struct wmi_scan_chan_list_cmd {/,/^}/p; /^struct ath12k_wmi_channel_params {/,/^}/p; /^enum wmi_phy_mode {/,/^};/p; /^struct wmi_reg_chan_list_cc_ext_event {/,/^}/p; /^struct ath12k_wmi_reg_rule_ext_params {/,/^}/p' "$work/wmi.h" >> "$work/definitions.inc"
sed -n '/^struct ath12k_reg_rule {/,/^}/p' "$work/reg.h" >> "$work/definitions.inc"
sed -n '/^int ath12k_wmi_send_init_country_cmd(/,/^}/p; /^int ath12k_wmi_send_set_current_country_cmd(/,/^}/p; /^int ath12k_wmi_send_scan_chan_list_cmd(/,/^}/p; /^static struct ath12k_reg_rule$/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_regulatory_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -Wno-address-of-packed-member -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_regulatory_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched original C country commands, scan-list batches, and 256 regulatory rule decodes.\n'
