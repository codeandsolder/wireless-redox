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
work=$(mktemp -d "$scratch/wmi-startup-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/drivers/net/wireless/ath/ath12k/wmi.h > "$work/wmi.h"
sed -n '/^#define MAX_HE_NSS[[:space:]]/p; /^#define WMI_MAX_NUM_SS[[:space:]]/p; /^#define HW_BD_INFO_SIZE[[:space:]]/p; /^#define WMI_MAX_HECAP_PHY_SIZE[[:space:]]/p; /^#define WMI_MAX_EHTCAP_MAC_SIZE[[:space:]]/p; /^#define WMI_MAX_EHTCAP_PHY_SIZE[[:space:]]/p; /^#define WMI_MAX_EHT_SUPP_MCS_2GHZ_SIZE[[:space:]]/p; /^#define WMI_MAX_EHT_SUPP_MCS_5GHZ_SIZE[[:space:]]/p; /^enum wmi_tlv_tag {/,/^};/p; /^struct ath12k_wmi_ppe_threshold_params {/,/^}/p; /^struct ath12k_wmi_abi_version_params {/,/^}/p; /^struct wmi_service_ready_event {/,/^}/p; /^struct wmi_service_ready_ext_event {/,/^}/p; /^struct ath12k_wmi_soc_mac_phy_hw_mode_caps_params {/,/^}/p; /^struct ath12k_wmi_hw_mode_cap_params {/,/^}/p; /^struct ath12k_wmi_mac_phy_caps_params {/,/^}/p; /^struct ath12k_wmi_hal_reg_caps_ext_params {/,/^}/p; /^struct ath12k_wmi_soc_hal_reg_caps_params {/,/^}/p; /^struct wmi_service_ready_ext2_event {/,/^}/p; /^struct ath12k_wmi_caps_ext_params {/,/^}/p; /^struct ath12k_wmi_mac_addr_params {/,/^}/p; /^struct ath12k_wmi_ready_event_min_params {/,/^}/p; /^struct wmi_ready_event {/,/^}/p' "$work/wmi.h" > "$work/wmi_startup_definitions.inc"
# Event IDs are extracted with the original group expression up to EXT2.
sed -n '/^#define WMI_TLV_CMD(/p; /^#define WMI_EVT_GRP_START_ID(/p; /^enum wmi_cmd_group {/,/^};/p; /^enum wmi_tlv_event_id {/,/^[[:space:]]*WMI_SERVICE_READY_EXT2_EVENTID,/p' "$work/wmi.h" >> "$work/wmi_startup_definitions.inc"
printf '};\n' >> "$work/wmi_startup_definitions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_startup_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/events"
require_oracle_evidence "$work/events"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_startup_reference < "$work/events"
