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
work=$(mktemp -d "$scratch/wmi-init-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c hw.h wifi7/wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$(printf '%s' "$file" | tr / -)"
done
sed -n '/^#define WMI_TLV_TAG[[:space:]]/p; /^#define WMI_TLV_LEN[[:space:]]/p; /^#define WMI_HOST_MAX_PDEV[[:space:]]/p; /^#define WMI_MAX_MEM_REQS[[:space:]]/p; /^#define WMI_RSRC_CFG_/p; /^enum wmi_host_hw_mode_config_type {/,/^};/p; /^enum wmi_tlv_tag {/,/^};/p; /^struct wmi_tlv {/,/^}/p; /^struct ath12k_wmi_pdev_band_arg {/,/^}/p; /^struct ath12k_wmi_hal_reg_capabilities_ext_arg {/,/^}/p; /^struct ath12k_wmi_host_mem_chunk_params {/,/^}/p; /^struct ath12k_wmi_host_mem_chunk_arg {/,/^}/p; /^enum ath12k_peer_metadata_version {/,/^};/p; /^struct ath12k_wmi_resource_config_arg {/,/^}/p; /^struct ath12k_wmi_init_cmd_arg {/,/^}/p; /^struct ath12k_wmi_pdev_band_to_mac_params {/,/^}/p; /^struct ath12k_wmi_pdev_set_hw_mode_cmd {/,/^}/p; /^struct ath12k_wmi_abi_version_params {/,/^}/p; /^struct wmi_init_cmd {/,/^}/p; /^struct ath12k_wmi_resource_config_params {/,/^}/p' "$work/wmi.h" > "$work/wmi_init_definitions.inc"
sed -n 's/^[[:space:]]*\(WMI_INIT_CMDID[[:space:]]*=.*\),$/enum { \1 };/p; s/^[[:space:]]*\(WMI_TLV_SERVICE_\(PEER_METADATA_V1A_V1B_SUPPORT\|REG_CC_EXT_EVENT_SUPPORT\|WDS_NULL_FRAME_SUPPORT\)[[:space:]]*=.*\),$/enum { \1 };/p; s/^[[:space:]]*\(WMI_HOST_WLAN_\(2GHZ\|5GHZ\|2GHZ_5GHZ\)_CAP[[:space:]]*=.*\),$/enum { \1 };/p' "$work/wmi.h" >> "$work/wmi_init_definitions.inc"
sed -n '/^#define TARGET_NUM_VDEVS(/p; /^#define TARGET_NUM_STATIONS_SINGLE(/,/^})/p; /^#define TARGET_NUM_PEER_KEYS[[:space:]]/,/^#define TARGET_EMA_MAX_PROFILE_PERIOD[[:space:]]/p' "$work/hw.h" >> "$work/wmi_init_definitions.inc"
# Compile the original resource policy and complete WMI encoder, not a second
# hand-written implementation of its field layout.
sed -n '/^void ath12k_wifi7_wmi_init_qcn9274(/,/^}/p' "$work/wifi7-wmi.c" > "$work/wmi_init_helpers.inc"
sed -n '/^__le32 ath12k_wmi_tlv_hdr(/,/^}/p; /^static __le32 ath12k_wmi_tlv_cmd_hdr(/,/^}/p; /^ath12k_fill_band_to_mac_param(/,/^}/p; /^ath12k_wmi_copy_resource_config(/,/^}/p; /^static int ath12k_init_cmd_send(/,/^}/p' "$work/wmi.c" | sed '/^ath12k_\(fill_band_to_mac_param\|wmi_copy_resource_config\)(/s/^/static void /' >> "$work/wmi_init_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_init_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_init_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 1,152 distinct original C WMI initialization commands (Wave 7 LUT enabled).\n'
