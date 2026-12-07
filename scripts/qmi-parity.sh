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
work=$(mktemp -d "$scratch/qmi-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in qmi.h qmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
base=https://raw.githubusercontent.com/gregkh/linux/v6.18.64
curl --fail --location --retry 3 --output "$work/qmi-kernel.h" "$base/include/linux/soc/qcom/qmi.h"
curl --fail --location --retry 3 --output "$work/qmi-encdec.c" "$base/drivers/soc/qcom/qmi_encdec.c"
printf '%s  %s\n' dfabf53ce8dd70df9e99feb7d71f6a9b20570da1168a265472c04d79a41f1136 "$work/qmi-kernel.h" 72c9fd2ec5c033ec1fd845e6f55f45648b1a6938b64aee9db0d5f99d39d5ef15 "$work/qmi-encdec.c" | sha256sum --check --status
# Exact verified source ranges: wire types and encoder, no decoder or kernel I/O.
sed -n '25,79p' "$work/qmi-kernel.h" > "$work/qmi-kernel.inc"
sed -n '/^#define ATH12K_QMI_WLANFW_MAX_NUM_MEM_SEG_V01/p; /^#define QMI_WLANFW_MAX_NUM_MEM_CFG_V01/p; /^#define QMI_WLANFW_REQUEST_MEM_IND_/p; /^#define QMI_WLANFW_RESPOND_MEM_REQ_/p; /^struct qmi_wlanfw_mem_cfg_s_v01 {/,/^};/p; /^enum qmi_wlanfw_mem_type_enum_v01 {/,/^};/p; /^struct qmi_wlanfw_mem_seg_s_v01 {/,/^};/p; /^struct qmi_wlanfw_request_mem_ind_msg_v01 {/,/^};/p; /^struct qmi_wlanfw_mem_seg_resp_s_v01 {/,/^};/p; /^struct qmi_wlanfw_respond_mem_req_msg_v01 {/,/^};/p' "$work/qmi.h" > "$work/qmi-ath.inc"
sed -n '/^#define QMI_WLANFW_HOST_CAP_REQ_/p; /^#define QMI_WLFW_MAX_NUM_GPIO_V01/p; /^#define QMI_WLANFW_MAX_PLATFORM_NAME_LEN_V01/p; /^#define QMI_WLANFW_MAX_HOST_DDR_RANGE_SIZE_V01/p; /^#define QMI_WLFW_MAX_NUM_MLO_CHIPS_V01/p; /^#define QMI_WLFW_MAX_NUM_MLO_LINKS_PER_CHIP_V01/p; /^struct qmi_wlanfw_host_ddr_range {/,/^};/p; /^enum qmi_wlanfw_host_build_type {/,/^};/p; /^struct wlfw_host_mlo_chip_info_s_v01 {/,/^};/p; /^struct qmi_wlanfw_host_cap_req_msg_v01 {/,/^};/p' "$work/qmi.h" >> "$work/qmi-ath.inc"
sed -n '/^static const struct qmi_elem_info qmi_wlanfw_mem_cfg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_mem_seg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_request_mem_ind_msg_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_mem_seg_resp_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_respond_mem_req_msg_v01_ei\[\]/,/^};/p' "$work/qmi.c" > "$work/qmi-tables.inc"
sed -n '/^static const struct qmi_elem_info wlfw_host_mlo_chip_info_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_host_cap_req_msg_v01_ei\[\]/,/^};/p' "$work/qmi.c" >> "$work/qmi-tables.inc"
sed -n '/^#define SLEEP_CLOCK_SELECT_INTERNAL_BIT/p; /^#define HOST_CSTATE_BIT/p; /^#define PLATFORM_CAP_PCIE_GLOBAL_RESET/p; /^static void ath12k_host_cap_hw_link_id_init(/,/^}/p' "$work/qmi.c" > "$work/qmi-host-helper.inc"
# Original BDF schema and the exact downstream INI schema, without kernel I/O.
sed -n '/^#define QMI_WLANFW_MAX_DATA_SIZE_V01/p; /^#define QMI_WLANFW_BDF_DOWNLOAD_REQ_/p; /^enum qmi_wlanfw_cal_temp_id_enum_v01 {/,/^};/p; /^struct qmi_wlanfw_bdf_download_req_msg_v01 {/,/^};/p' "$work/qmi.h" >> "$work/qmi-ath.inc"
sed -n '/^static const struct qmi_elem_info qmi_wlanfw_bdf_download_req_msg_v01_ei\[\]/,/^};/p' "$work/qmi.c" >> "$work/qmi-tables.inc"
wave7=https://raw.githubusercontent.com/codeandsolder/openwrt-acer-wave-7/cddc97c3999149e28f42fe0a2f5ede28868d7506/package/kernel/mac80211/patches/ath12k
curl --fail --location --retry 3 --output "$work/712.patch" "$wave7/712-wifi-ath12k-download-firmware-ini-over-qmi.patch"
printf '%s  %s\n' 0bbab79560ba20e45cb87c319a5bb895108cb578a73b1398f76dfc170be387a0 "$work/712.patch" | sha256sum --check --status
sed -n '/^+[^+]/s/^+//p' "$work/712.patch" > "$work/ini-added.c"
sed -n '/^#define QMI_WLANFW_INI_FILE_DOWNLOAD_REQ_/p; /^struct qmi_wlanfw_ini_file_download_req_msg_v01 {/,/^};/p' "$work/ini-added.c" >> "$work/qmi-ath.inc"
sed -n '/^static const struct qmi_elem_info qmi_wlanfw_ini_file_download_req_msg_v01_ei\[\]/,/^};/p' "$work/ini-added.c" >> "$work/qmi-tables.inc"
# WLAN runtime schema plus the actual IPQ5332/QCN6432 CE tables.
sed -n '/^enum qmi_wlanfw_pipedir_enum_v01 {/,/^};/p' "$work/qmi.h" >> "$work/qmi-ath.inc"
sed -n '/^#define QMI_WLANFW_WLAN_MODE_REQ_/p; /^#define QMI_WLANFW_WLAN_CFG_REQ_/p; /^#define ATH12K_QMI_WLANFW_WLAN_INI_REQ_/p; /^#define QMI_WLANFW_WLAN_INI_REQ_/p; /^#define QMI_WLANFW_MAX_STR_LEN_V01/p; /^#define QMI_WLANFW_MAX_NUM_CE_V01/p; /^#define QMI_WLANFW_MAX_NUM_SVC_V01/p; /^#define QMI_WLANFW_MAX_NUM_SHADOW_REG/p; /^struct qmi_wlanfw_ce_tgt_pipe_cfg_s_v01 {/,/^};/p; /^struct qmi_wlanfw_ce_svc_pipe_cfg_s_v01 {/,/^};/p; /^struct qmi_wlanfw_shadow_reg_cfg_s_v01 {/,/^};/p; /^struct qmi_wlanfw_shadow_reg_v3_cfg_s_v01 {/,/^};/p; /^struct qmi_wlanfw_wlan_mode_req_msg_v01 {/,/^};/p; /^struct qmi_wlanfw_wlan_cfg_req_msg_v01 {/,/^};/p; /^struct qmi_wlanfw_wlan_ini_req_msg_v01 {/,/^};/p' "$work/qmi.h" >> "$work/qmi-ath.inc"
sed -n '/^static const struct qmi_elem_info qmi_wlanfw_ce_tgt_pipe_cfg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_ce_svc_pipe_cfg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_shadow_reg_cfg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_shadow_reg_v3_cfg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_wlan_mode_req_msg_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_wlan_cfg_req_msg_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_wlan_ini_req_msg_v01_ei\[\]/,/^};/p' "$work/qmi.c" >> "$work/qmi-tables.inc"
for file in ce.h htc.h wifi7/ce.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$(basename "$file")"
done
sed -n '/^#define CE_ATTR_FLAGS /p; /^#define CE_ATTR_DIS_INTR[[:space:]]/p; /^#define PIPEDIR_/p; /^struct service_to_pipe {/,/^};/p; /^struct ce_pipe_config {/,/^};/p' "$work/ce.h" > "$work/ce-profile.inc"
sed -n '/^enum ath12k_htc_svc_gid {/,/^};/p; /^#define SVC(group, idx)/{p;n;p;}; /^enum ath12k_htc_svc_id {/,/^};/p' "$work/htc.h" >> "$work/ce-profile.inc"
sed -n '/^const struct ce_pipe_config ath12k_wifi7_target_ce_config_wlan_ipq5332\[\]/,/^};/p' "$work/ce.c" >> "$work/ce-profile.inc"
printf 'const struct service_to_pipe\n' >> "$work/ce-profile.inc"
sed -n '/^ath12k_wifi7_target_service_to_ce_map_wlan_ipq5332\[\] = {/,/^};/p' "$work/ce.c" >> "$work/ce-profile.inc"
sed -n '14,63p;67,432p;745,786p' "$work/qmi-encdec.c" > "$work/qmi-encoder.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/qmi_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" "$work/c-requests" > "$work/c-grants"
require_oracle_evidence "$work/c-requests"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example qmi_reference < "$work/c-requests" > "$work/rust-grants"
compare_oracle_evidence "$work/c-grants" "$work/rust-grants"
printf 'Decoded 4,096 original C QMI memory requests and matched 4,096 grants and 4,096 host capability datagrams, 512 complete file transfers, 512 WLAN startup sequences and both original Wave 7 CE profile extents.\n'
