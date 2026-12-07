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
work=$(mktemp -d "$scratch/wmi-vdev-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum wmi_tlv_tag {/,/^};/p; /^enum wmi_tlv_vdev_param {/,/^};/p; /^enum ath12k_hw_txrx_mode {/,/^};/p; /^struct wmi_vdev_set_param_cmd {/,/^}/p; /^enum wmi_tpc_chainmask {/,/^};/p; /^enum wmi_phy_mode {/,/^};/p; /^#define ATH12K_INVAL_VDEV_STATS_ID/p; /^#define ATH12K_WMI_FLAG_MLO_/p; /^#define WMI_VDEV_START_/p; /^#define ATH12K_WMI_SSID_LEN/p; /^#define ATH12K_WMI_MLO_MAX_LINKS/p; /^#define WMI_CHAN_INFO_/p; /^#define WMI_CHAN_REG_INFO/p; /^struct ath12k_wmi_mac_addr_params {/,/^}/p; /^struct ath12k_wmi_vdev_create_arg {/,/^}/p; /^struct wmi_vdev_create_cmd {/,/^}/p; /^struct ath12k_wmi_vdev_txrx_streams_params {/,/^}/p; /^struct wmi_vdev_create_mlo_params {/,/^}/p; /^struct wmi_vdev_start_mlo_params {/,/^}/p; /^struct wmi_partner_link_info {/,/^}/p; /^struct wmi_vdev_delete_cmd {/,/^}/p; /^struct ath12k_wmi_vdev_up_params {/,/^}/p; /^struct wmi_vdev_up_cmd {/,/^}/p; /^struct wmi_vdev_stop_cmd {/,/^}/p; /^struct wmi_vdev_down_cmd {/,/^}/p; /^struct ath12k_wmi_ssid_params {/,/^}/p; /^struct wmi_vdev_start_request_cmd {/,/^}/p; /^struct wmi_ml_partner_info {/,/^}/p; /^struct wmi_ml_arg {/,/^}/p; /^struct wmi_vdev_start_req_arg {/,/^}/p; /^struct ath12k_wmi_channel_params {/,/^}/p' "$work/wmi.h" > "$work/definitions.inc"
sed -n '/^int ath12k_wmi_vdev_create(/,/^}/p; /^int ath12k_wmi_vdev_delete(/,/^}/p; /^int ath12k_wmi_vdev_stop(/,/^}/p; /^int ath12k_wmi_vdev_down(/,/^}/p; /^static void ath12k_wmi_put_wmi_channel(/,/^}/p; /^int ath12k_wmi_vdev_start(/,/^}/p; /^int ath12k_wmi_vdev_up(/,/^}/p; /^int ath12k_wmi_vdev_set_param_cmd(/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_vdev_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_vdev_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 5,808 original C VDEV commands.\n'
