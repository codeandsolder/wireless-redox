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
work=$(mktemp -d "$scratch/wmi-assoc-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-eht.h > "$work/ieee80211-eht.h"
sed -n '/^enum wmi_cmd_group {/,/^}/p; /^enum wmi_tlv_cmd_id {/,/^}/p; /^enum wmi_tlv_tag {/,/^}/p; /^enum wmi_tlv_peer_flags {/,/^}/p; /^enum wmi_tlv_peer_flags_ext {/,/^}/p; /^#define MAX_HE_NSS /p; /^#define WMI_MAX_NUM_SS /p; /^#define WMI_MAX_HECAP_PHY_SIZE /p; /^#define WMI_MAX_EHTCAP_\(MAC_SIZE\|PHY_SIZE\|RATE_SET\)/p; /^#define ATH12K_WMI_MLO_MAX_LINKS /p; /^#define WMI_MAX_SUPPORTED_RATES/p; /^#define WMI_HOST_MAX_HECAP_PHY_SIZE/p; /^#define WMI_HOST_MAX_HE_RATE_SET/p; /^#define ATH12K_WMI_FLAG_MLO_/p; /^struct ath12k_wmi_mac_addr_params {/,/^}/p; /^struct ath12k_wmi_ppe_threshold_arg {/,/^}/p; /^struct ath12k_wmi_ppe_threshold_params {/,/^}/p; /^struct wmi_ml_partner_info {/,/^}/p; /^struct peer_assoc_mlo_params {/,/^}/p; /^struct wmi_rate_set_arg {/,/^}/p; /^struct ath12k_wmi_peer_assoc_arg {/,/^}/p; /^struct wmi_peer_assoc_mlo_partner_info_params {/,/^}/p; /^struct wmi_peer_assoc_mlo_params {/,/^}/p; /^struct wmi_peer_assoc_complete_cmd {/,/^}/p; /^struct ath12k_wmi_vht_rate_set_params {/,/^}/p; /^struct ath12k_wmi_he_rate_set_params {/,/^}/p; /^struct ath12k_wmi_eht_rate_set_params {/,/^}/p' "$work/wmi.h" > "$work/definitions.inc"
sed -n '/^#define[[:space:]]*IEEE80211_EML_CAP_/p; /^#define[[:space:]]*IEEE80211_EHT_OPER_MCS15_DISABLE/p; /^static inline u32 ieee80211_emlsr_pad_delay_in_us(/,/^}/p; /^static inline u32 ieee80211_emlsr_trans_delay_in_us(/,/^}/p; /^static inline u32 ieee80211_eml_trans_timeout_in_us(/,/^}/p' "$work/ieee80211-eht.h" > "$work/eml.inc"
sed -n '/^static void ath12k_wmi_copy_peer_flags(/,/^}/p; /^int ath12k_wmi_send_peer_assoc_cmd(/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_assoc_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_assoc_reference < "$work/c-values"
printf 'Matched 66,560 original C association commands (all EML capability words).\n'
