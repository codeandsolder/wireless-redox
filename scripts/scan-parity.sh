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
work=$(mktemp -d "$scratch/scan-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum wmi_tlv_tag {/,/^};/p; /^enum scan_dwelltime_adaptive_mode {/,/^};/p; /^enum wmi_scan_priority {/,/^};/p; /^enum wmi_scan_event_type {/,/^};/p; /^enum scan_cancel_req_type {/,/^};/p; /^#define WMI_SCAN_/p; /^#define WLAN_SCAN_MAX_/p; /^#define WMI_IE_BITMAP_SIZE/p; /^#define ATH12K_WMI_SSID_LEN/p; /^struct ath12k_wmi_mac_addr_params {/,/^}/p; /^struct ath12k_wmi_ssid_params {/,/^}/p; /^struct  *wmi_start_scan_cmd {/,/^}/p; /^struct wmi_stop_scan_cmd {/,/^}/p; /^struct ath12k_wmi_element_info_arg {/,/^}/p; /^struct ath12k_wmi_hint_short_ssid_arg {/,/^}/p; /^struct ath12k_wmi_hint_bssid_arg {/,/^}/p; /^struct ath12k_wmi_scan_req_arg {/,/^}/p; /^struct ath12k_wmi_scan_cancel_arg {/,/^}/p' "$work/wmi.h" > "$work/definitions.inc"
sed -n '/^static void ath12k_wmi_copy_scan_event_cntrl_flags(/,/^}/p; /^int ath12k_wmi_send_scan_start_cmd(/,/^}/p; /^int ath12k_wmi_send_scan_stop_cmd(/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/scan_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example scan_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 8,192 original C scan start and 8,192 stop commands.\n'
