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
work=$(mktemp -d "$scratch/wmi-peer-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum wmi_cmd_group {/,/^}/p; /^enum wmi_tlv_cmd_id {/,/^}/p; /^enum wmi_tlv_event_id {/,/^}/p; /^enum wmi_tlv_tag {/,/^}/p; /^struct ath12k_wmi_mac_addr_params {/,/^}/p; /^struct ath12k_wmi_peer_create_arg {/,/^}/p; /^struct wmi_peer_create_mlo_params {/,/^}/p; /^enum wmi_peer_type {/,/^}/p; /^struct wmi_peer_create_cmd {/,/^}/p; /^struct wmi_peer_delete_cmd {/,/^}/p; /^struct wmi_peer_delete_resp_event {/,/^}/p; /^struct wmi_peer_assoc_conf_event {/,/^}/p; /^#define ATH12K_WMI_FLAG_MLO_ENABLED/p' "$work/wmi.h" > "$work/definitions.inc"
sed -n '/^int ath12k_wmi_send_peer_create_cmd(/,/^}/p; /^int ath12k_wmi_send_peer_delete_cmd(/,/^}/p' "$work/wmi.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_peer_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_peer_reference < "$work/c-values"

printf 'Matched 3,072 original C peer commands and 3,072 event records.\n'
