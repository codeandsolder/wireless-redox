#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive wave7-patch scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports archive required}")
patch=$(realpath "${2:?Wave 7 patch 761 required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
printf '%s  %s\n' 67f1cefdf206e025370b1126f77ea52a4e2b848210f35b23c651bb95e1b8e12b "$patch" | sha256sum --check --status
scratch=$(realpath "${3:?scratch directory required}")
target=$(realpath -m "${4:?Cargo target directory required}")
shift 4
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/control-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in htc.h htc.c wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^#define HTC_HDR_/p; /^#define ATH12K_HTC_MAX_LEN /p; /^enum ath12k_htc_tx_flags {/,/^};/p; /^enum ath12k_htc_ep_id {/,/^};/p; /^struct ath12k_htc_hdr {/,/^}/p' "$work/htc.h" > "$work/control_definitions.inc"
sed -n '/^#define WMI_TLV_LEN[[:space:]]/p; /^#define WMI_TLV_TAG[[:space:]]/p; /^#define WMI_SERVICE_BM_SIZE[[:space:]]/p; /^#define WMI_SERVICE_BITS_IN_SIZE32[[:space:]]/p; /^#define WMI_AVAIL_SERVICE_BITS_IN_SIZE32[[:space:]]/p; /^enum wmi_tlv_tag {/,/^};/p; /^enum wmi_tlv_service {/,/^};/p' "$work/wmi.h" >> "$work/control_definitions.inc"
sed -n '/^static void ath12k_htc_prepare_tx_skb(/,/^}/p' "$work/htc.c" > "$work/control_helpers.inc"
sed -n '/^static void ath12k_wmi_service_bitmap_copy(/,/^}/p' "$work/wmi.c" >> "$work/control_helpers.inc"
sed -n '/^+static void ath12k_wmi_decode_service_bitmap(/,/^+}/p' "$patch" | sed 's/^+//' >> "$work/control_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/control_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example control_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    diff -u "$work/c-values" "$work/rust-values" | head -80
    exit 1
fi
printf 'Matched %s original C HTC/WMI wire and service map cases.\n' "$(wc -l < "$work/c-values")"
