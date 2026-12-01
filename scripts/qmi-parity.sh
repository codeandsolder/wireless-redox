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
sed -n '/^static const struct qmi_elem_info qmi_wlanfw_mem_cfg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_mem_seg_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_request_mem_ind_msg_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_mem_seg_resp_s_v01_ei\[\]/,/^};/p; /^static const struct qmi_elem_info qmi_wlanfw_respond_mem_req_msg_v01_ei\[\]/,/^};/p' "$work/qmi.c" > "$work/qmi-tables.inc"
sed -n '14,63p;67,432p;745,786p' "$work/qmi-encdec.c" > "$work/qmi-encoder.inc"
"$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I"$work" -c "$repo/scripts/reference/qmi_oracle.c" -o "$work/oracle.o"
"$@" "$work/oracle.o" -o "$work/oracle"
"$work/oracle" "$work/c-requests" > "$work/c-grants"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example qmi_reference < "$work/c-requests" > "$work/rust-grants"
cmp "$work/c-grants" "$work/rust-grants"
printf 'Decoded 4,096 original C QMI memory requests and matched 4,096 complete grant datagrams.\n'
