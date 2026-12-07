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
work=$(mktemp -d "$scratch/wmi-key-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in wmi.h wmi.c; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum wmi_tlv_tag {/,/^};/p; /^enum wmi_key_type {/,/^};/p; /^enum wmi_cipher_type {/,/^};/p; /^struct ath12k_wmi_mac_addr_params {/,/^}/p; /^struct wmi_vdev_install_key_cmd {/,/^}/p; /^struct wmi_vdev_install_key_arg {/,/^}/p' "$work/wmi.h" > "$work/wmi_key_definitions.inc"
sed -n '/^int ath12k_wmi_vdev_install_key(/,/^}/p' "$work/wmi.c" > "$work/wmi_key_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/wmi_key_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example wmi_key_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 14,336 original C key commands (installs/removals).\n'
