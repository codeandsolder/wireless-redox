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
work=$(mktemp -d "$scratch/rx-decap-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
root=backports-7.2/drivers/net/wireless/ath/ath12k
tar --zstd -xOf "$archive" "$root/dp_rx.c" > "$work/dp_rx.c"
tar --zstd -xOf "$archive" "$root/hal.h" > "$work/hal.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
sed -n '/^enum hal_encrypt_type {/,/^};/p' "$work/hal.h" > "$work/encryption.inc"
sed -n '/^unsigned int __attribute_const__ ieee80211_hdrlen(/,/^}/p; /^bool ieee80211_get_8023_tunnel_proto(/,/^}/p; /^int ieee80211_data_to_8023_exthdr(/,/^}/p' "$work/util.c" > "$work/mac.inc"
sed -n '/^static inline u8 \*ieee80211_get_SA(/,/^}/p; /^static inline u8 \*ieee80211_get_DA(/,/^}/p' "$work/ieee80211.h" > "$work/addresses.inc"
sed -n '/^int ath12k_dp_rx_crypto_mic_len(/,/^}/p; /^static int ath12k_dp_rx_crypto_param_len(/,/^}/p; /^static int ath12k_dp_rx_crypto_icv_len(/,/^}/p; /^static void ath12k_dp_rx_h_undecap_nwifi(/,/^}/p; /^static void ath12k_dp_rx_h_undecap_raw(/,/^}/p' "$work/dp_rx.c" > "$work/decap.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/rx_decap_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -fno-strict-aliasing -I.
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example rx_decap_reference -- "$work/input" > "$work/rust-values"
"$work/oracle" < "$work/input" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 32,768 original C raw/native-Wi-Fi RX Ethernet conversions."
