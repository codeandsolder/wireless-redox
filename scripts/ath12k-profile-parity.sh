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
work=$(mktemp -d "$scratch/ath12k-profile-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in mac.c hw.h; do
    tar --zstd -xOf "$archive" "backports-7.2/drivers/net/wireless/ath/ath12k/$file" > "$work/$file"
done
sed -n '/^enum ath12k_hw_rate_.* {/,/^};/p' "$work/hw.h" > "$work/definitions.inc"
sed -n '/^#define CHAN[256]G(/,/^}/p; /^static const struct ieee80211_channel ath12k_[256]ghz_channels\[\] = {/,/^};/p; /^#define ATH12K_MAC_RATE_[AB]/,/[^\\]$/p; /^static struct ieee80211_rate ath12k_legacy_rates\[\] = {/,/^};/p' "$work/mac.c" >> "$work/definitions.inc"
sed -n '/^static void ath12k_gen_ppe_thresh(/,/^}/p; /^static void ath12k_mac_copy_eht_ppe_thresh(/,/^}/p' "$work/mac.c" > "$work/helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/ath12k_profile_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ath12k --example radio_profile_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
diff -u "$work/c-values" "$work/rust-values"
printf 'ath12k profile parity: 102 channels, 12 rates, 368 HE/EHT PPE records passed.\n'
