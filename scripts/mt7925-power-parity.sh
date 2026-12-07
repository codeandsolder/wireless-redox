#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-power-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir mt7925
for file in mt7925/mcu.c mt7925/mcu.h mt76.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
c09581638feacaf21fde9d3b2df762b7d6099caff2fd48d6a80ccbe14e330fa0  mt7925/mcu.c
35855f4cdc673a7562241afd618fdd73fc181d210127e3ca2f762f3199cbc772  mt7925/mcu.h
0cda1ca25c0d8b61602a9798e1cbcbcc41b05076997bbd2c3438232b3ce2e5a9  mt76.h
HASHES
sed -n '/^#define MT_CONNAC3_SKU_POWER_LIMIT/p; /^struct mt7925_sku_tlv {/,/^} __packed;/p; /^struct mt7925_tx_power_limit_tlv {/,/^} __packed;/p' mt7925/mcu.h > definitions.inc
sed -n '/^struct mt76_power_limits {/,/^};/p' mt76.h >> definitions.inc
printf 'static void\n' > helpers.inc
sed -n '/^mt7925_mcu_build_sku(/,/^}/p' mt7925/mcu.c >> helpers.inc
printf 'static int\n' >> helpers.inc
sed -n '/^mt7925_mcu_rate_txpower_band(/,/^}/p' mt7925/mcu.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_power_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example power_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 rate-power and full channel batch parity passed.\n'
