#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-mcu-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir mt7925
for file in mt7925/mcu.c mt7925/mcu.h mt76_connac_mcu.h mt76_connac3_mac.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
c09581638feacaf21fde9d3b2df762b7d6099caff2fd48d6a80ccbe14e330fa0  mt7925/mcu.c
35855f4cdc673a7562241afd618fdd73fc181d210127e3ca2f762f3199cbc772  mt7925/mcu.h
bfa3f324e3d5dd0784b989ce8e4beff21116883c77014d141567fd9a8a1a2e83  mt76_connac_mcu.h
65f970c7a5cd1868b047ce536710f0b103ea31d5f7dd7c9456b109fda204ecd2  mt76_connac3_mac.h
HASHES
# Exact definitions from the hash-checked source. Only Linux types and
# skb allocation are supplied by the userspace harness.
sed -n '/^#define MCU_PQ_ID/p; /^#define MCU_PKT_ID/p; /^struct mt76_connac2_mcu_txd {/,/^}/p; /^struct mt76_connac2_mcu_uni_txd {/,/^}/p; 1116,1128p; 1210,1249p; 1316,1384p' mt76_connac_mcu.h > definitions.inc
sed -n '172,197p; /^#define MT_TXD0_Q_IDX[[:space:]]/p; /^#define MT_TXD0_PKT_FMT[[:space:]]/p; /^#define MT_TXD0_TX_BYTES[[:space:]]/p; /^#define MT_TXD1_HDR_FORMAT[[:space:]]/p' mt76_connac3_mac.h >> definitions.inc
sed -n '/^struct mt7925_mcu_rxd {/,/^}/p; /^struct mt7925_mcu_uni_event {/,/^}/p' mt7925/mcu.h >> definitions.inc
sed -n '/^int mt7925_mcu_fill_message(/,/^}/p' mt7925/mcu.c > helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_mcu_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example mcu_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 MCU command descriptor and sequence parity passed.\n'
