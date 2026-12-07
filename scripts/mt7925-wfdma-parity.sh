#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-wfdma-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
for file in dma.h mt76_connac.h mt76_connac_mac.c; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
a566971580c731541a3d6a9dd278033d0367cab4b8c0160cc6cc6150bd9fb1c6  dma.h
fc15c5f36a5a62d354bb2420044c3d7a02b87aaeb1a0a15696a5be062e027c4e  mt76_connac.h
55a495b233d183a15c65ec7acecf737ad5e4d140241dd5980da3f8bb472491a9  mt76_connac_mac.c
HASHES
sed -n '/^#define MT_TXD_SIZE[[:space:]]/p; /^#define MT_MSDU_ID_VALID/p; /^#define MT_TXD_LEN_/p; /^#define MT_HW_TXP_MAX_/p; /^struct mt76_connac_txp_ptr {/,/^}/p; /^struct mt76_connac_hw_txp {/,/^}/p' mt76_connac.h > definitions.inc
sed -n '/^#define MT_DMA_CTL_/p; /^#define MT_DMA_INFO_DMA_FRAG/p; /^#define MT_DMA_WED_IND_REASON/p; /^enum mt76_dma_wed_ind_reason {/,/^}/p' dma.h >> definitions.inc
sed -n '/^void mt76_connac_write_hw_txp(/,/^}/p' mt76_connac_mac.c > helpers.inc
printf 'static inline void\n' >> helpers.inc
sed -n '/^mt76_dma_should_drop_buf(/,/^}/p' dma.h >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_wfdma_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example wfdma_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 WFDMA TX pointer and RX drop parity passed.\n'
