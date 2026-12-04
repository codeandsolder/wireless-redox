#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-hif-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
curl --fail --location --retry 3 --silent --show-error \
    "https://raw.githubusercontent.com/openwrt/mt76/$revision/mt76_connac_mcu.c" -o mt76_connac_mcu.c
sha256sum --check <<'HASHES'
48ee1c67688f09d192871a7c6a0879539021bd3a6ed820cc1ba86a1e12091b96  mt76_connac_mcu.c
HASHES
sed -n '/^int mt76_connac_mcu_set_hif_suspend(/,/^}/p' mt76_connac_mcu.c > helpers.inc
"$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I"$work" -c "$repo/scripts/reference/mt7925_hif_oracle.c" -o oracle.o
"$@" oracle.o -o oracle
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example hif_reference > "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 HIF request parity passed.\n'
