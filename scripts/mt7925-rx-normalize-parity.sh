#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-rx-normalize.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir -p mt7925
for file in mt76_connac3_mac.h mt7925/mac.c mac80211.c; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
65f970c7a5cd1868b047ce536710f0b103ea31d5f7dd7c9456b109fda204ecd2  mt76_connac3_mac.h
fe90ce898681b8e179c5f2f9cfc82f4ab8be224aa441ec99727ebec2a68717f1  mt7925/mac.c
a7a9f878dcd3196dfb9e9a944bc476dec01b8c354120417f7f93c6bce17f52ef  mac80211.c
HASHES
sed -n '/^#define MT_RXD[0-9]/p' mt76_connac3_mac.h > definitions.inc
sed -n '/^static int mt7925_reverse_frag0_hdr_trans(/,/^}/p' mt7925/mac.c > helpers.inc
sed -n '/^void mt76_insert_ccmp_hdr(/,/^}/p' mac80211.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_rx_normalize_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example rx_normalize_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 reverse-translation and extended-IV parity (4096 cases) passed.\n'
