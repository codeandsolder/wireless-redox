#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-mac-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir -p mt7925
for file in mt76_connac3_mac.h mt7925/mac.c; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
65f970c7a5cd1868b047ce536710f0b103ea31d5f7dd7c9456b109fda204ecd2  mt76_connac3_mac.h
fe90ce898681b8e179c5f2f9cfc82f4ab8be224aa441ec99727ebec2a68717f1  mt7925/mac.c
HASHES
sed -n '/^#define MT_TXD/p; /^enum tx_header_format {/,/^}/p; /^enum tx_pkt_type {/,/^}/p; /^enum tx_mgnt_type {/,/^}/p; /^enum {$/,/^};/p' mt76_connac3_mac.h > definitions.inc
printf 'static void\n' > helpers.inc
sed -n '/^mt7925_mac_write_txwi_8023(/,/^}/p' mt7925/mac.c >> helpers.inc
printf 'static void\n' >> helpers.inc
sed -n '/^mt7925_mac_write_txwi_80211(/,/^}/p' mt7925/mac.c >> helpers.inc
printf 'void\n' >> helpers.inc
sed -n '/^mt7925_mac_write_txwi(/,/^}/p' mt7925/mac.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_mac_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example mac_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    byte=$(cmp -l "$work/c-values" "$work/rust-values" | awk 'NR == 1 { print $1; exit }')
    if [ -n "$byte" ]; then
        record=$(( (byte - 1) / 32 ))
        printf 'First differing descriptor: case %s\n' "$record"
        for stream in c-values rust-values; do
            printf '%s: ' "$stream"
            od -An -tx4 -j "$((record * 32))" -N 32 "$work/$stream"
        done
    fi
    exit 1
fi
printf 'MT7925 PCIe MAC TX descriptor parity (65536 cases) passed.\n'
