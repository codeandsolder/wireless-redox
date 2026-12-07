#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-txfree-parity.XXXXXXXX")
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
sed -n '/^#define MT_TXFREE/p' mt76_connac3_mac.h > definitions.inc
printf 'static void\n' > helpers.inc
sed -n '/^mt7925_mac_tx_free(/,/^}/p' mt7925/mac.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_txfree_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example txfree_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 TX-free notification parity (32767 cases) passed.\n'
