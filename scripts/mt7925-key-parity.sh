#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-key-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir mt7925
for file in mt7925/mcu.c mt7925/mcu.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
c09581638feacaf21fde9d3b2df762b7d6099caff2fd48d6a80ccbe14e330fa0  mt7925/mcu.c
35855f4cdc673a7562241afd618fdd73fc181d210127e3ca2f762f3199cbc772  mt7925/mcu.h
HASHES
sed -n '/^enum connac3_mcu_cipher_type {/,/^};/p; /^struct sta_rec_sec_uni {/,/^} __packed;/p' mt7925/mcu.h > definitions.inc
printf 'static inline enum connac3_mcu_cipher_type\n' > helpers.inc
sed -n '/^mt7925_mcu_get_cipher(/,/^}/p' mt7925/mcu.h >> helpers.inc
printf 'static int\n' >> helpers.inc
sed -n '/^mt7925_mcu_sta_key_tlv(/,/^}/p' mt7925/mcu.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_key_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example key_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 KEY_V3 parity (240 cases) passed.\n'
