#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-firmware-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
for file in mt76_connac_mcu.c mt76_connac_mcu.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
48ee1c67688f09d192871a7c6a0879539021bd3a6ed820cc1ba86a1e12091b96  mt76_connac_mcu.c
bfa3f324e3d5dd0784b989ce8e4beff21116883c77014d141567fd9a8a1a2e83  mt76_connac_mcu.h
HASHES
sed -n '/^#define FW_FEATURE_/p; /^#define DL_MODE_/p; /^#define DL_CONFIG_ENCRY_MODE_SEL/p; /^#define PATCH_SEC_/p' mt76_connac_mcu.h > definitions.inc
printf 'static inline u32\n' > helpers.inc
sed -n '/^mt76_connac_mcu_gen_dl_mode(/,/^}/p' mt76_connac_mcu.h >> helpers.inc
sed -n '/^static u32 mt76_connac2_get_data_mode(/,/^}/p' mt76_connac_mcu.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_firmware_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example firmware_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 vendor firmware mode parity passed.\n'
