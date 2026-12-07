#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-cqm-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
curl --fail --location --retry 3 --silent --show-error \
    "https://raw.githubusercontent.com/openwrt/mt76/$revision/mt7925/mcu.c" -o mcu.c
printf '%s\n' 'c09581638feacaf21fde9d3b2df762b7d6099caff2fd48d6a80ccbe14e330fa0  mcu.c' | sha256sum --check
sed -n '/^int mt7925_mcu_set_rssimonitor(/,/^}/p' mcu.c > cqm_function.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_cqm_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo test --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --test cqm reference_cqm -- --ignored --nocapture > "$work/rust-output"
sed -n 's/^WIRE //p' "$work/rust-output" > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 RSSI monitor C parity passed (%s records).\n' "$(wc -l < "$work/c-values")"
