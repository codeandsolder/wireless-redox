#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: archive scratch-dir target-dir compiler [args...]
set -eu
archive=$(realpath "${1:?backports-7.2.tar.zst required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/inventory-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/uapi.h"
tar --zstd -xOf "$archive" backports-7.2/include/net/cfg80211.h > "$work/cfg.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/core.c > "$work/core.c"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
sed -n '/^enum nl80211_iftype {/,/^};/p; /^enum nl80211_dfs_regions {/,/^};/p' "$work/uapi.h" > "$work/inventory_types.inc"
sed -n '/^struct ieee80211_iface_limit {/,/^};/p; /^struct ieee80211_iface_combination {/,/^};/p; /^struct iface_combination_params {/,/^};/p' "$work/cfg.h" >> "$work/inventory_types.inc"
sed -n '/^int wiphy_verify_iface_combinations(/,/^}/p' "$work/core.c" > "$work/inventory_functions.inc"
sed -n '/^int cfg80211_iter_combinations(/,/^}/p' "$work/util.c" >> "$work/inventory_functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/inventory_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example inventory_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original cfg80211 combination decisions.\n' "$(wc -l < "$work/c-values")"
