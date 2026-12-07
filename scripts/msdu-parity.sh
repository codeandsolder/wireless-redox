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
work=$(mktemp -d "$scratch/msdu-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
sed -n '/^static unsigned int __ieee80211_get_mesh_hdrlen(/,/^}/p; /^bool ieee80211_get_8023_tunnel_proto(/,/^}/p' "$work/util.c" > "$work/msdu_helpers.inc"
printf 'static u16\n' >> "$work/msdu_helpers.inc"
sed -n '/^ieee80211_amsdu_subframe_length(/,/^}/p' "$work/util.c" >> "$work/msdu_helpers.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/msdu_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -fno-strict-aliasing -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example msdu_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    diff -u "$work/c-values" "$work/rust-values" | head -80
    exit 1
fi
printf 'Matched %s original C tunnel and mesh length values.\n' "$(wc -l < "$work/c-values")"
