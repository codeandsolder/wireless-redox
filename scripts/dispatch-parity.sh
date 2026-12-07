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
work=$(mktemp -d "$scratch/dispatch-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/uapi.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
sed -n '/^enum nl80211_iftype {/,/^};/p; /^enum nl80211_key_mode {/,/^};/p; /^enum nl80211_ext_feature_index {/,/^};/p' "$work/uapi.h" > "$work/types.inc"
sed -n '/^bool cfg80211_supported_cipher_suite(/,/^}/p; /^static bool$/{N;/\ncfg80211_igtk_cipher_supported(/ {p; :a; n; p; /^}/!ba;}}; /^bool cfg80211_valid_key_idx(/,/^}/p; /^int cfg80211_validate_key_settings(/,/^}/p' "$work/util.c" > "$work/functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/dispatch_oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example dispatch_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original cfg80211 key geometry decisions.\n' "$(wc -l < "$work/c-values")"
