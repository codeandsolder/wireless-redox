#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
ref=$(realpath "${1:?prepared OpenWrt reference directory required}")
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/radio-report-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
"$repo/scripts/reference/prepare-openwrt-nl80211.sh" --verify "$ref"
cp "$ref/include/uapi/linux/nl80211.h" "$work/uapi.h"
sed -n '/^static int nl80211_put_iftypes(/,/^}/p; /^static int nl80211_put_ifcomb_data(/,/^}/p; /^static int nl80211_put_iface_combinations(/,/^}/p; /^static int nl80211_put_radio(/,/^}/p; /^static int nl80211_put_radios(/,/^}/p' "$ref/net/wireless/nl80211.c" > "$work/encoders.inc"
printf '%s  %s\n' 147242fd8ba68b7b6d6e04a70351817bed801cd22793b220390ac586d5a0b81b "$work/encoders.inc" | sha256sum --check --status
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/radio_report_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
# Both reject all short buffers; Rust checks the stronger complete
# transaction rollback, whereas C relies on the enclosing message cancel.
sed 's/ [0-9][0-9]*$//' "$work/c-values" > "$work/expected"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example radio_report_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values"
compare_oracle_evidence "$work/expected" "$work/rust-values"
awk '{if ($(NF-1)!=$4) exit 1; bytes+=$4; cases++}
END{if(cases!=1536)exit 1;printf "Matched %d original radio reports and %d short buffer cases.\n",cases,bytes}' "$work/c-values"
