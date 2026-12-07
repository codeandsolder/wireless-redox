#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mlme-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for file in net/mac80211/util.c net/mac80211/mlme.c include/linux/ieee80211.h include/linux/ieee80211-eht.h; do
    tar --zstd -xOf "$archive" "backports-7.2/$file" > "$work/${file##*/}"
done
{
    sed -n '/^#define WLAN_AUTH_/p; /^#define IEEE80211_FTYPE_MGMT[[:space:]]/p; /^#define IEEE80211_FCTL_PROTECTED[[:space:]]/p; /^#define IEEE80211_STYPE_.*[[:space:]]0x/p; /^enum ieee80211_statuscode {/,/^};/p' "$work/ieee80211.h"
    printf 'enum {\n'
    sed -n '/^[[:space:]]*WLAN_EID_EXTENSION[[:space:]]*=/p; /^[[:space:]]*WLAN_EID_EXT_EHT_MULTI_LINK[[:space:]]*=/p' "$work/ieee80211.h" | sed "s/,$//;s/$/,/"
    printf '};\n'
    sed -n '/^#define IEEE80211_ML_CONTROL_TYPE_BASIC[[:space:]]/p; /^struct ieee80211_multi_link_elem {/,/^}/p; /^struct ieee80211_mle_basic_common_info {/,/^}/p' "$work/ieee80211-eht.h"
    sed -n '/^#define IEEE80211_AUTH_\(TIMEOUT\|MAX_TRIES\|WAIT_\)/p; /^#define IEEE80211_ASSOC_\(TIMEOUT\|MAX_TRIES\)/p' "$work/mlme.c"
} > "$work/definitions.inc"
sed -n '/^void ieee80211_send_auth(/,/^}/p; /^void ieee80211_send_deauth_disassoc(/,/^}/p' "$work/util.c" > "$work/wire.inc"
sed -n '/^static void ieee80211_rx_mgmt_auth(/,/^}/p; /^static int ieee80211_auth(/,/^}/p; /^static int ieee80211_do_assoc(/,/^}/p' "$work/mlme.c" > "$work/mlme.inc"
# Preserve the original status branch, not the unrelated station worker.
awk '/^void ieee80211_sta_work\(/ { station=1 } station && /^\tif \(ifmgd->status_received\)/ { capture=1 } capture { print; if ($0 == "\t}") exit }' "$work/mlme.c" > "$work/status.inc"
test -s "$work/status.inc"
# GCC cannot infer encap_len initialization across the original auth callback path.
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mlme_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-error=maybe-uninitialized -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example mlme_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched 4096 original C wire pairs, 8320 authentication classifications, 18 retry/ACK traces and 640 original authentication transaction field triples.\n'
