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
work=$(mktemp -d "$scratch/mlme-replies-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/uapi/linux/nl80211.h > "$work/uapi.h"
tar --zstd -xOf "$archive" backports-7.2/net/wireless/nl80211.c > "$work/nl80211.c"
sed -n '/^struct nl80211_mlme_event {/,/^};/p; /^static void nl80211_send_mlme_event(/,/^}/p; /^void nl80211_send_rx_auth(/,/^}/p; /^void nl80211_send_rx_assoc(/,/^}/p; /^void nl80211_send_deauth(/,/^}/p; /^void nl80211_send_disassoc(/,/^}/p; /^void cfg80211_rx_unprot_mlme_mgmt(/,/^}/p; /^static void nl80211_send_mlme_timeout(/,/^}/p; /^void nl80211_send_auth_timeout(/,/^}/p; /^void nl80211_send_assoc_timeout(/,/^}/p; /^void nl80211_send_connect_result(/,/^}/p; /^void nl80211_send_roamed(/,/^}/p; /^void nl80211_send_port_authorized(/,/^}/p; /^void nl80211_send_disconnected(/,/^}/p; /^int cfg80211_external_auth_request(/,/^}/p' "$work/nl80211.c" > "$work/functions.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mlme_replies_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example mlme_replies_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'Matched %s original MLME notification records and routes byte-for-byte.\n' "$(wc -l < "$work/c-values")"
