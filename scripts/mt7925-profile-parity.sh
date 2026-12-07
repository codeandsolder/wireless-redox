#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-profile-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir -p mt7925
for file in mac80211.c mt76.h mt76_connac_mac.c mt76_connac3_mac.h mt792x.h mt7925/init.c; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
a7a9f878dcd3196dfb9e9a944bc476dec01b8c354120417f7f93c6bce17f52ef  mac80211.c
0cda1ca25c0d8b61602a9798e1cbcbcc41b05076997bbd2c3438232b3ce2e5a9  mt76.h
55a495b233d183a15c65ec7acecf737ad5e4d140241dd5980da3f8bb472491a9  mt76_connac_mac.c
65f970c7a5cd1868b047ce536710f0b103ea31d5f7dd7c9456b109fda204ecd2  mt76_connac3_mac.h
e9f2f879409a016def487b2a175dd55d830a2ef987a1d082de4525211705e9dc  mt792x.h
7c7a0e740fe16e431cd16e2efc694a0aea1f25b1fca53994548f2f7d6a36b64a  mt7925/init.c
HASHES
sed -n '/^enum mt76_phy_type {/,/^};/p; /^#define CCK_RATE(/,/^}/p; /^#define OFDM_RATE(/,/^}/p' mt76.h > definitions.inc
sed -n '/^#define CHAN[256]G(/,/^}/p; /^static const struct ieee80211_channel mt76_channels_.*\[\] = {/,/^};/p; /^struct ieee80211_rate mt76_rates\[\] = {/,/^};/p' mac80211.c >> definitions.inc
sed -n '/^#define MT_TX_RATE_MODE[[:space:]]/p; /^#define MT_TX_RATE_IDX[[:space:]]/p' mt76_connac3_mac.h >> definitions.inc
sed -n '/^#define MT792x_BASIC_RATES_TBL[[:space:]]/p' mt792x.h >> definitions.inc
sed -n '/^void mt76_connac_gen_ppe_thresh(/,/^}/p' mt76_connac_mac.c > helpers.inc
sed -n '/^static void mt7925_mac_init_basic_rates(/,/^}/p' mt7925/init.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_profile_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example profile_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
diff -u "$work/c-values" "$work/rust-values"
printf 'MT7925 profile parity: 101 channels, 12 rates, 12 fixed-rate slots, 12 PPE records passed.\n'
