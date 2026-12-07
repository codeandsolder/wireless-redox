#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
ulimit -c 0
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-offchannel-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir mt7925
for file in mt7925/mcu.c mt7925/mcu.h mt76_connac_mcu.h mt76_connac.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
c09581638feacaf21fde9d3b2df762b7d6099caff2fd48d6a80ccbe14e330fa0  mt7925/mcu.c
35855f4cdc673a7562241afd618fdd73fc181d210127e3ca2f762f3199cbc772  mt7925/mcu.h
bfa3f324e3d5dd0784b989ce8e4beff21116883c77014d141567fd9a8a1a2e83  mt76_connac_mcu.h
fc15c5f36a5a62d354bb2420044c3d7a02b87aaeb1a0a15696a5be062e027c4e  mt76_connac.h
HASHES
sed -n '/^#define MT76_CONNAC_SCAN_IE_LEN/p; /^#define MT76_CONNAC_MAX_NUM_SCHED_SCAN_INTERVAL/p; /^#define MT76_CONNAC_MAX_SCAN_MATCH/p' mt76_connac.h > definitions.inc
sed -n '/^#define SCAN_FUNC_/p; /^struct mt76_connac_mcu_scan_ssid {/,/^} __packed;/p; /^struct mt76_connac_mcu_scan_channel {/,/^} __packed;/p; /^struct mt76_connac_mcu_scan_match {/,/^} __packed;/p' mt76_connac_mcu.h >> definitions.inc
sed -n '/^#define MT7925_RNR_SCAN_MAX_BSSIDS/p; /^struct scan_hdr_tlv {/,/^struct scan_sched_req {/ { /^struct scan_sched_req {/!p; }; /^struct scan_sched_req {/,/^};/p; /^struct scan_sched_ssid_match_sets {/,/^};/p; /^struct scan_sched_enable {/,/^};/p; /^struct roc_acquire_tlv {/,/^} __packed;/p' mt7925/mcu.h >> definitions.inc
awk '/^enum \{/ {block=$0 "\n"; inside=1; next} inside {block=block $0 "\n"; if ($0 == "};") {if (block ~ /UNI_SCAN_REQ = 1/) printf "%s", block; inside=0}}' mt7925/mcu.h >> definitions.inc
printf 'static void\n' > helpers.inc
sed -n '/^mt7925_mcu_build_scan_ie_tlv(/,/^}/p' mt7925/mcu.c >> helpers.inc
sed -n '/^int mt7925_mcu_hw_scan(/,/^}/p; /^int mt7925_mcu_cancel_hw_scan(/,/^}/p; /^int mt7925_mcu_set_roc(/,/^}/p; /^int mt7925_mcu_abort_roc(/,/^}/p' mt7925/mcu.c >> helpers.inc
sed -n '/^int mt7925_mcu_sched_scan_req(/,/^}/p' mt7925/mcu.c >> helpers.inc
printf 'int\n' >> helpers.inc
sed -n '/^mt7925_mcu_sched_scan_enable(/,/^}/p' mt7925/mcu.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_offchannel_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo test --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --test boot reference_offchannel -- --ignored --nocapture > "$work/rust-output"
sed -n 's/^WIRE //p' "$work/rust-output" > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 immediate/scheduled scan, cancellation and single-link ROC parity passed.\n'
