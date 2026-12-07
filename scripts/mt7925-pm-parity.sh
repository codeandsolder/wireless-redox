#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir target-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-pm-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
mkdir mt7925
for file in mt76_connac_mcu.c mt76_connac_mcu.h mt7925/mcu.c mt7925/mcu.h mt7925/main.c mt7925/mt7925.h mt792x_regs.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
48ee1c67688f09d192871a7c6a0879539021bd3a6ed820cc1ba86a1e12091b96  mt76_connac_mcu.c
bfa3f324e3d5dd0784b989ce8e4beff21116883c77014d141567fd9a8a1a2e83  mt76_connac_mcu.h
c09581638feacaf21fde9d3b2df762b7d6099caff2fd48d6a80ccbe14e330fa0  mt7925/mcu.c
35855f4cdc673a7562241afd618fdd73fc181d210127e3ca2f762f3199cbc772  mt7925/mcu.h
d2f0b32276c2e709f5825a61e837f63b36dd9585d88a53815ece0c656e1c1562  mt7925/main.c
6482a3af65d0bd27441cf6f077bcf78b8736733e1fd016c84bffffc6ea9f3c70  mt7925/mt7925.h
6c3d946ff97e6952d8ff702cc0f74c6cc77f64c2e04129d1fdd2ed0024869557  mt792x_regs.h
HASHES
sed -n '/^struct mt76_connac_config {/,/^} __packed;/p' mt76_connac_mcu.h > definitions.inc
sed -n '/^struct mt7925_arpns_tlv {/,/^} __packed;/p' mt7925/mcu.h >> definitions.inc
sed -n '/^struct edca {/,/^};/p' mt7925/mcu.h >> definitions.inc
printf 'enum {\n' >> definitions.inc
sed -n '/^[[:space:]]*MCU_UNI_CMD_\(BSS_INFO_UPDATE\|OFFLOAD\|HIF_CTRL\|CHIP_CONFIG\|EDCA_UPDATE\|BAND_CONFIG\) =/p; /^[[:space:]]*UNI_BSS_INFO_\(PS\|BCNFT\|PM_DISABLE\) =/p' mt76_connac_mcu.h >> definitions.inc
sed -n '/^[[:space:]]*\(UNI_CHIP_CONFIG_CHIP_CFG\|UNI_BAND_CONFIG_SET_MAC80211_RX_FILTER\) =/p' mt7925/mcu.h >> definitions.inc
printf '};\n' >> definitions.inc
sed -n '/^#define MT7925_FILTER_\(FCSFAIL\|CONTROL\|OTHER_BSS\|ENABLE\)[[:space:]]/p' mt7925/mt7925.h >> definitions.inc
sed -n '/^#define MT_WF_RFCR_DROP_OTHER_BEACON[[:space:]]/p' mt792x_regs.h >> definitions.inc
sed -n '/^#define MT7925_FIF_BIT_\(SET\|CLR\)[[:space:]]/p' mt7925/mcu.c >> definitions.inc
# Retain the original implicit ARP/ND/GTK tag enumeration.
sed -n '/^enum {$/,/^};$/p' mt76_connac_mcu.h | awk '/^enum \{/ {block=$0 "\n"; inside=1; next} inside {block=block $0 "\n"; if ($0 == "};") {if (block ~ /UNI_OFFLOAD_OFFLOAD_ARP,/) printf "%s", block; inside=0}}' >> definitions.inc
sed -n '/^int mt76_connac_mcu_set_hif_suspend(/,/^}/p' mt76_connac_mcu.c > helpers.inc
sed -n '/^int mt7925_mcu_update_arp_filter(/,/^}/p; /^int mt7925_mcu_chip_config(/,/^}/p; /^int mt7925_mcu_set_deep_sleep(/,/^}/p; /^int mt7925_mcu_uni_bss_ps(/,/^}/p' mt7925/mcu.c >> helpers.inc
printf 'int\n' >> helpers.inc
sed -n '/^mt7925_mcu_uni_bss_bcnft(/,/^}/p' mt7925/mcu.c >> helpers.inc
printf 'int\n' >> helpers.inc
sed -n '/^mt7925_mcu_set_bss_pm(/,/^}/p' mt7925/mcu.c >> helpers.inc
sed -n '/^int mt7925_mcu_set_tx(/,/^}/p' mt7925/mcu.c >> helpers.inc
printf 'static int\n' >> helpers.inc
sed -n '/^mt7925_conf_tx(/,/^}/p' mt7925/main.c >> helpers.inc
sed -n '/^int mt7925_mcu_set_rxfilter(/,/^}/p' mt7925/mcu.c >> helpers.inc
sed -n '/^static void mt7925_configure_filter(/,/^}/p' mt7925/main.c >> helpers.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_pm_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example pm_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
printf 'MT7925 HIF, deep sleep, BSS power, ARP offload, EDCA and RX filter parity passed.\n'
