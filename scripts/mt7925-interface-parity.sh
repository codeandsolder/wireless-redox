#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
scratch=$(realpath "${1:?scratch directory required}")
target=$(realpath -m "${2:?Cargo target directory required}")
shift 2
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/mt7925-interface-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
revision=467ae2e3f190baf737e15e318906da0dc7d0ab91
cd "$work"
for file in mt76_connac_mcu.c mt76_connac_mcu.h mt76_connac.h; do
    curl --fail --location --retry 3 --silent --show-error \
        "https://raw.githubusercontent.com/openwrt/mt76/$revision/$file" -o "$file"
done
sha256sum --check <<'HASHES'
48ee1c67688f09d192871a7c6a0879539021bd3a6ed820cc1ba86a1e12091b96  mt76_connac_mcu.c
bfa3f324e3d5dd0784b989ce8e4beff21116883c77014d141567fd9a8a1a2e83  mt76_connac_mcu.h
fc15c5f36a5a62d354bb2420044c3d7a02b87aaeb1a0a15696a5be062e027c4e  mt76_connac.h
HASHES
sed -n '/^struct mt76_connac_bss_basic_tlv {/,/^} __packed;/p; /^#define \(STA_TYPE_\|NETWORK_\|CONNECTION_\)/p' mt76_connac_mcu.h > definitions.inc
printf 'enum {\n' >> definitions.inc
sed -n '/^[[:space:]]*\(MCU_UNI_CMD_DEV_INFO_UPDATE\|MCU_UNI_CMD_BSS_INFO_UPDATE\|UNI_BSS_INFO_BASIC\) =/p; /^[[:space:]]*DEV_INFO_ACTIVE,/p' mt76_connac_mcu.h >> definitions.inc
sed -n '/^[[:space:]]*\(HW_BSSID_0\|EXT_BSSID_START\) =/p' mt76_connac.h >> definitions.inc
printf '};\n' >> definitions.inc
sed -n '/^int mt76_connac_mcu_uni_add_dev(/,/^}/p' mt76_connac_mcu.c > helpers.inc
# Wave 7's single-link association witness (95321e162cc59d973e05d439d23fb7bce15ea42b)
# adds a distinct BMC WCID to this helper. Keep the pristine helper for all
# ordinary interfaces, and apply only its documented one-expression delta
# to the independent P2P oracle. Verify the input expression occurs once.
test "$(awk '/bmc_tx_wlan_idx = cpu_to_le16\(wcid->idx\),/ {count++} END {print count+0}' helpers.inc)" = 1
sed 's/mt76_connac_mcu_uni_add_dev(/mt7925_witness_uni_add_dev(/; s/bmc_tx_wlan_idx = cpu_to_le16(wcid->idx),/bmc_tx_wlan_idx = cpu_to_le16(mvif->bmc_wcid ?: wcid->idx),/' helpers.inc > witness.inc
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/mt7925_interface_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
./oracle > c-values
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mt7925 --example interface_reference > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
if ! cmp "$work/c-values" "$work/rust-values"; then
    cmp -l "$work/c-values" "$work/rust-values" | head -20
    exit 1
fi
printf 'MT7925 interface DEV/BSS lifecycle parity passed (40960 complete records).\n'
