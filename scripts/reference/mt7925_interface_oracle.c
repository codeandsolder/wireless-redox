// SPDX-License-Identifier: GPL-2.0-only
// Minimal host shim executing the pinned mt76 interface helper.
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define BIT(n) (1U << (n))
#define cpu_to_le16(x) htole16(x)
#define cpu_to_le32(x) htole32(x)
#define MCU_UNI_CMD(x) MCU_UNI_CMD_##x
#define WARN_ON(x) do { if (x) abort(); } while (0)
#include "definitions.inc"

enum { NL80211_IFTYPE_STATION, NL80211_IFTYPE_AP, NL80211_IFTYPE_P2P_DEVICE,
       NL80211_IFTYPE_ADHOC, NL80211_IFTYPE_NAN, NL80211_IFTYPE_NAN_DATA,
       NL80211_IFTYPE_MESH_POINT, NL80211_IFTYPE_MONITOR };
struct mt76_dev { int unused; };
struct mt76_phy { struct mt76_dev *dev; };
struct ieee80211_vif { int type; };
struct ieee80211_bss_conf { struct ieee80211_vif *vif; u8 addr[6]; };
struct mt76_vif_link { u8 idx, omac_idx, band_idx, wmm_idx, link_idx; u16 bmc_wcid; };
struct mt76_wcid { u16 idx; };

static int mt76_mcu_send_msg(struct mt76_dev *dev, int cmd, const void *data, size_t len, bool wait)
{
    (void)dev;
    if (!wait || len > UINT16_MAX) abort();
    const u8 header[] = { cmd, wait, len & 255, len >> 8 };
    if (fwrite(header, 1, sizeof(header), stdout) != sizeof(header) ||
        fwrite(data, 1, len, stdout) != len) abort();
    return 0;
}
static int mt76_connac_mcu_bss_deact_err(struct mt76_dev *dev, int err, bool enable)
{
    (void)dev; (void)enable;
    return err;
}
#include "helpers.inc"
#include "witness.inc"

int main(void)
{
    struct mt76_dev dev = {0};
    struct mt76_phy phy = { .dev = &dev };
    for (unsigned bss = 0; bss < 4; bss++)
        for (unsigned alias = 0; alias < 2; alias++)
            for (int role = NL80211_IFTYPE_STATION; role <= NL80211_IFTYPE_NAN; role++)
                for (int remove = 0; remove < 2; remove++)
                    for (unsigned omac = 0; omac < 64; omac++)
                        for (unsigned radio = 0; radio < 4; radio++) {
                            struct ieee80211_vif vif = { .type = role };
                            struct ieee80211_bss_conf conf = { .vif = &vif, .addr = { 2, bss, omac, radio, role, alias } };
                            struct mt76_vif_link link = { .idx = bss, .omac_idx = omac, .band_idx = radio == 3 ? 255 : radio,
                                .wmm_idx = (omac + radio) % 4, .link_idx = (omac / 4 + radio) % 4, .bmc_wcid = alias };
                            struct mt76_wcid wcid = { .idx = 19 - bss };
                            if ((alias ? mt7925_witness_uni_add_dev : mt76_connac_mcu_uni_add_dev)(&phy, &conf, &link, &wcid, !remove)) return 1;
                        }
    return ferror(stdout) ? 1 : 0;
}
