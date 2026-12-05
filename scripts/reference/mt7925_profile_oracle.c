// SPDX-License-Identifier: GPL-2.0-only
// Compile the original mt76 inventory, fixed-rate setup and PPE helper.
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

typedef uint8_t u8;
typedef uint16_t u16;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define GENMASK(h, l) (((1U << ((h) + 1)) - 1) & ~((1U << (l)) - 1))
#define FIELD_PREP(mask, value) (((value) << __builtin_ctz(mask)) & (mask))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define hweight8(x) __builtin_popcount((unsigned)(x))
#define IEEE80211_RATE_SHORT_PREAMBLE 1
#define IEEE80211_PPE_THRES_NSS_MASK 7
#define IEEE80211_PPE_THRES_RU_INDEX_BITMASK_MASK 0x78
#define IEEE80211_PPE_THRES_INFO_PPET_SIZE 3

enum nl80211_band { NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_BAND_6GHZ };
struct ieee80211_channel { unsigned band, center_freq, hw_value, max_power; };
struct ieee80211_rate { unsigned bitrate, flags, hw_value, hw_value_short; };
struct mt792x_dev { unsigned unused; };
static void mt7925_mac_set_fixed_rate_table(struct mt792x_dev *dev, u16 idx, u16 rate)
{
    (void)dev;
    printf("fixed %u %u\n", idx, rate);
}
#include "definitions.inc"
#include "helpers.inc"

static void channels(const struct ieee80211_channel *table, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        printf("channel %u %u %u %u\n", table[i].band, table[i].hw_value,
               table[i].center_freq, table[i].max_power);
}

int main(void)
{
    channels(mt76_channels_2ghz, ARRAY_SIZE(mt76_channels_2ghz));
    channels(mt76_channels_5ghz, ARRAY_SIZE(mt76_channels_5ghz));
    channels(mt76_channels_6ghz, ARRAY_SIZE(mt76_channels_6ghz));
    for (size_t i = 0; i < ARRAY_SIZE(mt76_rates); ++i)
        printf("rate %u %u %u %u\n", mt76_rates[i].bitrate, mt76_rates[i].flags,
               mt76_rates[i].hw_value, mt76_rates[i].hw_value_short);
    mt7925_mac_init_basic_rates(NULL);
    for (int nss = 1; nss <= 4; ++nss) {
        for (unsigned band = 0; band < 3; ++band) {
            u8 ppe[25] = {0};
            mt76_connac_gen_ppe_thresh(ppe, nss, band);
            printf("ppe %d %u ", nss, band);
            for (size_t i = 0; i < ARRAY_SIZE(ppe); ++i)
                printf("%02x", ppe[i]);
            puts("");
        }
    }
}
