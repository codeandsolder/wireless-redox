// SPDX-License-Identifier: GPL-2.0-only
/* Compile the original ath12k channel/rate inventory and HE/EHT PPE
 * encoders. Linux types and bit helpers are represented by their ABI. */
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((BIT((h) + 1) - 1) & ~(BIT(l) - 1))
#define hweight16(x) __builtin_popcount((unsigned)(x))
#define REPLACE(p, v, m) (*(p) = (*(p) & ~(m)) | (((v) << __builtin_ctz(m)) & (m)))
#define u8p_replace_bits(p, v, m) REPLACE(p, v, m)
#define u16p_replace_bits(p, v, m) REPLACE(p, v, m)
#define u32p_replace_bits(p, v, m) REPLACE(p, v, m)
#define IEEE80211_RATE_SHORT_PREAMBLE 1
#define IEEE80211_RATE_MANDATORY_A 2
#define IEEE80211_PPE_THRES_NSS_MASK 7
#define IEEE80211_PPE_THRES_RU_INDEX_BITMASK_POS 3
#define IEEE80211_PPE_THRES_RU_INDEX_BITMASK_MASK 0x78
#define IEEE80211_EHT_PPE_THRES_NSS_MASK 0xf
#define IEEE80211_EHT_PPE_THRES_RU_INDEX_BITMASK_MASK 0x1f0
#define IEEE80211_EHT_PPE_THRES_INFO_HEADER_SIZE 9
#define IEEE80211_EHT_PPE_THRES_INFO_PPET_SIZE 3

enum nl80211_band { NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_BAND_6GHZ };
struct ieee80211_channel { unsigned band, hw_value, center_freq, flags, max_antenna_gain, max_power; };
struct ieee80211_rate { unsigned bitrate, hw_value, hw_value_short, flags; };
struct ath12k_wmi_ppe_threshold_arg {
    u32 numss_m1, ru_bit_mask, ppet16_ppet8_ru3_ru0[8];
};
struct ieee80211_sta_eht_cap { u8 eht_ppe_thres[32]; };

#include "definitions.inc"
#include "helpers.inc"

static void channels(const struct ieee80211_channel *table, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        printf("channel %u %u %u\n", table[i].band, table[i].hw_value, table[i].center_freq);
}

static struct ath12k_wmi_ppe_threshold_arg thresholds(unsigned nss, unsigned ru)
{
    struct ath12k_wmi_ppe_threshold_arg out = { .numss_m1 = nss, .ru_bit_mask = ru };
    for (unsigned i = 0; i < 8; ++i)
        out.ppet16_ppet8_ru3_ru0[i] = (0x0512abcdU * (i + 1)) ^ (nss << 19) ^ (ru << 7);
    return out;
}

static void hex(const u8 *bytes, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        printf("%02x", bytes[i]);
    puts("");
}

int main(void)
{
    channels(ath12k_2ghz_channels, ARRAY_SIZE(ath12k_2ghz_channels));
    channels(ath12k_5ghz_channels, ARRAY_SIZE(ath12k_5ghz_channels));
    channels(ath12k_6ghz_channels, ARRAY_SIZE(ath12k_6ghz_channels));
    for (size_t i = 0; i < ARRAY_SIZE(ath12k_legacy_rates); ++i) {
        const struct ieee80211_rate *r = &ath12k_legacy_rates[i];
        printf("rate %u %u %u %u\n", r->bitrate, r->flags, r->hw_value, r->hw_value_short);
    }
    for (unsigned nss = 0; nss < 8; ++nss) {
        for (unsigned ru = 1; ru < 16; ++ru) {
            u8 ppe[25] = {0};
            struct ath12k_wmi_ppe_threshold_arg arg = thresholds(nss, ru);
            ath12k_gen_ppe_thresh(&arg, ppe);
            printf("he %u %u ", nss, ru);
            hex(ppe, sizeof(ppe));
        }
        for (unsigned ru = 1; ru < 32; ++ru) {
            struct ieee80211_sta_eht_cap cap = {0};
            struct ath12k_wmi_ppe_threshold_arg arg = thresholds(nss, ru);
            ath12k_mac_copy_eht_ppe_thresh(&arg, &cap);
            printf("eht %u %u ", nss, ru);
            hex(cap.eht_ppe_thres, sizeof(cap.eht_ppe_thres));
        }
    }
}
