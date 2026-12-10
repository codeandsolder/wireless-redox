/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile extracted original Linux functions, not a rewritten rate table. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(n) (1U << (n))
#define WARN_ON_ONCE(cond) (!!(cond))
static bool warning(bool cond) { return cond; }
#define WARN_ONCE(cond, ...) warning(cond)
#define WARN(cond, ...) warning(cond)
#define do_div(value, divisor) ((value) /= (divisor))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#include "rate-structs.inc"
#include "rate-enums.inc"
#include "rate-functions.inc"
#include "duration.inc"

static void rate(unsigned family, unsigned width, unsigned ru, unsigned mcs,
                 unsigned nss, unsigned gi, unsigned dcm)
{
    static const u8 widths[] = { RATE_INFO_BW_20, RATE_INFO_BW_40,
        RATE_INFO_BW_80, RATE_INFO_BW_160, RATE_INFO_BW_320 };
    struct rate_info r = {
        .bw = width == 5 ? (family == 2 ? RATE_INFO_BW_HE_RU : RATE_INFO_BW_EHT_RU)
                         : widths[width],
        .mcs = mcs, .nss = nss,
        .he_gi = gi, .eht_gi = gi,
        .he_dcm = dcm, .he_ru_alloc = ru, .eht_ru_alloc = ru,
        .flags = family < 2 && gi ? RATE_INFO_FLAGS_SHORT_GI : 0
    };
    u32 value;
    switch (family) {
    case 0: value = cfg80211_calculate_bitrate_ht(&r); break;
    case 1: value = cfg80211_calculate_bitrate_vht(&r); break;
    case 2: value = cfg80211_calculate_bitrate_he(&r); break;
    default: value = cfg80211_calculate_bitrate_eht(&r); break;
    }
    printf("R %u %u %u %u %u %u %u %u\n", family, width, ru,
           mcs, nss, gi, dcm, value * 100);
}

int main(void)
{
    for (unsigned w = 0; w < 2; w++)
        for (unsigned m = 0; m < 32; m++)
            for (unsigned g = 0; g < 2; g++)
                rate(0, w, 0, m, m / 8 + 1, g, 0);
    for (unsigned w = 0; w < 4; w++)
        for (unsigned m = 0; m < 12; m++)
            for (unsigned n = 1; n <= 8; n++)
                for (unsigned g = 0; g < 2; g++)
                    rate(1, w, 0, m, n, g, 0);
    for (unsigned f = 2; f <= 3; f++)
        for (unsigned w = 0; w <= 5; w++) {
            if (f == 2 && w == 4) continue;
            unsigned rus = w == 5 ? (f == 2 ? 7 : 16) : 1;
            for (unsigned r = 0; r < rus; r++)
                for (unsigned m = 0; m < (f == 2 ? 14U : 16U); m++)
                    for (unsigned n = 1; n <= 8; n++)
                        for (unsigned g = 0; g < 3; g++)
                            for (unsigned d = 0; d < (f == 2 ? 2U : 1U); d++)
                                rate(f, w, r, m, n, g, d);
        }

    static const int rates[] = { 10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540 };
    for (unsigned r = 0; r < sizeof(rates)/sizeof(rates[0]); r++)
        for (unsigned opt = 0; opt < 2; opt++) {
            if (r == 0 && opt == 1) continue;
            for (unsigned len = 0; len <= 4091; len++) {
                enum nl80211_band band = r < 4 || opt ? NL80211_BAND_2GHZ : NL80211_BAND_5GHZ;
                int duration = ieee80211_frame_duration(band, len, rates[r],
                                                       r >= 4, r < 4 && opt);
                printf("D %u %u %u %d\n", r, opt, len, duration);
            }
        }
    return ferror(stdout) ? 1 : 0;
}
