// SPDX-License-Identifier: GPL-2.0-only
/* Test harness only. Algorithms are extracted verbatim from the pinned
 * backports archive by regulatory-parity.sh. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int8_t s8;

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define BIT(n) (1U << (n))
#define min(a,b) ((a) < (b) ? (a) : (b))
#define max(a,b) ((a) > (b) ? (a) : (b))
#define min_t(t,a,b) min((t)(a),(t)(b))
#define max_t(t,a,b) max((t)(a),(t)(b))
#define MHZ_TO_KHZ(x) ((x) * 1000U)
#define IEEE80211_NUM_ACS 4

enum nl80211_chan_width {
    NL80211_CHAN_WIDTH_20_NOHT, NL80211_CHAN_WIDTH_20,
    NL80211_CHAN_WIDTH_40, NL80211_CHAN_WIDTH_80, NL80211_CHAN_WIDTH_80P80,
    NL80211_CHAN_WIDTH_160, NL80211_CHAN_WIDTH_320,
    NL80211_CHAN_WIDTH_1, NL80211_CHAN_WIDTH_2, NL80211_CHAN_WIDTH_4,
    NL80211_CHAN_WIDTH_8, NL80211_CHAN_WIDTH_16
};
struct ieee80211_channel { u32 center_freq; };
struct cfg80211_chan_def {
    enum nl80211_chan_width width;
    u32 center_freq1, center_freq2, freq1_offset;
    const struct ieee80211_channel *chan, *npca_chan;
    u16 punctured, npca_punctured;
    bool s1g_primary_2mhz;
};
static bool WARN_ON_ONCE(bool condition) { return condition; }
#define swap(a,b) do { __typeof__(a) saved = (a); (a) = (b); (b) = saved; } while (0)
#define ERR_PTR(err) ((void *)(intptr_t)(err))
#define IS_ERR(ptr) ((uintptr_t)(ptr) >= (uintptr_t)-4095)
int nl80211_chan_width_to_mhz(enum nl80211_chan_width width);
static int cfg80211_chandef_get_width(const struct cfg80211_chan_def *c)
{
    return nl80211_chan_width_to_mhz(c->width);
}

/* These bit values are test-local, shared with the Rust fixture. */
enum {
    NL80211_RRF_AUTO_BW = 1U << 0,
    NL80211_RRF_NO_320MHZ = 1U << 1,
    NL80211_RRF_NO_160MHZ = 1U << 2,
    NL80211_RRF_NO_80MHZ = 1U << 3,
    NL80211_RRF_NO_HT40MINUS = 1U << 4,
    NL80211_RRF_NO_HT40PLUS = 1U << 5
};

#include "reg-structs.inc"
struct ieee80211_regdomain {
    u32 n_reg_rules;
    struct ieee80211_reg_rule reg_rules[3];
};

#include "puncturing.inc"
#include "compat.inc"
#include "rules.inc"

static void domain(struct ieee80211_regdomain *rd, unsigned variant, unsigned side)
{
    u32 start = 5150000U + (variant % 3U) * 10000U + side * 20000U;
    rd->n_reg_rules = 3;
    for (unsigned i = 0; i < 3; i++) {
        struct ieee80211_reg_rule *r = &rd->reg_rules[i];
        unsigned seed = variant + i * 7U + side * 11U;
        u32 span = 40000U << ((seed >> 2) & 1);
        *r = (struct ieee80211_reg_rule) {
            .freq_range = {start, start + span, 20000U << ((seed >> 3) & 1)},
            .power_rule = {200U + (seed % 7U) * 100U, 1000U + (seed % 17U) * 100U},
            .flags = seed & 63U,
            .dfs_cac_ms = 60000U + (seed % 3U) * 60000U,
            .has_wmm = (seed % 3U) != 0,
        };
        for (unsigned ac = 0; ac < 4; ac++) {
            r->wmm_rule.client[ac] = (struct ieee80211_wmm_ac) {
                (1U << (1U + ((seed + ac) % 4U))) - 1U,
                (1U << (5U + ((seed + ac) % 4U))) - 1U,
                (seed + ac) % 20U, (seed + ac) % 8U
            };
            r->wmm_rule.ap[ac] = (struct ieee80211_wmm_ac) {
                (1U << (1U + ((seed + ac + 1U) % 4U))) - 1U,
                (1U << (5U + ((seed + ac + 1U) % 4U))) - 1U,
                (seed + ac + 1U) % 20U, (seed + ac + 1U) % 8U
            };
        }
        start += span + ((variant & 4U) ? 5000U : 0U);
    }
}

static void wmm(const struct ieee80211_wmm_ac *ac)
{
    printf(" %u %u %u %u", ac->cw_min, ac->cw_max, ac->cot, ac->aifsn);
}

static unsigned compatibility(void)
{
    const u16 masks[] = {0, 1, 2, 4, 8, 0xc0, 0x30, 0xf000, 0x3000, 0xf, 0xf00, 0xf0, 0xc000};
    unsigned cases = 0;
    for (unsigned p = 0; p < 24; p++) {
        struct ieee80211_channel primary = {5955U + 20U * p};
        struct cfg80211_chan_def defs[128];
        unsigned count = 0;
        for (unsigned w = NL80211_CHAN_WIDTH_20; w <= NL80211_CHAN_WIDTH_320; w++) {
            unsigned bw = nl80211_chan_width_to_mhz(w);
            unsigned variants = w == NL80211_CHAN_WIDTH_320 ? 2U : 1U;
            for (unsigned v = 0; v < variants; v++) {
                unsigned center = w == NL80211_CHAN_WIDTH_320
                    ? 6105U + 160U * v : 5945U + ((primary.center_freq - 5945U) / bw) * bw + bw / 2U;
                if (primary.center_freq < center - bw / 2U + 10U ||
                    primary.center_freq > center + bw / 2U - 10U)
                    continue;
                struct cfg80211_chan_def def = {
                    .width = w, .center_freq1 = center,
                    .center_freq2 = w == NL80211_CHAN_WIDTH_80P80 ? 6785U : 0U,
                    .chan = &primary,
                };
                for (unsigned m = 0; m < ARRAY_SIZE(masks); m++) {
                    if (valid_puncturing_bitmap(&def, primary.center_freq, masks[m])) {
                        def.punctured = masks[m];
                        if (count >= ARRAY_SIZE(defs))
                            return 0;
                        defs[count++] = def;
                    }
                }
            }
        }
        for (unsigned i = 0; i < count; i++)
            for (unsigned j = 0; j < count; j++) {
                const struct cfg80211_chan_def *ret = cfg80211_chandef_compatible(&defs[i], &defs[j]);
                putchar(ret == &defs[j] ? 2 : ret == &defs[i] ? 1 : 0);
                cases++;
            }
    }
    return cases;
}

int main(void)
{
    const unsigned widths[] = {20, 20, 40, 80, 80, 160, 320};
    for (unsigned width = 0; width < ARRAY_SIZE(widths); width++) {
        struct cfg80211_chan_def def = {.width = width, .center_freq1 = 6105};
        for (unsigned index = 0; index < widths[width] / 20; index++) {
            unsigned primary = def.center_freq1 - widths[width] / 2 + 10 + index * 20;
            for (unsigned mask = 0; mask <= UINT16_MAX; mask++)
                putchar(valid_puncturing_bitmap(&def, primary, mask) ? 1 : 0);
        }
    }
    for (unsigned variant = 0; variant < 64; variant++) {
        struct ieee80211_regdomain a;
        domain(&a, variant, 0);
        for (unsigned i = 0; i < 3; i++) {
            const struct ieee80211_reg_rule *r = &a.reg_rules[i];
            unsigned bw = (r->flags & NL80211_RRF_AUTO_BW)
                ? reg_get_max_bandwidth(&a, r) : r->freq_range.max_bandwidth_khz;
            printf("%u\n", bw);
        }
        for (unsigned other = 0; other < 64; other++) {
            struct ieee80211_regdomain b;
            domain(&b, other, 1);
            for (unsigned i = 0; i < 3; i++)
                for (unsigned j = 0; j < 3; j++) {
                    struct ieee80211_reg_rule r = {0};
                    if (reg_rules_intersect(&a, &b, &a.reg_rules[i], &b.reg_rules[j], &r)) {
                        puts("-");
                        continue;
                    }
                    printf("%u %u %u %u %u %u %u %u",
                           r.freq_range.start_freq_khz, r.freq_range.end_freq_khz,
                           r.freq_range.max_bandwidth_khz, r.flags,
                           r.power_rule.max_antenna_gain, r.power_rule.max_eirp,
                           r.dfs_cac_ms, r.has_wmm ? 1U : 0U);
                    if (r.has_wmm)
                        for (unsigned ac = 0; ac < 4; ac++) {
                            wmm(&r.wmm_rule.client[ac]);
                            wmm(&r.wmm_rule.ap[ac]);
                        }
                    putchar('\n');
                }
        }
    }
    unsigned cases = compatibility();
    printf("\n%u compatibility cases\n", cases);
    return !cases || ferror(stdout) ? 1 : 0;
}
