/* SPDX-License-Identifier: GPL-2.0-only */
/* Minimal environment for the verbatim cfg80211 combination evaluators.
 * The upstream functions and UAPI definitions are extracted by the script.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define BIT(n) (1U << (n))
#define WARN_ON(x) (x)
#define GFP_KERNEL 0
#define kfree free
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define rcu_dereference(x) (x)
#include "inventory_types.inc"
struct wiphy_radio {
    const struct ieee80211_iface_combination *iface_combinations;
    int n_iface_combinations;
};
struct wiphy {
    const struct wiphy_radio *radio;
    const struct ieee80211_iface_combination *iface_combinations;
    int n_iface_combinations;
    u16 interface_modes, software_iftypes;
    u32 gcd;
    bool different;
};
struct ieee80211_regdomain { enum nl80211_dfs_regions dfs_region; };
static struct ieee80211_regdomain domain;
static struct ieee80211_regdomain *cfg80211_regdomain = &domain;
static bool cfg80211_iftype_allowed(const struct wiphy *w, int type, int a, int b)
{
    (void)a; (void)b;
    return (w->software_iftypes & BIT(type)) != 0;
}
static void cfg80211_calculate_bi_data(const struct wiphy *w, u32 new_bi, u32 *gcd, bool *different, int radio)
{
    (void)new_bi; (void)radio;
    *gcd = w->gcd;
    *different = w->different;
}
static void *kmemdup_array(const void *src, size_t count, size_t size, int flags)
{
    (void)flags;
    void *p = malloc(count * size);
    if (p) memcpy(p, src, count * size);
    return p;
}
#include "inventory_functions.inc"
static void selected(const struct ieee80211_iface_combination *c, void *data)
{
    (void)c;
    *(bool *)data = true;
}
int main(void)
{
    const struct ieee80211_iface_limit limits[] = {
        { .types = BIT(NL80211_IFTYPE_STATION) | BIT(NL80211_IFTYPE_AP), .max = 3 },
        { .types = BIT(NL80211_IFTYPE_P2P_DEVICE), .max = 1 },
    };
    const struct ieee80211_iface_combination combos[] = {
        { .limits = limits, .n_limits = 2, .max_interfaces = 4, .num_different_channels = 2 },
        { .limits = limits, .n_limits = 2, .max_interfaces = 4, .num_different_channels = 1,
          .radar_detect_widths = 3, .beacon_int_min_gcd = 25 },
        { .limits = limits, .n_limits = 2, .max_interfaces = 4, .num_different_channels = 1,
          .radar_detect_widths = 1, .radar_detect_regions = 6, .beacon_int_min_gcd = 50 },
    };
    struct wiphy w = {
        .interface_modes = limits[0].types | limits[1].types | BIT(NL80211_IFTYPE_MONITOR),
        .software_iftypes = BIT(NL80211_IFTYPE_MONITOR), .n_iface_combinations = 1,
    };
    struct iface_combination_params p = { .radio_idx = -1 };
    const u32 intervals[] = {0, 10, 25, 50, 100};
    for (size_t c = 0; c < sizeof(combos)/sizeof(combos[0]); c++) {
        w.iface_combinations = &combos[c];
        printf("%d\n", wiphy_verify_iface_combinations(&w, &combos[c], 1, false) == 0);
        for (int sta = 0; sta <= 4; sta++)
        for (int ap = 0; ap <= 4; ap++)
        for (int p2p = 0; p2p <= 2; p2p++)
        for (int mon = 0; mon <= 2; mon++)
        for (int ch = 0; ch <= 3; ch++)
        for (int radar = 0; radar <= 3; radar++)
        for (int region = 0; region <= 3; region++)
        for (size_t bi = 0; bi < sizeof(intervals)/sizeof(intervals[0]); bi++) {
            p.iftype_num[NL80211_IFTYPE_STATION] = sta;
            p.iftype_num[NL80211_IFTYPE_AP] = ap;
            p.iftype_num[NL80211_IFTYPE_P2P_DEVICE] = p2p;
            p.iftype_num[NL80211_IFTYPE_MONITOR] = mon;
            p.num_different_channels = ch;
            p.radar_detect = radar;
            domain.dfs_region = region;
            w.gcd = intervals[bi];
            w.different = bi > 0 && bi < 4;
            bool matched = false;
            if (cfg80211_iter_combinations(&w, &p, selected, &matched)) return 1;
            printf("%d\n", matched);
        }
    }
    return 0;
}
