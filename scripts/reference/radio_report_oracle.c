// SPDX-License-Identifier: GPL-2.0-only
/* Original C radio report encoders; small netlink byte-storage shim only.
 * Values are synthetic wire fixtures, not claimed hardware capabilities. */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "uapi.h"
typedef uint16_t u16;
typedef uint32_t u32;
#define NLA_F_NESTED (1U << 15)
struct nlattr { u16 len, type; };
struct sk_buff { _Alignas(8) unsigned char bytes[8192]; size_t len, capacity; };
struct ieee80211_iface_limit { u16 max, types; };
struct ieee80211_iface_combination {
    const struct ieee80211_iface_limit *limits;
    int n_limits;
    bool beacon_int_infra_match;
    u32 num_different_channels, max_interfaces, radar_detect_widths,
        radar_detect_regions, beacon_int_min_gcd;
};
struct wiphy_radio_freq_range { u32 start_freq, end_freq; };
struct wiphy_radio {
    u32 antenna_mask;
    int n_freq_range, n_iface_combinations;
    const struct wiphy_radio_freq_range *freq_range;
    const struct ieee80211_iface_combination *iface_combinations;
};
struct wiphy_radio_cfg { u32 rts_threshold; };
struct wiphy {
    int n_radio, n_iface_combinations;
    const struct wiphy_radio *radio;
    const struct wiphy_radio_cfg *radio_cfg;
    const struct ieee80211_iface_combination *iface_combinations;
};
static struct nlattr *add(struct sk_buff *m, unsigned int kind, const void *value, size_t count)
{
    size_t len = sizeof(struct nlattr) + count;
    size_t padded = (len + 3) & ~(size_t)3;
    if (padded > m->capacity - m->len || len > UINT16_MAX)
        return NULL;
    struct nlattr *a = (void *)(m->bytes + m->len);
    struct nlattr header = {len, kind};
    memcpy(a, &header, sizeof(header));
    if (count) memcpy((unsigned char *)a + sizeof(header), value, count);
    memset((unsigned char *)a + len, 0, padded - len);
    m->len += padded;
    return a;
}
static int nla_put_u32(struct sk_buff *m, unsigned int k, u32 v) { return !add(m,k,&v,sizeof(v)); }
static int nla_put_flag(struct sk_buff *m, unsigned int k) { return !add(m,k,NULL,0); }
static struct nlattr *nla_nest_start_noflag(struct sk_buff *m, unsigned int k) { return add(m,k,NULL,0); }
static struct nlattr *nla_nest_start(struct sk_buff *m, unsigned int k) { return add(m,k|NLA_F_NESTED,NULL,0); }
static void nla_nest_end(struct sk_buff *m, struct nlattr *a)
{
    u16 len = m->bytes + m->len - (unsigned char *)a;
    memcpy(a,&len,sizeof(len));
}
static void nla_nest_cancel(struct sk_buff *m, struct nlattr *a)
{
    m->len = (unsigned char *)a - m->bytes;
}
#include "encoders.inc"

static void fixture(unsigned int n, unsigned int mask, unsigned int profile)
{
    struct ieee80211_iface_limit limits[] = {
        { .max=2, .types=1U << NL80211_IFTYPE_STATION },
        { .max=8, .types=1U << NL80211_IFTYPE_AP | 1U << NL80211_IFTYPE_P2P_GO },
        { .max=1, .types=1U << NL80211_IFTYPE_P2P_DEVICE },
    };
    struct ieee80211_iface_combination comb[3];
    struct wiphy_radio_freq_range ranges[3][3] = {
        {{2400000,2484000},{4900000,5350000},{5470000,5895000}},
        {{5150000,5350000},{5470000,5895000},{5955000,7115000}},
        {{5955000,6415000},{6435000,6875000},{6895000,7115000}},
    };
    struct wiphy_radio radios[3];
    struct wiphy_radio_cfg cfg[3];
    for (unsigned int i=0;i<3;i++) {
        comb[i]=(struct ieee80211_iface_combination) {
            .limits=limits, .n_limits=1+(int)((profile+i)%3),
            .beacon_int_infra_match=(mask>>i)&1,
            .num_different_channels=1+i, .max_interfaces=2+i,
            .radar_detect_widths=(mask&8)?(1U<<(i+1)):0,
            .radar_detect_regions=(mask&16)?(1U<<i):0,
            .beacon_int_min_gcd=(mask&32)?(50+i):0
        };
        radios[i]=(struct wiphy_radio) {
            .antenna_mask=(mask&1)?(3U<<(2*i)):0,
            .n_freq_range=1+(int)((profile+2*i)%3),
            .n_iface_combinations=(int)((profile+i)%3),
            .freq_range=ranges[i], .iface_combinations=comb,
        };
        cfg[i]=(struct wiphy_radio_cfg){.rts_threshold=(mask&2)?(i?UINT32_MAX:2347):0};
    }
    struct wiphy w={
        .n_radio=(int)n,.n_iface_combinations=(int)(profile%3),
        .radio=radios,.radio_cfg=cfg,.iface_combinations=comb,
    };
    struct sk_buff m={.capacity=sizeof(m.bytes)};
    int rc=nl80211_put_radios(&w,&m);
    if (rc) { fprintf(stderr,"unexpected fixture failure\n"); exit(EXIT_FAILURE); }
    printf("%u %u %u %zu ",n,mask,profile,m.len);
    for(size_t j=0;j<m.len;j++) printf("%02x",m.bytes[j]);
    /* Check every one-byte-smaller capacity boundary through the original
     * failure paths; the enclosing generic-netlink encoder cancels the
     * whole message on any failure. */
    unsigned int failed=0, rewound=0;
    for(size_t capacity=0;capacity<m.len;capacity++) {
        struct sk_buff small={.capacity=capacity};
        if(nl80211_put_radios(&w,&small)==-ENOBUFS) failed++;
        if(small.len==0) rewound++;
    }
    printf(" %u %u\n",failed,rewound);
}
int main(void)
{
    for(unsigned int n=0;n<=3;n++)
        for(unsigned int mask=0;mask<64;mask++)
            for(unsigned int p=0;p<6;p++)
                fixture(n,mask,p);
    return ferror(stdout)?1:0;
}
