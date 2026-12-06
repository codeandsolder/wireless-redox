// SPDX-License-Identifier: GPL-2.0-only
/* Extracted original HE IE and AP control handlers, with prevalidated NLA table. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
#define BIT(n) (1U << (n))
#define __packed __attribute__((packed))
#include "types.inc"
struct ieee80211_vif { struct { struct ieee80211_he_obss_pd he_obss_pd; } bss_conf; };
struct nlattr {
    u8 bytes[8];
    struct nlattr *children[NL80211_HE_OBSS_PD_ATTR_MAX+1];
};
static const int he_obss_pd_policy[1];
static int nla_parse_nested(struct nlattr **tb, int max, struct nlattr *attrs,
                            const void *policy, void *extack)
{
    (void)policy; (void)extack;
    memcpy(tb, attrs->children, (max+1)*sizeof(*tb));
    return 0;
}
static u8 nla_get_u8(const struct nlattr *attr) { return attr->bytes[0]; }
static const void *nla_data(const struct nlattr *attr) { return attr->bytes; }
#include "functions.inc"
static void print_fields(const struct ieee80211_he_obss_pd *p)
{
    printf("%u %u %u %u %u ", p->enable, p->sr_ctrl, p->non_srg_max_offset, p->min_offset, p->max_offset);
    for (unsigned i=0;i<8;i++) printf("%02x",p->bss_color_bitmap[i]);
    putchar(' ');
    for (unsigned i=0;i<8;i++) printf("%02x",p->partial_bssid_bitmap[i]);
    putchar('\n');
}
int main(void)
{
    for (unsigned ctrl=0;ctrl<256;ctrl++) for (unsigned seed=0;seed<16;seed++) {
        u8 body[20];
        body[0]=ctrl;
        for (unsigned i=1;i<20;i++) body[i]=i*17+seed*29+ctrl;
        struct ieee80211_vif vif={0};
        printf("ie %u ",ieee80211_he_spr_size(body));
        ieee80211_he_spr_ie_to_bss_conf(&vif,(const void *)body);
        print_fields(&vif.bss_conf.he_obss_pd);
    }
    for (unsigned mask=0;mask<64;mask++) for (unsigned min=1;min<=20;min++) for (unsigned max=1;max<=20;max++) {
        struct nlattr root={0}, attrs[6]={0};
        const unsigned ids[]={NL80211_HE_OBSS_PD_ATTR_MIN_OFFSET,NL80211_HE_OBSS_PD_ATTR_MAX_OFFSET,
            NL80211_HE_OBSS_PD_ATTR_NON_SRG_MAX_OFFSET,NL80211_HE_OBSS_PD_ATTR_BSS_COLOR_BITMAP,
            NL80211_HE_OBSS_PD_ATTR_PARTIAL_BSSID_BITMAP,NL80211_HE_OBSS_PD_ATTR_SR_CTRL};
        attrs[0].bytes[0]=min;
        attrs[1].bytes[0]=max;
        attrs[2].bytes[0]=(min+max-2)%20+1;
        attrs[5].bytes[0]=mask*7+min*11+max*13;
        for (unsigned i=0;i<8;i++) {
            attrs[3].bytes[i]=mask+i*17+min;
            attrs[4].bytes[i]=mask+i*29+max;
        }
        for (unsigned i=0;i<6;i++) if (mask & BIT(i)) root.children[ids[i]]=&attrs[i];
        struct ieee80211_he_obss_pd result={0};
        int err=nl80211_parse_he_obss_pd(&root,&result);
        if(err) printf("ctl %d\n",err);
        else { printf("ctl 0 "); print_fields(&result); }
    }
}
