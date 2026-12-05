// SPDX-License-Identifier: GPL-2.0-only
/* Userspace geometry shim for the extracted original cfg80211 RNR iterator,
 * MLD lookup callback and operating-class mapper. */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint16_t u16;
typedef int8_t s8;
typedef u16 __le16;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define offsetofend(type, member) (offsetof(type, member) + sizeof(((type *)0)->member))
#define u8_get_bits(value, mask) (((value) & (mask)) / ((mask) & -(mask)))
#define le16_get_bits(value, mask) u8_get_bits(value, mask)
#define WLAN_EID_REDUCED_NEIGHBOR_REPORT 201
#define NL80211_BSS_USE_FOR_ALL 3
#define NL80211_BSS_USE_FOR_MLD_LINK 2

struct element { u8 id, datalen, data[]; };
#define for_each_element_id(elem, tag, bytes, len) \
    for (size_t off_ = 0; off_ + 2 <= (len) && \
         ((elem) = (const struct element *)((bytes) + off_))->datalen <= (len) - off_ - 2; \
         off_ += 2 + (elem)->datalen) \
        if ((elem)->id == (tag))
enum cfg80211_rnr_iter_ret { RNR_ITER_CONTINUE, RNR_ITER_BREAK, RNR_ITER_ERROR };
enum nl80211_band { NL80211_BAND_2GHZ=2, NL80211_BAND_5GHZ=5, NL80211_BAND_6GHZ=6, NL80211_BAND_60GHZ=60 };
/* No enhanced critical update bytes are inspected by the extracted routines. */
struct ieee80211_enh_crit_upd { u8 unused; };
#include "rnr-wire.inc"
#include "rnr-functions.inc"

static unsigned band_value(u8 op_class)
{
    enum nl80211_band band;
    return ieee80211_operating_class_to_band(op_class, &band) ? (unsigned)band : 0;
}

static enum cfg80211_rnr_iter_ret transcript(void *data, u8 type,
    const struct ieee80211_neighbor_ap_info *info, const u8 *record, u8 len)
{
    (void)data;
    printf("R %u %u %u %u %u", info->tbtt_info_hdr, type, len, info->op_class, info->channel);
    for (unsigned i=0; i<len; ++i)
        printf(" %02x", record[i]);
    putchar('\n');
    return RNR_ITER_CONTINUE;
}

int main(void)
{
    for (unsigned c=0; c<256; ++c)
        printf("B %u %u\n", c, band_value((u8)c));
    u8 prefix[4], bytes[1024];
    while (fread(prefix, 1, sizeof(prefix), stdin) == sizeof(prefix)) {
        size_t len = prefix[0] | ((size_t)prefix[1] << 8);
        if (len>sizeof(bytes) || fread(bytes,1,len,stdin)!=len)
            return EXIT_FAILURE;
        printf("I %u %u %zu\n", prefix[2], prefix[3], len);
        bool valid=cfg80211_iter_rnr(bytes,len,transcript,NULL);
        printf("V %u\n",valid);
        const struct ieee80211_neighbor_ap_info *info;
        u8 changes;
        bool non_tx;
        u8 use_for=cfg80211_rnr_info_for_mld_ap(bytes,len,prefix[2],prefix[3],
                                               &info,&changes,&non_tx);
        if (use_for)
            printf("P %u %u %u %u %u\n",use_for,info->op_class,info->channel,changes,non_tx);
        else
            puts("P 0");
    }
    return ferror(stdin) ? EXIT_FAILURE : EXIT_SUCCESS;
}
