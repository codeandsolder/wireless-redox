// SPDX-License-Identifier: GPL-2.0-only
// Harness for hash-checked original Connac3 rate limits and batch construction.
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef int8_t s8;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define DIV_ROUND_UP(n,d) (((n)+(d)-1)/(d))
#define cpu_to_le16(x) ((uint16_t)(x))
#define GFP_KERNEL 0
#define BUILD_BUG_ON(x) _Static_assert(!(x), "geometry")
#define MCU_UNI_CMD(x) 0x2c

enum nl80211_band { NL80211_BAND_2GHZ=0, NL80211_BAND_5GHZ=1, NL80211_BAND_6GHZ=3 };
struct ieee80211_channel { u8 hw_value; enum nl80211_band band; };
struct ieee80211_hw { struct { int power_level; } conf; };
struct mt76_dev { u8 alpha2[2]; void *dev; };
struct mt76_phy { struct mt76_dev *dev; struct ieee80211_hw *hw; };
struct sk_buff { size_t capacity, length; u8 data[]; };
#include "definitions.inc"

static void *devm_kmalloc(void *dev, size_t size, int flags) { return malloc(size); }
static void devm_kfree(void *dev, void *p) { free(p); }
static struct sk_buff *mt76_mcu_msg_alloc(struct mt76_dev *dev, void *unused, size_t len)
{
    struct sk_buff *skb=calloc(1,sizeof(*skb)+len);
    if (skb) skb->capacity=len;
    return skb;
}
static void *skb_put(struct sk_buff *skb, size_t bytes)
{
    size_t off=skb->length;
    if (bytes>skb->capacity-off) abort();
    skb->length+=bytes;
    return skb->data+off;
}
static void skb_put_data(struct sk_buff *skb, const void *data, size_t bytes)
{
    memcpy(skb_put(skb,bytes),data,bytes);
}
static s8 mt76_connac_get_ch_power(struct mt76_phy *phy, struct ieee80211_channel *chan, s8 target)
{
    return target;
}
static s8 mt76_get_sar_power(struct mt76_phy *phy, struct ieee80211_channel *chan, s8 target)
{
    return target;
}
static void mt76_get_rate_power_limits(struct mt76_phy *phy, struct ieee80211_channel *chan,
                                      struct mt76_power_limits *limits, s8 target)
{
    s8 *bytes=(s8 *)limits;
    for (size_t i=0;i<offsetof(struct mt76_power_limits,path);++i)
        bytes[i]=(s8)((int)((i+chan->hw_value+23U*(unsigned int)chan->band)%121)-60);
}
static int mt76_mcu_skb_send_msg(struct mt76_dev *dev, struct sk_buff *skb, int cmd, bool wait)
{
    if (cmd!=0x2c || !wait || skb->length!=skb->capacity) abort();
    int result=fwrite(skb->data,skb->length,1,stdout)==1 ? 0 : -EIO;
    free(skb);
    return result;
}
#include "helpers.inc"

int main(void)
{
    struct mt76_dev dev={.alpha2={'P','L'}};
    struct ieee80211_hw hw={.conf={.power_level=20}};
    struct mt76_phy phy={.dev=&dev,.hw=&hw};
    _Static_assert(sizeof(struct mt7925_tx_power_limit_tlv)==52,"power header");
    _Static_assert(sizeof(struct mt7925_sku_tlv)==450,"SKU");
    for (unsigned int band=0;band<=3;++band) {
        if (band==2) continue;
        if (mt7925_mcu_rate_txpower_band(&phy,(enum nl80211_band)band)) return EXIT_FAILURE;
    }
    return fflush(stdout)==EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
