// SPDX-License-Identifier: GPL-2.0-only
// Compile original hash-checked HIF, power, EDCA and RX filter commands.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __le32;
typedef uint16_t __le16;
typedef uint32_t __be32;
#define __packed __attribute__((packed))
#define cpu_to_le16(x) ((uint16_t)(x))
#define cpu_to_le32(x) ((uint32_t)(x))
#define MCU_UNI_CMD(x) MCU_UNI_CMD_##x
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define IEEE80211_BSS_ARP_ADDR_LIST_LEN 4
#define NL80211_IFTYPE_STATION 2
#define BIT(n) (1U << (n))
#define IEEE80211_NUM_ACS 4
enum { FIF_FCSFAIL=BIT(2), FIF_CONTROL=BIT(5), FIF_OTHER_BSS=BIT(6) };
enum { IEEE80211_AC_VO, IEEE80211_AC_VI, IEEE80211_AC_BE, IEEE80211_AC_BK };

#include "definitions.inc"

struct mt76_dev { u8 interface; };
struct mt76_phy { u8 band_idx; };
struct mt792x_phy { struct mt76_phy *mt76; struct mt792x_dev *dev; u32 rxfilter; };
struct mt792x_dev { struct mt76_dev mt76; struct mt792x_phy phy; };
struct ieee80211_tx_queue_params { u8 aifs; u16 cw_min, cw_max, txop; };
struct mt792x_bss_conf { struct { u8 idx; } mt76; struct ieee80211_tx_queue_params queue_params[4]; };
struct mt792x_vif { struct mt792x_bss_conf *link; };
struct ieee80211_hw { struct mt792x_dev *dev; };
struct ieee80211_vif {
    struct mt792x_vif drv_priv[1];
    int type;
    struct {
        bool ps;
        int arp_addr_cnt;
        __be32 arp_addr_list[IEEE80211_BSS_ARP_ADDR_LIST_LEN];
    } cfg;
};
struct ieee80211_bss_conf {
    struct mt792x_bss_conf mconf;
    struct ieee80211_vif *vif;
    u16 beacon_int;
    u8 dtim_period;
};
static struct mt792x_bss_conf *mt792x_link_conf_to_mconf(struct ieee80211_bss_conf *conf)
{
    return &conf->mconf;
}
static struct mt792x_bss_conf *mt792x_vif_to_link(struct mt792x_vif *vif, unsigned int link)
{
    if (link != 0) abort();
    return vif->link;
}
static struct mt792x_dev *mt792x_hw_dev(struct ieee80211_hw *hw) { return hw->dev; }
static struct mt792x_phy *mt792x_hw_phy(struct ieee80211_hw *hw) { return &hw->dev->phy; }
static void mt792x_mutex_acquire(struct mt792x_dev *dev) {}
static void mt792x_mutex_release(struct mt792x_dev *dev) {}
static int fls(unsigned int value) { return value ? 32 - __builtin_clz(value) : 0; }
static bool mt76_is_mmio(struct mt76_dev *dev) { return dev->interface == 2; }
static bool mt76_is_usb(struct mt76_dev *dev) { return dev->interface == 1; }
static bool mt76_is_sdio(struct mt76_dev *dev) { return dev->interface == 0; }

struct sk_buff { size_t capacity, length; u8 data[]; };
static struct sk_buff *mt76_mcu_msg_alloc(struct mt76_dev *dev, const void *data, size_t len)
{
    struct sk_buff *skb=calloc(1,sizeof(*skb)+len);
    if (skb) skb->capacity=len;
    return skb;
}
static void *skb_put(struct sk_buff *skb,size_t len)
{
    if (len>skb->capacity-skb->length) abort();
    void *result=skb->data+skb->length;
    skb->length+=len;
    return result;
}
static void skb_put_data(struct sk_buff *skb,const void *data,size_t len)
{
    memcpy(skb_put(skb,len),data,len);
}
static void skb_put_zero(struct sk_buff *skb,size_t len)
{
    memset(skb_put(skb,len),0,len);
}
struct tlv { __le16 tag, len; };
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *skb, u16 tag, size_t len)
{
    struct tlv *record=skb_put(skb,len);
    record->tag=cpu_to_le16(tag);
    record->len=cpu_to_le16(len);
    return record;
}
static int mt76_mcu_send_msg(struct mt76_dev *dev, int cmd, const void *buf,
                            size_t len, bool wait)
{
    if (cmd==MCU_UNI_CMD_HIF_CTRL && (wait || len!=16 || ((const u8*)buf)[0]!=dev->interface))
        return -EINVAL;
    if (cmd==MCU_UNI_CMD_CHIP_CONFIG && (wait || len!=336)) return -EINVAL;
    if ((cmd==MCU_UNI_CMD_OFFLOAD || cmd==MCU_UNI_CMD_BSS_INFO_UPDATE) && !wait) return -EINVAL;
    if (cmd==MCU_UNI_CMD_EDCA_UPDATE && (!wait || len!=52)) return -EINVAL;
    if (cmd==MCU_UNI_CMD_BAND_CONFIG && (!wait || len!=72)) return -EINVAL;
    if (len>UINT16_MAX) return -EINVAL;
    u8 header[4]={(u8)cmd,(u8)wait,(u8)len,(u8)(len>>8)};
    return fwrite(header,sizeof(header),1,stdout)==1 && fwrite(buf,len,1,stdout)==1 ? 0 : -EIO;
}
static int mt76_mcu_skb_send_msg(struct mt76_dev *dev,struct sk_buff *skb,int cmd,bool wait)
{
    int ret=skb->length==skb->capacity ? mt76_mcu_send_msg(dev,cmd,skb->data,skb->length,wait) : -EINVAL;
    free(skb);
    return ret;
}
#include "helpers.inc"

int main(void)
{
    struct mt792x_dev dev={.mt76={.interface=2}};
    for (u8 interface=0; interface<3; ++interface) {
        dev.mt76.interface=interface;
        for (u8 suspend=0; suspend<2; ++suspend) {
            if (mt76_connac_mcu_set_hif_suspend(&dev.mt76, suspend, false))
                return EXIT_FAILURE;
        }
    }
    for (u8 enabled=0;enabled<2;++enabled) {
        if (mt7925_mcu_set_deep_sleep(&dev,enabled)) return EXIT_FAILURE;
    }
    const u16 intervals[]={1,100,65535};
    const u8 dtim[]={1,2,255};
    const u8 addresses[4][4]={{192,168,1,1},{10,0,0,42},{172,16,2,3},{192,0,2,1}};
    for (u8 bss=0;bss<4;++bss) {
        struct ieee80211_vif vif={.type=NL80211_IFTYPE_STATION};
        struct ieee80211_bss_conf conf={.mconf={.mt76={.idx=bss}},.vif=&vif};
        for (u8 enabled=0;enabled<2;++enabled) {
            vif.cfg.ps=enabled;
            if (mt7925_mcu_uni_bss_ps(&dev,&conf)) return EXIT_FAILURE;
        }
        for (size_t i=0;i<sizeof(intervals)/sizeof(intervals[0]);++i) {
            conf.beacon_int=intervals[i];
            conf.dtim_period=dtim[i];
            if (mt7925_mcu_uni_bss_bcnft(&dev,&conf,true)) return EXIT_FAILURE;
            if (mt7925_mcu_set_bss_pm(&dev,&conf,true)) return EXIT_FAILURE;
        }
        if (mt7925_mcu_set_bss_pm(&dev,&conf,false)) return EXIT_FAILURE;
        memcpy(vif.cfg.arp_addr_list,addresses,sizeof(addresses));
        for (int count=0;count<=IEEE80211_BSS_ARP_ADDR_LIST_LEN;++count) {
            vif.cfg.arp_addr_cnt=count;
            if (mt7925_mcu_update_arp_filter(&dev.mt76,&conf)) return EXIT_FAILURE;
        }
    }
    for (u8 bss=0;bss<4;++bss) {
        struct ieee80211_vif vif={0};
        struct ieee80211_bss_conf conf={.mconf={.mt76={.idx=bss}},.vif=&vif};
        vif.drv_priv[0].link = &conf.mconf;
        struct ieee80211_hw hw = {0};
        for (unsigned int value=0; value<=UINT16_MAX; ++value) {
            struct ieee80211_tx_queue_params queues[4] = {
                [IEEE80211_AC_VO] = {.aifs=2,.cw_min=3,.cw_max=7,.txop=47},
                [IEEE80211_AC_VI] = {.aifs=3,.cw_min=7,.cw_max=15,.txop=94},
                [IEEE80211_AC_BE] = {.aifs=(u8)value,.cw_min=(u16)value,.cw_max=UINT16_MAX,.txop=(u16)value},
                [IEEE80211_AC_BK] = {.aifs=7,.cw_min=1,.cw_max=(u16)value,.txop=(u16)(UINT16_MAX-value)},
            };
            for (u16 queue=0; queue<4; ++queue) {
                if (mt7925_conf_tx(&hw,&vif,0,queue,&queues[queue])) return EXIT_FAILURE;
            }
            if (mt7925_mcu_set_tx(&dev,&conf)) return EXIT_FAILURE;
        }
    }
    struct mt76_phy phy={.band_idx=0};
    dev.phy.mt76=&phy;
    dev.phy.dev=&dev;
    struct ieee80211_hw hw={.dev=&dev};
    for (unsigned int flags=0;flags<8;++flags) {
        unsigned int total=(flags&1 ? FIF_FCSFAIL : 0) | (flags&2 ? FIF_CONTROL : 0) | (flags&4 ? FIF_OTHER_BSS : 0);
        unsigned int original=total;
        mt7925_configure_filter(&hw,total,&total,0);
        if (total!=original) return EXIT_FAILURE;
    }
    if (mt7925_mcu_set_rxfilter(&dev,0,MT7925_FIF_BIT_CLR,MT_WF_RFCR_DROP_OTHER_BEACON)) return EXIT_FAILURE;
    if (mt7925_mcu_set_rxfilter(&dev,0,MT7925_FIF_BIT_SET,MT_WF_RFCR_DROP_OTHER_BEACON)) return EXIT_FAILURE;
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
