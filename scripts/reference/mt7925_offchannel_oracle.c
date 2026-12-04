// SPDX-License-Identifier: GPL-2.0-only
// Compile the original pinned immediate/scheduled scan and single-link ROC functions.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define __packed __attribute__((packed))
#define IEEE80211_MAX_SSID_LEN 32
#define ETH_ALEN 6
#define BIT(n) (1U << (n))
#define ALIGN(n,a) (((n)+(a)-1)&~((a)-1))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define cpu_to_le16(x) ((uint16_t)(x))
#define cpu_to_le32(x) ((uint32_t)(x))
#define MCU_UNI_CMD(x) (x)
#define SCAN_REQ 0x16
#define ROC 0x27
#define UNI_ROC_ACQUIRE 0
#define UNI_ROC_ABORT 1
#define CMD_CBW_20MHZ 0
#define NL80211_SCAN_FLAG_RANDOM_ADDR 1
#define MT76_HW_SCANNING 0
#define MT76_HW_SCHED_SCANNING 1

#include "definitions.inc"

enum nl80211_band { NL80211_BAND_2GHZ=0, NL80211_BAND_5GHZ=1, NL80211_BAND_60GHZ=2, NL80211_BAND_6GHZ=3 };
enum mt7925_roc_req { JOIN, LISTEN, TRANSMIT, START_BSS, CAC };
struct ieee80211_channel { enum nl80211_band band; u8 hw_value; int center_freq; };
struct cfg80211_ssid { u8 ssid[32]; size_t ssid_len; };
struct cfg80211_scan_request {
    struct ieee80211_channel **channels;
    struct cfg80211_ssid ssids[10];
    int n_ssids;
    unsigned int n_channels, n_6ghz_params, flags;
    u8 bssid[6], mac_addr[6], mac_addr_mask[6];
};
struct cfg80211_match_set { struct cfg80211_ssid ssid; int32_t rssi_thold; };
struct cfg80211_sched_scan_plan { unsigned int interval, iterations; };
struct cfg80211_sched_scan_request {
    struct ieee80211_channel **channels;
    struct cfg80211_ssid ssids[10];
    struct cfg80211_match_set match_sets[16];
    struct cfg80211_sched_scan_plan scan_plans[10];
    unsigned int n_channels, n_ssids, n_match_sets, n_scan_plans, flags;
};
struct ieee80211_scan_ies { const u8 *ies[4]; u32 len[4]; };
struct ieee80211_scan_request { struct cfg80211_scan_request req; struct ieee80211_scan_ies ies; };
struct cfg80211_scan_info { bool aborted; };
struct mt76_vif_link { u8 scan_seq_num, band_idx, idx; };
struct ieee80211_vif { struct mt76_vif_link drv_priv[1]; };
struct mt76_dev { struct { u8 bssid_num, bssid[10][6], channel[10]; } rnr; };
struct mt76_phy { struct mt76_dev *dev; unsigned long state; void *hw; };
struct mt792x_dev { struct mt76_dev mt76; };
struct mt792x_phy { struct mt792x_dev *dev; };
struct mt792x_bss_conf { struct mt76_vif_link mt76; };
struct sk_buff { size_t capacity, length; u8 data[]; };
struct tlv { __le16 tag, len; };

static bool is_mt7928(struct mt76_dev *dev) { return false; }
static bool test_bit(unsigned int bit, unsigned long *state) { return (*state & BIT(bit)) != 0; }
static void set_bit(unsigned int bit, unsigned long *state) { *state |= BIT(bit); }
static void clear_bit(unsigned int bit, unsigned long *state) { *state &= ~BIT(bit); }
static bool test_and_clear_bit(unsigned int bit, unsigned long *state)
{
    bool set = test_bit(bit,state);
    clear_bit(bit,state);
    return set;
}
static void ieee80211_scan_completed(void *hw, const struct cfg80211_scan_info *info)
{
    if (!info->aborted) abort();
}
static struct sk_buff *mt76_mcu_msg_alloc(struct mt76_dev *dev, const void *unused, size_t len)
{
    // MT7925 PCI headroom is a 64-byte legacy MCU header.
    // Linux SKB_HEAD_ALIGN rounds that extent to a cache line before
    // kmalloc rounding. Model this lower bound, rather than assuming an
    // exact-size allocation. The pinned scheduled function undercounts
    // its IE body; this permits the small parity fixture without hiding
    // larger overruns or changing the extracted encoder.
    size_t capacity=ALIGN(len+64,64)-64;
    struct sk_buff *skb = calloc(1,sizeof(*skb)+capacity);
    if (skb) skb->capacity=capacity;
    return skb;
}
static void *skb_put(struct sk_buff *skb, size_t bytes)
{
    size_t off=skb->length;
    if (bytes>skb->capacity-off) abort();
    skb->length+=bytes;
    return skb->data+off;
}
static struct tlv *mt76_connac_mcu_add_tlv(struct sk_buff *skb, __le16 tag, size_t len)
{
    struct tlv *tlv=skb_put(skb,len);
    tlv->tag=tag;
    tlv->len=cpu_to_le16(len);
    return tlv;
}
static void ether_addr_copy(u8 *dst, const u8 *src) { memcpy(dst,src,6); }
static void get_random_mask_addr(u8 *dst,const u8 *src,const u8 *mask)
{
    // Tests provide a fully masked final address, independent of entropy.
    for (size_t i=0;i<6;i++) if (mask[i]!=0xff) abort();
    memcpy(dst,src,6);
}
static void mt76_connac_mcu_build_rnr_scan_param(struct mt76_dev *dev,struct cfg80211_scan_request *req)
{
    // Native input is the already selected RNR target list.
    if (req->n_6ghz_params!=dev->rnr.bssid_num) abort();
}
static int mt76_mcu_send_msg(struct mt76_dev *dev,int cmd,const void *data,size_t len,bool wait)
{
    if ((cmd!=SCAN_REQ && cmd!=ROC) || !wait) abort();
    const u8 *bytes=data;
    for (size_t i=0;i<len;i++) if (printf("%02x",bytes[i])<0) return -EIO;
    return puts("")<0 ? -EIO : 0;
}
static int mt76_mcu_skb_send_msg(struct mt76_dev *dev,struct sk_buff *skb,int cmd,bool wait)
{
    int ret=mt76_mcu_send_msg(dev,cmd,skb->data,skb->length,wait);
    free(skb);
    return ret;
}
static int ieee80211_frequency_to_channel(int freq)
{
    if (freq==2412) return 1;
    if (freq==5180) return 36;
    if (freq==5955) return 1;
    abort();
}
#include "helpers.inc"

int main(void)
{
    struct mt792x_dev dev={0};
    struct mt76_phy phy={.dev=&dev.mt76};
    struct mt792x_phy roc_phy={.dev=&dev};
    struct ieee80211_channel channels[]={{NL80211_BAND_2GHZ,1,2412},{NL80211_BAND_5GHZ,36,5180},{NL80211_BAND_6GHZ,1,5955}};
    struct ieee80211_channel *selected[]={&channels[0],&channels[1],&channels[2]};
    const u8 mac[]={2,1,2,3,4,5}, bssid[]={2,3,4,5,6,7}, ie[]={1,1,0x82};
    _Static_assert(sizeof(struct roc_acquire_tlv)==24,"ROC size");
    for (unsigned int band=0;band<3;band++) {
        for (unsigned int mode=0;mode<3;mode++) {
            for (unsigned int random=0;random<2;random++) {
                struct ieee80211_vif vif={.drv_priv={{.scan_seq_num=126,.band_idx=1,.idx=2}}};
                struct ieee80211_scan_request req={0};
                req.req.channels=&selected[band];
                req.req.n_channels=1;
                req.req.n_ssids=mode==2?2:mode;
                if (mode==2) {
                    req.req.ssids[1].ssid_len=4;
                    memcpy(req.req.ssids[1].ssid,"test",4);
                }
                memset(req.req.bssid,0xff,6);
                if (band==2 && mode==2) {
                    req.req.n_6ghz_params=1;
                    dev.mt76.rnr.bssid_num=1;
                    dev.mt76.rnr.channel[0]=1;
                    memcpy(dev.mt76.rnr.bssid[0],bssid,6);
                }
                if (random) {
                    req.req.flags=NL80211_SCAN_FLAG_RANDOM_ADDR;
                    memcpy(req.req.mac_addr,mac,6);
                    memset(req.req.mac_addr_mask,0xff,6);
                }
                if (mode) {
                    req.ies.ies[channels[band].band]=ie;
                    req.ies.len[channels[band].band]=sizeof(ie);
                }
                if (mt7925_mcu_hw_scan(&phy,&vif,&req)) return EXIT_FAILURE;
                if (mt7925_mcu_cancel_hw_scan(&phy,&vif)) return EXIT_FAILURE;
            }
        }
        struct mt792x_bss_conf bss={.mt76={.idx=2}};
        for (unsigned int type=0;type<=4;type++) {
            if (mt7925_mcu_set_roc(&roc_phy,&bss,&channels[band],500,(enum mt7925_roc_req)type,255)) return EXIT_FAILURE;
            if (mt7925_mcu_abort_roc(&roc_phy,&bss,255)) return EXIT_FAILURE;
        }
    }
    _Static_assert(sizeof(struct scan_sched_req)==28,"scheduled interval size");
    _Static_assert(sizeof(struct scan_sched_ssid_match_sets)==648,"scheduled match size");
    _Static_assert(sizeof(struct scan_sched_enable)==8,"scheduled toggle size");
    for (unsigned int band=0;band<3;band++) {
        for (unsigned int mode=0;mode<3;mode++) {
            for (unsigned int random=0;random<2;random++) {
                struct ieee80211_vif vif={.drv_priv={{.scan_seq_num=126,.band_idx=1,.idx=2}}};
                struct cfg80211_sched_scan_request req={0};
                struct ieee80211_scan_ies ies={0};
                req.channels=&selected[band];
                req.n_channels=1;
                req.n_ssids=mode==2?2:mode;
                if (mode==2) {
                    req.ssids[1].ssid_len=4;
                    memcpy(req.ssids[1].ssid,"test",4);
                }
                req.n_scan_plans=mode==2?10:1;
                for (unsigned int i=0;i<req.n_scan_plans;i++)
                    req.scan_plans[i].interval=i==9?65535:10+30*i;
                req.n_match_sets=mode==2?16:mode;
                for (unsigned int i=0;i<req.n_match_sets;i++) {
                    req.match_sets[i].rssi_thold=i==15?INT32_MIN:-75-(int32_t)i;
                    if (i%2==0) {
                        req.match_sets[i].ssid.ssid_len=4;
                        memcpy(req.match_sets[i].ssid.ssid,"test",4);
                    }
                }
                req.flags=random?NL80211_SCAN_FLAG_RANDOM_ADDR:0;
                if (mode) {
                    ies.ies[channels[band].band]=ie;
                    ies.len[channels[band].band]=sizeof(ie);
                }
                if (mt7925_mcu_sched_scan_req(&phy,&vif,&req,&ies)) return EXIT_FAILURE;
                if (mt7925_mcu_sched_scan_enable(&phy,&vif,true)) return EXIT_FAILURE;
                if (!test_bit(MT76_HW_SCHED_SCANNING,&phy.state)) return EXIT_FAILURE;
                if (mt7925_mcu_sched_scan_enable(&phy,&vif,false)) return EXIT_FAILURE;
                if (test_bit(MT76_HW_SCHED_SCANNING,&phy.state)) return EXIT_FAILURE;
            }
        }
    }
    return fflush(stdout)==EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
