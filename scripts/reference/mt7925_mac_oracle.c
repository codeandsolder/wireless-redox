/* SPDX-License-Identifier: GPL-2.0-only */
/* Run the original descriptor functions with minimal kernel policy stubs. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_PREP(mask,val) (((u32)(val) << __builtin_ctz(mask)) & (mask))
#define cpu_to_le32(x) (x)
#define le16_to_cpu(x) (x)
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t,m)))
#define IEEE80211_FCTL_FTYPE 0x000c
#define IEEE80211_FCTL_STYPE 0x00f0
#define IEEE80211_FTYPE_DATA 0x0008
#define IEEE80211_STYPE_QOS_DATA 0x0080
#define IEEE80211_QOS_CTL_TID_MASK 0x000f
#define IEEE80211_MIN_ACTION_SIZE(x) 26
#define IEEE80211_SEQ_TO_SN(x) ((x)>>4)
#define IEEE80211_TX_CTL_HW_80211_ENCAP BIT(0)
#define IEEE80211_TX_CTL_NO_ACK BIT(1)
#define IEEE80211_TX_CTL_USE_MINRATE BIT(2)
#define IEEE80211_TX_CTL_INJECTED BIT(3)
#define WLAN_CATEGORY_BACK 3
#define WLAN_ACTION_ADDBA_REQ 0
#define WLAN_CIPHER_SUITE_AES_CMAC 0x000fac06
#define ETH_P_802_3_MIN 0x0600
#define BSS_CHANGED_BEACON BIT(0)
#define BSS_CHANGED_BEACON_ENABLED BIT(1)
#define BSS_CHANGED_UNSOL_BCAST_PROBE_RESP BIT(2)
#define BSS_CHANGED_FILS_DISCOVERY BIT(3)
#define MT_PACKET_ID_FIRST 3
#define MT_SDIO_TXD_SIZE 64
#define MT76_CONNAC_MAX_WMM_SETS 4
#define MT792x_BASIC_RATES_TBL 14
enum mt76_txq_id { MT_TXQ_BE, MT_TXQ_PSD };
struct ieee80211_hdr { __le16 frame_control,duration; u8 addr1[6],addr2[6],addr3[6]; __le16 seq_ctrl; } __attribute__((packed));
struct ieee80211_mgmt { u8 hdr[24]; union { struct { u8 category,action_code; } action; } u; } __attribute__((packed));
struct ieee80211_bar { u8 hdr[18]; __le16 start_seq_num; } __attribute__((packed));
struct ieee80211_key_conf { u32 cipher; };
struct mt76_vif_link { u8 omac_idx,wmm_idx,band_idx,basic_rates_idx,mcast_rates_idx,beacon_rates_idx; };
struct mt792x_bss_conf { struct mt76_vif_link mt76; };
struct mt792x_vif { struct mt792x_bss_conf link; };
struct ieee80211_vif { bool mld; struct mt792x_vif drv_priv[1]; };
struct mt76_wcid { u16 idx; u8 link_id; bool amsdu,sta; struct { u32 tx_bytes,tx_packets; } stats; };
struct ieee80211_sta { bool wme; struct mt76_wcid drv_priv; };
struct ieee80211_tx_info { u32 flags; struct { struct ieee80211_vif *vif; } control; };
struct sk_buff { u8 *data; unsigned len,priority,queue; struct ieee80211_tx_info info; };
struct mt76_dev { int unused; };
#define IEEE80211_SKB_CB(s) (&(s)->info)
static bool ieee80211_is_data(u16 fc) { return (fc & 0xc)==8; }
static bool ieee80211_is_mgmt(u16 fc) { return (fc & 0xc)==0; }
static bool ieee80211_is_action(u16 fc) { return (fc & 0xfc)==0xd0; }
static bool ieee80211_is_beacon(u16 fc) { return (fc & 0xfc)==0x80; }
static bool ieee80211_is_back_req(u16 fc) { return (fc & 0xfc)==0x84; }
static bool is_multicast_ether_addr(const u8 *addr) { return addr[0]&1; }
static u16 get_unaligned_be16(const u8 *addr) { return (u16)((addr[0]<<8)|addr[1]); }
static bool ieee80211_is_robust_mgmt_frame(struct sk_buff *skb)
{ u16 fc=(u16)(skb->data[0]|(skb->data[1]<<8)); return (fc&0xfc)==0xc0 || (fc&0xfc)==0xa0 || ((fc&0xfc)==0xd0 && skb->data[24]==3); }
static unsigned ieee80211_get_hdrlen_from_skb(struct sk_buff *skb)
{
    u16 fc=(u16)(skb->data[0]|(skb->data[1]<<8));
    if (ieee80211_is_data(fc)) {
        unsigned len=(fc&0x300)==0x300?30:24;
        if (fc&0x80) len+=2+((fc&0x8000)?4:0);
        return len;
    }
    if (ieee80211_is_mgmt(fc)) return 24+((fc&0x8000)?4:0);
    return (fc&0xe0)==0xc0?10:16;
}
static bool is_mt7928(struct mt76_dev *dev) { (void)dev; return false; }
static bool mt76_is_mmio(struct mt76_dev *dev) { (void)dev; return true; }
static bool ieee80211_vif_is_mld(struct ieee80211_vif *vif) { return vif->mld; }
static struct mt792x_bss_conf *mt792x_vif_to_link(struct mt792x_vif *vif,u8 link) { (void)link; return &vif->link; }
static u8 mt76_connac_lmac_mapping(u8 ac) { return 3-ac; }
static u8 skb_get_queue_mapping(struct sk_buff *skb) { return skb->queue; }
#include "definitions.inc"
#include "helpers.inc"
int main(void)
{
    struct mt76_dev dev={0};
    for (unsigned id=0;id<65536;id++) {
        unsigned kind=id&7, ac=(id>>3)&3, tid=(id>>5)&15, policy=(id>>9)&15;
        bool group=(id>>13)&1, has_link=(id>>14)&1, special=(id>>15)&1;
        u8 data[64]={0};
        unsigned len=40, fc=0;
        bool ethernet=kind<2;
        if (ethernet) {
            data[12]=kind==0?8:0; data[13]=kind==0?0:100;
        } else {
            const u16 controls[]={0,0,0x0008,0x8388,0x0080,0x00d0,0x00c0,0x0084};
            fc=controls[kind]; data[0]=(u8)fc; data[1]=(u8)(fc>>8); data[4]=group;
            data[22]=0xcd; data[23]=0xab;
            if (kind==5) { data[24]=3; data[25]=0; }
            if (kind==7) { data[18]=0x50; data[19]=0x34; len=20; }
        }
        struct ieee80211_vif vif={.mld=!!(id&8),.drv_priv={{.link.mt76={
            .omac_idx=(id>>4)&63,.wmm_idx=(id>>6)&3,.band_idx=(id>>8)&3,
            .basic_rates_idx=14,.mcast_rates_idx=19,.beacon_rates_idx=23}}}};
        if (vif.drv_priv[0].link.mt76.band_idx==3) vif.drv_priv[0].link.mt76.band_idx=255;
        struct ieee80211_sta sta={.wme=kind==0,.drv_priv={.idx=id&4095,.amsdu=!!(policy&1),.sta=true}};
        struct ieee80211_key_conf key={.cipher=(group && (kind==5||kind==6))?WLAN_CIPHER_SUITE_AES_CMAC:0};
        struct sk_buff skb={.data=data,.len=len,.priority=tid,.queue=ac,.info={
            .flags=(ethernet?IEEE80211_TX_CTL_HW_80211_ENCAP:0) |
                ((policy&2)?IEEE80211_TX_CTL_NO_ACK:0) |
                ((policy&4)?IEEE80211_TX_CTL_USE_MINRATE:0) |
                ((policy&8)&&!ethernet?IEEE80211_TX_CTL_INJECTED:0),
            .control.vif=has_link?&vif:NULL}};
        u32 words[8]={0}, changed=special&&kind==4?BSS_CHANGED_BEACON:special&&kind==5?BSS_CHANGED_FILS_DISCOVERY:0;
        mt7925_mac_write_txwi(&dev,words,&skb,&sta.drv_priv,(policy&4)?&key:NULL,
            (id>>7)&255,special?MT_TXQ_PSD:MT_TXQ_BE,changed);
        if (fwrite(words,sizeof(words),1,stdout)!=1) return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
