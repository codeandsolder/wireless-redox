/* SPDX-License-Identifier: GPL-2.0-only */
/* Original mt7925 reverse translation and mt76 IV insertion on a linear skb. */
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
typedef uint16_t __le16;
typedef uint32_t __le32;
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define le32_get_bits(v,m) (((v)&(m)) >> __builtin_ctz(m))
#define le32_to_cpu(x) (x)
#define le16_to_cpu(x) (x)
#define cpu_to_le16(x) (x)
#define cpu_to_be16(x) __builtin_bswap16(x)
#define be16_to_cpu(x) __builtin_bswap16(x)
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t,m)))
#define ETH_ALEN 6
#define ETH_P_AARP 0x80f3
#define ETH_P_IPX 0x8137
#define ETH_P_802_3_MIN 0x0600
#define IEEE80211_FCTL_TODS 0x0100
#define IEEE80211_FCTL_FROMDS 0x0200
#define IEEE80211_HT_CTL_LEN 4
#define IEEE80211_QOS_CTL_LEN 2
#define RX_FLAG_IV_STRIPPED BIT(0)
struct ieee80211_hdr {
    __le16 frame_control,duration_id;
    u8 addr1[6],addr2[6],addr3[6];
    __le16 seq_ctrl;
    u8 addr4[6];
} __attribute__((packed));
struct ethhdr { u8 h_dest[6],h_source[6]; u16 h_proto; } __attribute__((packed));
struct mt76_wcid { unsigned unused; };
struct mt792x_vif { unsigned unused; };
struct mt792x_sta { struct mt76_wcid wcid; struct mt792x_vif *vif; };
struct ieee80211_vif {
    u8 addr[6];
    struct { u8 bssid[6]; } bss_conf;
    struct mt792x_vif drv_priv[1];
};
struct ieee80211_sta { u8 addr[6]; struct mt792x_sta drv_priv[1]; };
struct mt76_rx_status { struct mt76_wcid *wcid; u8 iv[6]; u32 flag; };
struct sk_buff { u8 *data; unsigned len; _Alignas(struct mt76_rx_status) u8 cb[64]; };
static const u8 bridge_tunnel_header[6]={0xaa,0xaa,3,0,0,0xf8};
static const u8 rfc1042_header[6]={0xaa,0xaa,3,0,0,0};
static void ether_addr_copy(u8 *dst,const u8 *src) { memcpy(dst,src,6); }
static bool ieee80211_has_order(u16 fc) { return (fc&0x8000)!=0; }
static bool ieee80211_is_data_qos(u16 fc) { return (fc&0x8c)==0x88; }
static bool ieee80211_has_a4(u16 fc) { return (fc&0x300)==0x300; }
static unsigned ieee80211_get_hdrlen_from_skb(struct sk_buff *skb)
{
    u16 fc=(u16)(skb->data[0]|(skb->data[1]<<8));
    return (ieee80211_has_a4(fc)?30:24) +
        (ieee80211_is_data_qos(fc)?2+(ieee80211_has_order(fc)?4:0):0);
}
static u8 *skb_push(struct sk_buff *skb,unsigned n)
{ skb->len+=n; skb->data-=n; return skb->data; }
static u8 *skb_pull(struct sk_buff *skb,unsigned n)
{ if (n>skb->len) abort(); skb->len-=n; skb->data+=n; return skb->data; }
#define __skb_push skb_push
#include "definitions.inc"
#include "helpers.inc"

int main(void)
{
    const u16 layouts[]={0x0008,0x0088,0x8088,0x8098};
    const u16 protocols[]={0x0800,0x86dd,0x80f3,0x8137,0x88a8,0x05ff,0,0x0600};
    struct ieee80211_vif vif={.addr={2,1,2,3,4,5},.bss_conf={.bssid={6,11,12,13,14,15}}};
    struct ieee80211_sta sta={.addr={4,6,7,8,9,10},.drv_priv={{.vif=vif.drv_priv}}};
    const u8 da[6]={8,21,22,23,24,25},sa[6]={10,31,32,33,34,35};
    for (unsigned id=0;id<4096;id++) {
        unsigned key=(id>>7)&3;
        bool iv=(id&BIT(9))!=0;
        unsigned pad=(id>>10)&3, body=8+pad*7;
        unsigned gap=48+(iv?16:0)+2*pad;
        u16 fc=layouts[(id>>2)&3] | ((id&3)<<8) | 0x0400 | (iv?0x4000:0);
        u16 proto=protocols[(id>>4)&7];
        u16 seq=(u16)(((id*17)&4095)<<4),qos=(u16)(id^0x7654);
        u32 ht=0x12345678U^id;
        _Alignas(u32) u8 arena[256]={0};
        struct sk_buff skb={.data=arena+64,.len=gap+14+body};
        struct mt76_rx_status *status=(struct mt76_rx_status *)skb.cb;
        status->wcid=&sta.drv_priv[0].wcid;
        status->flag=RX_FLAG_IV_STRIPPED;
        for (unsigned i=0;i<6;i++) status->iv[i]=(u8)(id+6-i);
        u32 *rxd=(u32 *)skb.data;
        rxd[1]=MT_RXD1_NORMAL_GROUP_4;
        rxd[3]=MT_RXD3_NORMAL_U2M<<16;
        rxd[8]=fc; rxd[10]=(u32)seq | ((u32)qos<<16); rxd[11]=ht;
        struct ethhdr *eth=(struct ethhdr *)(skb.data+gap);
        memcpy(eth->h_dest,da,6); memcpy(eth->h_source,sa,6); eth->h_proto=cpu_to_be16(proto);
        for (unsigned i=0;i<body;i++) skb.data[gap+14+i]=(u8)(id+i);
        if (mt7925_reverse_frag0_hdr_trans(&skb,(u16)gap)) return EXIT_FAILURE;
        if (iv) mt76_insert_ccmp_hdr(&skb,(u8)key);
        u8 len[2]={(u8)skb.len,(u8)(skb.len>>8)};
        if (fwrite(len,2,1,stdout)!=1 || fwrite(skb.data,skb.len,1,stdout)!=1) return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
