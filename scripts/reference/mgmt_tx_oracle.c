/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define WMI_MGMT_TX_SEND_CMDID 0x7008
#define ATH12K_SKB_MLO_STA 1
#define IEEE80211_TX_CTL_TX_OFFCHAN 1
#define roundup(v,a) (((v)+(a)-1)&~((a)-1))
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define cpu_to_le32 htole32
#define lower_32_bits(v) ((u32)(v))
#define upper_32_bits(v) ((u32)((u64)(v)>>32))
#define ath12k_generic_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)
#include "definitions.inc"
struct ieee80211_hdr { uint16_t frame_control; };
struct ieee80211_mgmt { uint16_t frame_control; };
struct ieee80211_vif { bool mld; };
struct ieee80211_tx_info { u32 flags; };
struct ath12k_skb_cb { u64 paddr; u32 flags; };
struct sk_buff { size_t len; struct ieee80211_tx_info info; struct ath12k_skb_cb cb; u8 data[]; };
#define IEEE80211_SKB_CB(skb) (&(skb)->info)
#define ATH12K_SKB_CB(skb) (&(skb)->cb)
struct ath12k_link_vif;
struct hw_ops { bool (*is_frame_link_agnostic)(struct ath12k_link_vif *,struct ieee80211_mgmt *); };
struct hw_params { bool single_pdev_only; const struct hw_ops *hw_ops; };
struct ath12k_base { const struct hw_params *hw_params; };
struct ath12k_wmi_pdev { void *wmi_ab; };
struct ath12k { struct ath12k_wmi_pdev *wmi; struct ath12k_base *ab; struct { bool is_roc; u32 roc_freq; } scan; };
struct ath12k_link_vif { struct ath12k *ar; struct ieee80211_vif *ahvif; u32 vdev_id; bool qualified; };
struct wmi_tlv { __le32 header; u8 value[]; };
static struct ieee80211_vif *ath12k_ahvif_to_vif(struct ieee80211_vif *vif){return vif;}
static bool ieee80211_vif_is_mld(const struct ieee80211_vif *vif){return vif->mld;}
static bool qualified(struct ath12k_link_vif *vif,struct ieee80211_mgmt *mgmt){return vif->qualified;}
static struct sk_buff *ath12k_wmi_alloc_skb(void *ab,int len) {
    struct sk_buff *skb=calloc(1,sizeof(*skb)+(size_t)len);
    if(skb) skb->len=(size_t)len;
    return skb;
}
static u32 ath12k_wmi_tlv_hdr(u32 tag,u32 len){return htole32((tag<<16)|len);}
static u32 ath12k_wmi_tlv_cmd_hdr(u32 tag,u32 len){return ath12k_wmi_tlv_hdr(tag,len-4);}
static void dev_kfree_skb(struct sk_buff *skb){free(skb);}
static int ath12k_wmi_cmd_send(struct ath12k_wmi_pdev *wmi,struct sk_buff *skb,u32 id){
    u32 header=htole32(id);
    if(fwrite(&header,4,1,stdout)!=1 || fwrite(skb->data,1,skb->len,stdout)!=skb->len)return -1;
    free(skb);
    return 0;
}
#include "helpers.inc"
int main(void){
    struct ath12k_wmi_pdev wmi={0};
    struct hw_ops ops={.is_frame_link_agnostic=qualified};
    struct hw_params hw={.hw_ops=&ops};
    struct ath12k_base ab={.hw_params=&hw};
    struct ath12k ar={.wmi=&wmi,.ab=&ab};
    struct ieee80211_vif vif={0};
    struct ath12k_link_vif link={.ar=&ar,.ahvif=&vif};
    const u8 receiver[]={2,1,2,3,4,5}, transmitter[]={2,6,7,8,9,10};
    for(u32 sample=0;sample<16384;sample++){
        size_t length=26+(sample*37)%999;
        struct sk_buff *frame=calloc(1,sizeof(*frame)+length);
        if(!frame)return 1;
        frame->len=length;
        for(size_t i=0;i<length;i++)frame->data[i]=(u8)(sample+i);
        frame->data[0]=0xd0;frame->data[1]=0;frame->data[22]&=0xf0;
        memcpy(frame->data+4,receiver,6);
        memcpy(frame->data+10,transmitter,6);
        memcpy(frame->data+16,transmitter,6);
        frame->cb.paddr=0x123456780000ull+(u64)sample*4096;
        frame->info.flags=(sample&2)?IEEE80211_TX_CTL_TX_OFFCHAN:0;
        frame->cb.flags=(sample&16)?ATH12K_SKB_MLO_STA:0;
        hw.single_pdev_only=sample&1;
        ar.scan.is_roc=(sample&4)!=0;
        ar.scan.roc_freq=2412+5*(sample%100);
        vif.mld=(sample&8)!=0;
        link.qualified=(sample&32)!=0;
        link.vdev_id=sample%64;
        int ret=ath12k_wmi_mgmt_send(&link,sample%512,frame);
        free(frame);
        if(ret)return 1;
    }
    return fflush(stdout)==EOF;
}
