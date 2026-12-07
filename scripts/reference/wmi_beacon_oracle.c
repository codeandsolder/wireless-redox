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
typedef u32 __le32;
#define __packed __attribute__((packed))
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define EINVAL 22
#define BIT(n) (1u << (n))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define roundup(v,a) (((v)+(a)-1)&~((a)-1))
#define cpu_to_le32 htole32
#define ath12k_warn(...) ((void)0)
static u32 u32_encode_bits(u32 value,u32 mask){return (value<<__builtin_ctz(mask))&mask;}
static void u32p_replace_bits(u32 *word,u32 value,u32 mask){*word=(*word&~mask)|u32_encode_bits(value,mask);}
#include "definitions.inc"
_Static_assert(WMI_TAG_OFFLOAD_BCN_TX_STATUS_EVENT==222,"status TLV tag");
_Static_assert(WMI_OFFLOAD_BCN_TX_STATUS_EVENTID==0x7004,"status event ID");
struct ieee80211_mutable_offsets { size_t tim_offset, mbssid_off, cntdwn_counter_offs[2]; };
struct ieee80211_bss_conf { bool csa_active; };
struct ath12k_vif { void *vif; };
struct ath12k_base { int unused; };
struct ath12k_wmi_pdev { void *wmi_ab; };
struct ath12k { struct ath12k_wmi_pdev *wmi; struct ath12k_base *ab; };
struct ath12k_link_vif {
    struct ath12k *ar;
    struct ath12k_vif *ahvif;
    u32 vdev_id,link_id;
    bool beacon_prot;
    u8 current_cntdown_counter;
    struct ieee80211_bss_conf *conf;
};
struct sk_buff { size_t len; u8 data[]; };
struct wmi_tlv { __le32 header; u8 value[]; };
static struct ieee80211_bss_conf *ath12k_mac_get_link_bss_conf(struct ath12k_link_vif *vif){return vif->conf;}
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
    struct ath12k_base ab={0};
    struct ath12k ar={.wmi=&wmi,.ab=&ab};
    struct ath12k_vif vif={0};
    struct ieee80211_bss_conf conf={0};
    struct ath12k_link_vif link={.ar=&ar,.ahvif=&vif,.conf=&conf};
    const u8 addr[]={2,1,2,3,4,5};
    for(u32 sample=0;sample<8192;sample++){
        size_t ssid=sample%33, bitmap=1+(sample*7)%128, vendor=4+(sample*13)%240;
        bool ext=sample&1, mbssid=sample&2, protect=sample&4;
        size_t head=38+ssid,tim=5+bitmap,tail=(ext?13:0)+(mbssid?5:0)+2+vendor;
        struct sk_buff *bcn=ath12k_wmi_alloc_skb(NULL,head+tim+tail);
        if(!bcn)return 1;
        u8 *frame=bcn->data;
        frame[0]=0x80;
        memset(frame+4,255,6);
        memcpy(frame+10,addr,6);
        memcpy(frame+16,addr,6);
        frame[32]=(u8)(1+(sample%255));
        frame[36]=0;frame[37]=(u8)ssid;
        for(size_t i=0;i<ssid;i++)frame[38+i]=(u8)('a'+(i%26));
        frame[head]=5;frame[head+1]=(u8)(3+bitmap);
        frame[head+2]=(u8)(sample%3);frame[head+3]=3;
        frame[head+4]=(u8)((sample%8)*2);
        for(size_t i=0;i<bitmap;i++)frame[head+5+i]=(u8)(sample+i);
        size_t offset=head+tim;
        if(ext){
            frame[offset]=127;frame[offset+1]=11;
            frame[offset+12]=protect?16:0;
            offset+=13;
        }
        struct ieee80211_mutable_offsets offs={.tim_offset=head};
        if(mbssid){
            offs.mbssid_off=offset;
            frame[offset]=71;frame[offset+1]=3;frame[offset+2]=2;
            offset+=5;
        }
        frame[offset]=221;frame[offset+1]=(u8)vendor;
        for(size_t i=0;i<vendor;i++)frame[offset+2+i]=(u8)(sample+i);
        link.vdev_id=sample%17;
        link.beacon_prot=ext&&protect;
        int ret=ath12k_wmi_bcn_tmpl(&link,&offs,bcn,NULL);
        free(bcn);
        if(ret)return 1;
    }
    return fflush(stdout)==EOF;
}
