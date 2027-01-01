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
typedef uint32_t __le32;
#define __packed __attribute__((packed))
#define __counted_by(x)
#define ETH_ALEN 6
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define EINVAL 22
#define WMI_START_SCAN_CMDID 0x3001
#define WMI_STOP_SCAN_CMDID 0x3002
#define ATH12K_11D_PREPARING 1
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) (((~0u)<<(l)) & ((~0u)>>(31-(h))))
#define roundup(v,a) (((v)+(a)-1)&~((a)-1))
#define cpu_to_le32 htole32
#define le32_encode_bits(v,mask) htole32(((u32)(v)<<__builtin_ctz(mask))&(mask))
#define ether_addr_copy(dst,src) memcpy(dst,src,6)
#define ath12k_warn(...) ((void)0)
struct cfg80211_ssid { u8 ssid[32]; u8 ssid_len; };
#include "definitions.inc"
struct sk_buff { size_t len; u8 data[]; };
struct ath12k_wmi_base { u32 max_msg_len[1]; };
struct ath12k_wmi_pdev { struct ath12k_wmi_base *wmi_ab; };
struct ath12k { struct ath12k_wmi_pdev *wmi; void *ab; unsigned pdev_idx; int state_11d; };
struct wmi_tlv { __le32 header; u8 value[]; };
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
    struct ath12k_wmi_base base={.max_msg_len={2048}};
    struct ath12k_wmi_pdev wmi={.wmi_ab=&base};
    struct ath12k ar={.wmi=&wmi};
    const u32 channels[]={2412,2437,2462,5180,5200,5955,5975,6115};
    const char *ssids[]={"","wireless-redox","12345678901234567890123456789012"};
    const u8 bssids[][6]={{255,255,255,255,255,255},{2,1,2,3,4,5}};
    u8 ies[512];
    for(unsigned i=0;i<512;i++)ies[i]=(u8)i;
    for(u32 i=0;i<8192;i++){
        struct ath12k_wmi_scan_req_arg *arg=calloc(1,sizeof(*arg)+sizeof(channels));
        if(!arg)return 1;
        arg->scan_id=0xa000|(i&0xfff);
        arg->scan_req_id=0xa000|(i>>12);
        arg->vdev_id=i%32;
        arg->dwell_time_active=50+i%100;
        arg->dwell_time_passive=150+i%200;
        arg->dwell_time_active_6g=70;
        arg->dwell_time_passive_6g=70;
        arg->min_rest_time=50;
        arg->max_rest_time=500;
        arg->max_scan_time=20000;
        arg->probe_delay=5;
        arg->notify_scan_events=0x7ff;
        arg->scan_f_chan_stat_evnt=1;
        arg->scan_f_passive=i&1;
        arg->adaptive_dwell_time_mode=i%5;
        arg->n_probes=i%4;
        arg->num_chan=1+i%8;
        memcpy(arg->chan_list,channels,arg->num_chan*4);
        arg->num_ssids=i%4;
        for(u32 j=0;j<arg->num_ssids;j++){
            arg->ssid[j].ssid_len=(u8)strlen(ssids[j]);
            memcpy(arg->ssid[j].ssid,ssids[j],arg->ssid[j].ssid_len);
        }
        arg->num_bssid=1+i%2;
        for(u32 j=0;j<arg->num_bssid;j++)memcpy(arg->bssid_list[j].addr,bssids[j],6);
        arg->extraie.len=i%513;
        arg->extraie.ptr=ies;
        arg->num_hint_s_ssid=i%2;
        arg->hint_s_ssid[0].freq_flags=5955;
        arg->hint_s_ssid[0].short_ssid=i*123456789u;
        struct ath12k_wmi_scan_cancel_arg cancel={
            .req_type=WLAN_SCAN_CANCEL_SINGLE,.vdev_id=arg->vdev_id,
            .requester=arg->scan_req_id,.scan_id=arg->scan_id,.pdev_id=7,
        };
        int ret=ath12k_wmi_send_scan_start_cmd(&ar,arg);
        free(arg);
        if(ret||ath12k_wmi_send_scan_stop_cmd(&ar,&cancel))return 1;
    }
    return fflush(stdout)==EOF;
}
