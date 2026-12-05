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
#define ETH_ALEN 6
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define EINVAL 22
#define WMI_VDEV_CREATE_CMDID 0x5001
#define WMI_VDEV_DELETE_CMDID 0x5002
#define WMI_VDEV_START_REQUEST_CMDID 0x5003
#define WMI_VDEV_RESTART_REQUEST_CMDID 0x5004
#define WMI_VDEV_UP_CMDID 0x5005
#define WMI_VDEV_STOP_CMDID 0x5006
#define WMI_VDEV_DOWN_CMDID 0x5007
#define WMI_VDEV_SET_PARAM_CMDID 0x5008
#define NL80211_BAND_2GHZ 0
#define NL80211_BAND_5GHZ 1
#define NUM_NL80211_BANDS 6
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) (((~0u)<<(l)) & ((~0u)>>(31-(h))))
#define cpu_to_le32 htole32
#define le32_encode_bits(v,mask) htole32(((u32)(v)<<__builtin_ctz(mask))&(mask))
#define ether_addr_copy(d,s) memcpy(d,s,6)
#define WARN_ON(v) (v)
#define ath12k_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)
static bool is_valid_ether_addr(const u8 *a) { return !(a[0]&1) && memcmp(a,(u8[6]){0},6); }
#include "definitions.inc"
struct ath12k_wmi_pdev { void *wmi_ab; };
struct ath12k { struct ath12k_wmi_pdev *wmi; };
struct sk_buff { size_t len; u8 data[]; };
struct wmi_tlv { __le32 header; u8 value[]; };
static struct sk_buff *ath12k_wmi_alloc_skb(void *ab, int len) {
    struct sk_buff *skb = calloc(1,sizeof(*skb)+(size_t)len);
    if (skb) skb->len = (size_t)len;
    return skb;
}
static u32 ath12k_wmi_tlv_hdr(u32 tag,u32 len) { return htole32((tag<<16)|len); }
static u32 ath12k_wmi_tlv_cmd_hdr(u32 tag,u32 len) { return ath12k_wmi_tlv_hdr(tag,len-4); }
static void dev_kfree_skb(struct sk_buff *skb) { free(skb); }
static int ath12k_wmi_cmd_send(struct ath12k_wmi_pdev *wmi,struct sk_buff *skb,u32 id) {
    u32 header = htole32(id);
    if (fwrite(&header,4,1,stdout)!=1 || fwrite(skb->data,1,skb->len,stdout)!=skb->len) return -1;
    free(skb);
    return 0;
}
#include "helpers.inc"
int main(void) {
    struct ath12k_wmi_pdev wmi = {0};
    struct ath12k ar = {.wmi=&wmi};
    u8 mac[6] = {2,3,4,5,6,7}, mld[6] = {2,8,9,10,11,12}, ssid[32];
    for (u32 j=0;j<32;j++) ssid[j]=(u8)j;
    for (u32 i=0;i<528;i++) {
        u8 vdev=(u8)(i%64);
        struct ath12k_wmi_vdev_create_arg create={.if_id=vdev,.type=1+i%4,.subtype=i%7,.pdev_id=1+i%3,.if_stats_id=i%2?(u8)(i%48):255,.mbssid_flags=1u<<(i%5),.mbssid_tx_vdev_id=100+i};
        create.chains[0].tx=(u8)(i%4); create.chains[0].rx=(u8)(i%8);
        create.chains[1].tx=(u8)(i%8); create.chains[1].rx=(u8)(i%4);
        if(i&2) memcpy(create.mld_addr,mld,6);
        struct wmi_vdev_start_req_arg start={.vdev_id=vdev,.freq=i&1?6115:6095,.band_center_freq1=6105,.mode=i%33,.passive=!!(i&1),.allow_ibss=!!(i&2),.allow_ht=!!(i&4),.allow_vht=!!(i&8),.ht40plus=!!(i&16),.chan_radar=!!(i&32),.freq2_radar=!!(i&64),.allow_he=!!(i&128),.max_power=i%64,.max_reg_power=i%32,.max_antenna_gain=i%16,.bcn_intval=100+i,.dtim_period=1+i%3,.ssid=ssid,.ssid_len=i%33,.bcn_tx_rate=i%12,.hidden_ssid=!!(i&1),.pmf_enabled=!!(i&2),.he_ops=i*7,.cac_duration_ms=i*100,.regdomain=i%17,.pref_rx_streams=i%4,.pref_tx_streams=i%8,.mbssid_flags=create.mbssid_flags,.mbssid_tx_vdev_id=create.mbssid_tx_vdev_id,.punct_bitmap=i*123};
        if (i&2) {
            start.ml.enabled=true; start.ml.assoc_link=!!(i&4); start.ml.mcast_link=!!(i&8); start.ml.link_add=!!(i&16); start.ml.num_partner_links=(u8)(i%5);
            for (u32 j=0;j<start.ml.num_partner_links;j++) { start.ml.partner_info[j].vdev_id=vdev; start.ml.partner_info[j].hw_link_id=j; memcpy(start.ml.partner_info[j].addr,mld,6); }
        }
        struct ath12k_wmi_vdev_up_params up={.vdev_id=vdev,.aid=i%2008,.bssid=mac,.tx_bssid=i&4?mld:NULL,.nontx_profile_idx=i%4,.nontx_profile_cnt=4};
        if(ath12k_wmi_vdev_create(&ar,mac,&create)||ath12k_wmi_vdev_start(&ar,&start,false)||ath12k_wmi_vdev_up(&ar,&up)||ath12k_wmi_vdev_start(&ar,&start,true)||ath12k_wmi_vdev_down(&ar,vdev)||ath12k_wmi_vdev_stop(&ar,vdev)||ath12k_wmi_vdev_delete(&ar,vdev)) return 1;
        const u32 formats[] = {ATH12K_HW_TXRX_RAW, ATH12K_HW_TXRX_NATIVE_WIFI, ATH12K_HW_TXRX_ETHERNET};
        if (ath12k_wmi_vdev_set_param_cmd(&ar, vdev, WMI_VDEV_PARAM_TX_ENCAP_TYPE, formats[i%3]) ||
            ath12k_wmi_vdev_set_param_cmd(&ar, vdev, WMI_VDEV_PARAM_RX_DECAP_TYPE, formats[(i/3)%3]) ||
            ath12k_wmi_vdev_set_param_cmd(&ar, vdev, WMI_VDEV_PARAM_NSS, 1+i%8) ||
            ath12k_wmi_vdev_set_param_cmd(&ar, vdev, WMI_VDEV_PARAM_RTS_THRESHOLD, i%2 ? UINT32_MAX : i*5)) return 1;
    }
    return fflush(stdout)==EOF;
}
