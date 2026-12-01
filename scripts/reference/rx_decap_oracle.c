/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile extracted ath12k and cfg80211 helpers against a minimal skb shim. */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __le16;
typedef uint16_t __be16;
#define __aligned(x) __attribute__((aligned(x)))
#ifndef __attribute_const__
#define __attribute_const__
#endif
#define cpu_to_le16(x) (x)
#define __cpu_to_le16(x) (x)
#define likely(x) (x)
#define unlikely(x) (x)
#define IEEE80211_FCTL_TODS 0x0100
#define IEEE80211_FCTL_FROMDS 0x0200
#define IEEE80211_FCTL_ORDER 0x8000
#define IEEE80211_STYPE_QOS_DATA 0x0080
#define IEEE80211_QOS_CTL_LEN 2
#define IEEE80211_HT_CTL_LEN 4
#define IEEE80211_QOS_CTL_MESH_CONTROL_PRESENT 0x0100
#define IEEE80211_CCMP_MIC_LEN 8
#define IEEE80211_CCMP_256_MIC_LEN 16
#define IEEE80211_GCMP_MIC_LEN 16
#define IEEE80211_TKIP_IV_LEN 8
#define IEEE80211_CCMP_HDR_LEN 8
#define IEEE80211_CCMP_256_HDR_LEN 8
#define IEEE80211_GCMP_HDR_LEN 8
#define IEEE80211_TKIP_ICV_LEN 4
#define DP_MAX_NWIFI_HDR_LEN 36
#define FCS_LEN 4
#define ETH_ALEN 6
#define ETH_P_AARP 0x80f3
#define ETH_P_IPX 0x8137
#define RX_FLAG_IV_STRIPPED 1
#define RX_FLAG_MIC_STRIPPED 2
#define RX_FLAG_ICV_STRIPPED 4
#define RX_FLAG_MMIC_STRIPPED 8
#define WARN_ON_ONCE(x) do { if (x) abort(); } while (0)
#define ath12k_warn(ab, ...) do { (void)(ab); abort(); } while (0)
static const u8 rfc1042_header[6] = {0xaa,0xaa,3,0,0,0};
static const u8 bridge_tunnel_header[6] = {0xaa,0xaa,3,0,0,0xf8};
static bool ether_addr_equal(const void *left, const void *right) { return !memcmp(left,right,6); }
static bool is_multicast_ether_addr(const u8 *address) { return address[0]&1; }
static bool ieee80211_is_ext(__le16 fc) { return (fc&12)==12; }
static bool ieee80211_is_data(__le16 fc) { return (fc&12)==8; }
static bool ieee80211_is_mgmt(__le16 fc) { return (fc&12)==0; }
static bool ieee80211_is_ctl(__le16 fc) { return (fc&12)==4; }
static bool ieee80211_is_data_present(__le16 fc) { return (fc&0x4c)==8; }
static bool ieee80211_has_a4(__le16 fc) { return (fc&0x300)==0x300; }
static bool ieee80211_has_tods(__le16 fc) { return (fc&0x100)!=0; }
static bool ieee80211_has_fromds(__le16 fc) { return (fc&0x200)!=0; }
static bool ieee80211_has_order(__le16 fc) { return (fc&0x8000)!=0; }
static bool ieee80211_has_morefrags(__le16 fc) { return (fc&0x400)!=0; }
static bool ieee80211_is_data_qos(__le16 fc) { return (fc&0x8c)==0x88; }
struct ieee80211_hdr {
    __le16 frame_control,duration;
    u8 addr1[6],addr2[6],addr3[6];
    __le16 seq_ctrl;
    u8 addr4[6];
};
struct ethhdr { u8 h_dest[6],h_source[6]; __be16 h_proto; };
struct ath12k_skb_rxcb { bool is_first_msdu,is_last_msdu; u16 tid; void *rx_desc; };
struct sk_buff { u8 *data; size_t len; struct ath12k_skb_rxcb cb; };
#define ATH12K_SKB_RXCB(skb) (&(skb)->cb)
struct ath12k_dp { void *ab,*hal; };
struct ath12k_pdev_dp { struct ath12k_dp *dp; };
struct ieee80211_rx_status { u32 flag; };
struct hal_rx_desc_data { bool mesh_ctrl_present; struct ieee80211_rx_status *rx_status; };
static void skb_trim(struct sk_buff *skb,size_t length) {
    if (length>skb->len) abort();
    skb->len=length;
}
static u8 *skb_pull(struct sk_buff *skb,size_t length) {
    if (length>skb->len) abort();
    skb->len-=length; skb->data+=length; return skb->data;
}
static void *skb_push(struct sk_buff *skb,size_t length) {
    skb->len+=length; skb->data-=length; return skb->data;
}
#define pskb_pull skb_pull
static int skb_copy_bits(struct sk_buff *skb,size_t offset,void *output,size_t length) {
    if (offset>skb->len || length>skb->len-offset) return -1;
    memcpy(output,skb->data+offset,length); return 0;
}
static void skb_postpull_rcsum(struct sk_buff *skb,const void *ptr,size_t length) {
    (void)skb;(void)ptr;(void)length;
}
enum nl80211_iftype {
    NL80211_IFTYPE_AP, NL80211_IFTYPE_AP_VLAN, NL80211_IFTYPE_P2P_GO,
    NL80211_IFTYPE_MESH_POINT, NL80211_IFTYPE_STATION, NL80211_IFTYPE_P2P_CLIENT,
    NL80211_IFTYPE_ADHOC, NL80211_IFTYPE_OCB, NL80211_IFTYPE_NAN_DATA
};
#include "encryption.inc"
static void ath12k_dp_rx_desc_get_crypto_header(void *hal,void *desc,u8 *output,enum hal_encrypt_type cipher) {
    (void)hal;(void)desc;(void)output;(void)cipher;abort();
}
#include "addresses.inc"
#include "mac.inc"
#include "decap.inc"

int main(void) {
    struct ath12k_dp dp={0};
    struct ath12k_pdev_dp pdev={.dp=&dp};
    struct ieee80211_rx_status status={.flag=RX_FLAG_IV_STRIPPED|RX_FLAG_MMIC_STRIPPED};
    struct hal_rx_desc_data info={.rx_status=&status};
    const u8 local[6]={2,0,0,0,0,0};
    u8 prefix[4];
    while (fread(prefix,1,4,stdin)==4) {
        size_t length=prefix[2]|((size_t)prefix[3]<<8);
        _Alignas(8) u8 storage[2048];
        if (length>sizeof(storage)-128 || fread(storage+128,1,length,stdin)!=length) return 1;
        struct sk_buff skb={.data=storage+128,.len=length,.cb={true,true,7,NULL}};
        const struct ieee80211_hdr *hdr=(const void *)skb.data;
        unsigned ds=(hdr->frame_control>>8)&3;
        enum nl80211_iftype role=ds==1?NL80211_IFTYPE_AP:NL80211_IFTYPE_STATION;
        if (prefix[0]==0)
            ath12k_dp_rx_h_undecap_raw(&pdev,&skb,(enum hal_encrypt_type)prefix[1],&status,prefix[1]!=HAL_ENCRYPT_TYPE_OPEN);
        else
            ath12k_dp_rx_h_undecap_nwifi(&pdev,&skb,(enum hal_encrypt_type)prefix[1],&info);
        if (ieee80211_data_to_8023_exthdr(&skb,NULL,local,role,0,false)) return 1;
        u8 count[2]={(u8)skb.len,(u8)(skb.len>>8)};
        if (fwrite(count,1,2,stdout)!=2 || fwrite(skb.data,1,skb.len,stdout)!=skb.len) return 1;
    }
    return ferror(stdin)||fflush(stdout)==EOF;
}
