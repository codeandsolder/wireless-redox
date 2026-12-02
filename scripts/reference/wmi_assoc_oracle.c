/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define WMI_TLV_CMD(grp_id) (((grp_id)<<12)|1)
#define WMI_CMD_GRP(grp_id) WMI_TLV_CMD(grp_id)
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) (((~0u)<<(l)) & ((~0u)>>(31-(h))))
#define cpu_to_le32 htole32
#define u16_get_bits(v,mask) (((v)&(mask))>>__builtin_ctz(mask))
#define roundup(x,y) ((((x)+(y)-1)/(y))*(y))
#define ether_addr_copy(d,s) memcpy(d,s,6)
#define ath12k_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)
#define test_bit(bit,flags) (((*(flags))>>(bit))&1u)
#define ATH12K_FLAG_HW_CRYPTO_DISABLED 0
#include "definitions.inc"
#include "eml.inc"
/* Backports' spelling may be aliased by its compatibility headers. */
#define ieee80211_emlsr_trans_timeout_in_us ieee80211_eml_trans_timeout_in_us
struct ath12k_wmi_pdev { void *wmi_ab; };
struct ath12k_base { unsigned long dev_flags; };
struct ath12k { struct ath12k_wmi_pdev *wmi; struct ath12k_base *ab; };
struct sk_buff { size_t len; u8 data[]; };
struct wmi_tlv { __le32 header; u8 value[]; };
static void memcpy_and_pad(void *d, size_t ds, const void *s, size_t ss, int pad) {
    size_t n = ds < ss ? ds : ss;
    memcpy(d,s,n); memset((u8 *)d+n,pad,ds-n);
}
static struct sk_buff *ath12k_wmi_alloc_skb(void *ab, int len) {
    struct sk_buff *skb = calloc(1,sizeof(*skb)+(size_t)len);
    if (skb) skb->len = (size_t)len;
    return skb;
}
static u32 ath12k_wmi_tlv_hdr(u32 tag,u32 len) { return htole32((tag<<16)|len); }
static u32 ath12k_wmi_tlv_cmd_hdr(u32 tag,u32 len) { return ath12k_wmi_tlv_hdr(tag,len-4); }
static void dev_kfree_skb(struct sk_buff *skb) { free(skb); }
static int ath12k_wmi_cmd_send(struct ath12k_wmi_pdev *wmi,struct sk_buff *skb,u32 id) {
    u32 hdr[2] = {htole32(skb->len+4), htole32(id)};
    if (fwrite(hdr,4,2,stdout)!=2 || fwrite(skb->data,1,skb->len,stdout)!=skb->len) return -1;
    free(skb);
    return 0;
}
#include "helpers.inc"
_Static_assert(sizeof(struct wmi_peer_assoc_complete_cmd) == 248, "fixed ABI");
_Static_assert(sizeof(struct wmi_peer_assoc_mlo_params) == 40, "MLO ABI");
static u32 value(u32 s, u32 i) { return s*0x9e3779b9u ^ i*0x85ebca6bu; }
static void ppe(struct ath12k_wmi_ppe_threshold_arg *p, u32 s, u32 base) {
    p->numss_m1 = s%8; p->ru_bit_mask = value(s,base)&31;
    for (u32 i=0;i<8;i++) p->ppet16_ppet8_ru3_ru0[i]=value(s,base+i+1);
}
int main(void) {
    struct ath12k_wmi_pdev wmi={0};
    struct ath12k_base ab={0};
    struct ath12k ar={.wmi=&wmi,.ab=&ab};
    for (u32 s=0;s<65536;s++) {
        struct ath12k_wmi_peer_assoc_arg a={0};
        u32 f=value(s,1);
        ab.dev_flags=(s>>3)&1;
        a.vdev_id=s%256; a.peer_new_assoc=s&1; a.peer_associd=value(s,2)&0x3fff;
        memcpy(a.peer_mac,(u8[]){2,s,s>>8,3,4,5},6);
        a.is_wme_set=s&2; a.safe_mode_enabled=s&4; a.is_assoc=s&16;
        a.auth_flag=f&BIT(0); a.qos_flag=f&BIT(1); a.need_ptk_4_way=f&BIT(2); a.need_gtk_2_way=f&BIT(3);
        a.he_flag=f&BIT(4); a.apsd_flag=f&BIT(5); a.ht_flag=f&BIT(6); a.bw_40=f&BIT(7);
        a.stbc_flag=f&BIT(8); a.ldpc_flag=f&BIT(9); a.dynamic_mimops_flag=f&BIT(10); a.static_mimops_flag=f&BIT(11);
        a.spatial_mux_flag=f&BIT(12); a.twt_requester=f&BIT(13); a.twt_responder=f&BIT(14); a.vht_flag=f&BIT(15);
        a.bw_80=f&BIT(16); a.is_pmf_enabled=f&BIT(17); a.bw_160=f&BIT(18); a.eht_flag=f&BIT(19); a.bw_320=f&BIT(20);
        a.peer_caps=value(s,3); a.peer_listen_intval=value(s,4); a.peer_ht_caps=value(s,5); a.peer_max_mpdu=value(s,6);
        a.peer_mpdu_density=value(s,7); a.peer_rate_caps=value(s,8); a.peer_nss=1+s%8; a.peer_vht_caps=value(s,9);
        a.peer_phymode=value(s,10); a.peer_bw_rxnss_override=value(s,11); a.punct_bitmap=value(s,12); a.min_data_rate=s;
        a.peer_legacy_rates.num_rates=s%129; a.peer_ht_rates.num_rates=(s/7)%129;
        for (u32 i=0;i<128;i++) {a.peer_legacy_rates.rates[i]=value(s,i);a.peer_ht_rates.rates[i]=value(s,i+128);}
        a.vht_capable=s&32; a.rx_max_rate=value(s,13);a.tx_max_rate=value(s,14);a.rx_mcs_set=value(s,15);a.tx_mcs_set=value(s,16);
        a.peer_he_cap_macinfo[0]=value(s,17);a.peer_he_cap_macinfo[1]=value(s,18);a.peer_he_cap_macinfo_internal=value(s,19);
        a.peer_he_caps_6ghz=value(s,20);a.peer_he_ops=value(s,21);a.peer_he_mcs_count=(s/13)%4;a.peer_eht_mcs_count=(s/17)%4;
        for (u32 i=0;i<3;i++) {
            a.peer_he_cap_phyinfo[i]=value(s,22+i);a.peer_eht_cap_phy[i]=value(s,25+i);
            a.peer_he_rx_mcs_set[i]=value(s,28+i);a.peer_he_tx_mcs_set[i]=value(s,31+i);
            a.peer_eht_rx_mcs_set[i]=value(s,34+i);a.peer_eht_tx_mcs_set[i]=value(s,37+i);
        }
        ppe(&a.peer_ppet,s,40);ppe(&a.peer_eht_ppet,s,49);
        a.peer_eht_cap_mac[0]=value(s,58);a.peer_eht_cap_mac[1]=value(s,59);a.eht_disable_mcs15=s&64;
        /* Every EML word gets a full MLO command, with some additional non-MLO cases below. */
        a.ml.enabled=true;a.ml.assoc_link=s&128;a.ml.primary_umac=s&256;a.ml.logical_link_idx_valid=s&512;a.ml.peer_id_valid=s&1024;
        memcpy(a.ml.mld_addr,(u8[]){2,8,7,6,5,4},6);
        a.ml.logical_link_idx=a.ml.logical_link_idx_valid ? s%16 : 0;a.ml.ml_peer_id=a.ml.peer_id_valid ? s%256 : 0;a.ml.ieee_link_id=s%16;
        a.ml.eml_cap=s;a.ml.num_partner_links=(s/19)%5;
        for (u32 i=0;i<a.ml.num_partner_links;i++) {
            struct wmi_ml_partner_info *p=&a.ml.partner_info[i];p->vdev_id=(s+i+1)%256;p->hw_link_id=i+1;
            p->assoc_link=(s>>i)&1;p->primary_umac=(s>>(i+4))&1;p->logical_link_idx_valid=(s>>(i+8))&1;
            p->logical_link_idx=p->logical_link_idx_valid?i+1:0;
        }
        if (ath12k_wmi_send_peer_assoc_cmd(&ar,&a)) return 1;
        if (s<1024) {a.ml.enabled=false;if (ath12k_wmi_send_peer_assoc_cmd(&ar,&a)) return 1;}
    }
    return fflush(stdout)==EOF;
}
