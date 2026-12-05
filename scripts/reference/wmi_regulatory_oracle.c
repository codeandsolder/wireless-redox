/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define EINVAL 22
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) (((~0u)<<(l)) & ((~0u)>>(31-(h))))
#define cpu_to_le32 htole32
#define le32_encode_bits(v,mask) htole32(((u32)(v)<<__builtin_ctz(mask))&(mask))
#define le32_get_bits(v,mask) ((le32toh(v)&(mask))>>__builtin_ctz(mask))
#define min(a,b) ((a)<(b)?(a):(b))
#define min3(a,b,c) min(min(a,b),c)
#define ath12k_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)
#define GFP_ATOMIC 0
#define kzalloc(n,flags) calloc(1,n)
struct list_head { void *next,*prev; };
#include "definitions.inc"
struct ath12k_wmi_base { u32 max_msg_len[1]; };
struct ath12k_wmi_pdev { struct ath12k_wmi_base *wmi_ab; };
struct ath12k_pdev { u32 pdev_id; };
struct ath12k { struct ath12k_wmi_pdev *wmi; struct ath12k_pdev *pdev; u8 pdev_idx; };
struct sk_buff { size_t len; u8 data[]; };
struct wmi_tlv { __le32 header; u8 value[]; };
static struct sk_buff *ath12k_wmi_alloc_skb(void *ab, int len) {
    struct sk_buff *skb = calloc(1,sizeof(*skb)+(size_t)len);
    if (skb) skb->len = (size_t)len;
    return skb;
}
static u32 ath12k_wmi_tlv_cmd_hdr(u32 tag,u32 len) { return htole32((tag<<16)|(len-4)); }
static void dev_kfree_skb(struct sk_buff *skb) { free(skb); }
static int ath12k_wmi_cmd_send(struct ath12k_wmi_pdev *wmi,struct sk_buff *skb,u32 id) {
    u32 header = htole32(id);
    if (fwrite(&header,4,1,stdout)!=1 || fwrite(skb->data,1,skb->len,stdout)!=skb->len) return -1;
    free(skb);
    return 0;
}
#include "helpers.inc"
_Static_assert(sizeof(struct wmi_reg_chan_list_cc_ext_event) == 312,"regulatory event fixed size");
_Static_assert(offsetof(struct wmi_reg_chan_list_cc_ext_event,num_6g_reg_rules_ap_lpi) == 64*4,"LPI count");
_Static_assert(sizeof(struct ath12k_wmi_reg_rule_ext_params) == 20,"rule size");
static int sample(struct ath12k *ar,unsigned i) {
    struct wmi_set_current_country_arg current = { .alpha2 = {'A'+i%26,'A'+(i/26)%26} };
    struct ath12k_wmi_init_country_arg init = {.flags=ALPHA_IS_SET};
    memcpy(init.cc_info.alpha2,current.alpha2,2);
    if (ath12k_wmi_send_set_current_country_cmd(ar,&current) || ath12k_wmi_send_init_country_cmd(ar,&init)) return 1;
    init.flags=CC_IS_SET; init.cc_info.country_code=i*17;
    if (ath12k_wmi_send_init_country_cmd(ar,&init)) return 1;
    init.flags=REGDMN_IS_SET; init.cc_info.regdom_id=i*31;
    if (ath12k_wmi_send_init_country_cmd(ar,&init)) return 1;
    struct ath12k_wmi_scan_chan_list_arg *list=calloc(1,sizeof(*list)+102*sizeof(list->channel[0]));
    if (!list) return 1;
    list->pdev_id=ar->pdev->pdev_id; list->nallchans=102;
    for (unsigned j=0;j<102;++j) {
        struct ath12k_wmi_channel_arg *ch=&list->channel[j];
        u32 band,number;
        if (j<14) {band=2; number=j+1;}
        else if (j<22) {band=5; number=36+(j-14)*4;}
        else if (j<34) {band=5; number=100+(j-22)*4;}
        else if (j<42) {band=5; number=149+(j-34)*4;}
        else {band=6; number=j==42?2:1+(j-43)*4;}
        ch->mhz=band==2?(number==14?2484:2407+number*5):band==5?5000+number*5:number==2?5935:5950+number*5;
        ch->cfreq1=ch->mhz; ch->phy_mode=band==2?MODE_11G:MODE_11A;
        ch->dfs_set=!!((i+j)&1); ch->is_chan_passive=ch->dfs_set || !!((i+j)&2);
        ch->psc_channel=band==6 && number%16==5;
        u32 mode=(i+j)%4;
        ch->allow_ht=mode>=1; ch->allow_vht=mode>=2; ch->allow_he=mode>=3;
        ch->maxpower=(int)(j%64)-16; ch->maxregpower=ch->maxpower+8; ch->antennamax=j%16;
    }
    ar->wmi->wmi_ab->max_msg_len[0]=20+28*(1+i%64);
    int result=ath12k_wmi_send_scan_chan_list_cmd(ar,list);
    free(list);
    return result;
}
static int rules(void) {
    for (u32 i=0;i<256;++i) {
        struct ath12k_wmi_reg_rule_ext_params rule = {
            .freq_info=htole32((2400+i)|((2440+i)<<16)),
            .bw_pwr_info=htole32((20+i%16*20)|(i<<16)|((255-i)<<24)),
            .flag_info=htole32(0xface0000|i*37),
            .psd_power_info=htole32((i&1?4:0)|((65535-i)<<16)),
        };
        struct ath12k_reg_rule *decoded=create_ext_reg_rules_from_wmi(1,&rule);
        if (!decoded) return 1;
        u32 values[]={htole32(decoded->start_freq),htole32(decoded->end_freq),htole32(decoded->max_bw),htole32(decoded->reg_power),htole32(decoded->ant_gain),htole32(decoded->flags),htole32(decoded->psd_flag?decoded->psd_eirp:UINT32_MAX)};
        free(decoded);
        if (fwrite(values,sizeof(values),1,stdout)!=1) return 1;
    }
    return 0;
}
int main(void) {
    struct ath12k_wmi_base base={0}; struct ath12k_wmi_pdev wmi={.wmi_ab=&base};
    struct ath12k_pdev pdev={.pdev_id=42}; struct ath12k ar={.wmi=&wmi,.pdev=&pdev};
    for (unsigned i=0;i<64;++i) if(sample(&ar,i)) return 1;
    if(rules()) return 1;
    return fflush(stdout)==EOF;
}
