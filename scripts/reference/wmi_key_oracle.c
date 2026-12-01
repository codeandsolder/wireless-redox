/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef u32 __le32;
typedef u64 __le64;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define WMI_VDEV_INSTALL_KEY_CMDID 0x5009
#define roundup(v, a) (((v) + (a) - 1) & ~((a) - 1))
#define cpu_to_le32 htole32
#define cpu_to_le64 htole64
#define ether_addr_copy(d,s) memcpy(d,s,6)
#define ath12k_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)
#include "wmi_key_definitions.inc"
struct ath12k_wmi_pdev { void *wmi_ab; };
struct ath12k { struct ath12k_wmi_pdev *wmi; };
struct sk_buff { size_t len; u8 data[]; };
struct wmi_tlv { __le32 header; u8 value[]; };
static struct sk_buff *ath12k_wmi_alloc_skb(void *ab, int len) {
    struct sk_buff *skb = calloc(1,sizeof(*skb)+(size_t)len);
    if (skb) skb->len = (size_t)len;
    return skb;
}
static u32 ath12k_wmi_tlv_hdr(u32 tag, u32 len) { return htole32((tag<<16)|len); }
static u32 ath12k_wmi_tlv_cmd_hdr(u32 tag, u32 len) { return ath12k_wmi_tlv_hdr(tag,len-4); }
static void dev_kfree_skb(struct sk_buff *skb) { free(skb); }
static int ath12k_wmi_cmd_send(struct ath12k_wmi_pdev *wmi,struct sk_buff *skb,u32 id) {
    u32 header = htole32(id);
    if (fwrite(&header,4,1,stdout)!=1 || fwrite(skb->data,1,skb->len,stdout)!=skb->len) return -1;
    free(skb);
    return 0;
}
#include "wmi_key_helpers.inc"
int main(void) {
    struct ath12k_wmi_pdev wmi = {0};
    struct ath12k ar = {.wmi=&wmi};
    const u32 ciphers[] = {2,4,4,9,9,7,7,10,10};
    const u32 sizes[] = {32,16,32,16,32,16,32,16,32};
    u8 key[32], mac[6] = {2,3,4,5,6,7};
    for (u32 sample=0;sample<256;sample++) {
        for (u32 i=0;i<32;i++) key[i]=(u8)(sample+i);
        for (u32 kind=0;kind<2;kind++) for (u32 idx=0;idx<(kind?8u:2u);idx++) {
            for (u32 c=0;c<9;c++) {
                if ((c<5)!=(idx<4)) continue;
                struct wmi_vdev_install_key_arg arg = {.vdev_id=sample,.macaddr=mac,.key_idx=idx,.key_flags=kind,.key_cipher=ciphers[c],.key_len=sizes[c],.key_txmic_len=c==0?8:0,.key_rxmic_len=c==0?8:0,.key_data=key,.key_rsc_counter=(u64)sample*0x010101010101ull};
                if (ath12k_wmi_vdev_install_key(&ar,&arg)) return 1;
            }
            struct wmi_vdev_install_key_arg arg = {.vdev_id=sample,.macaddr=mac,.key_idx=idx,.key_flags=kind,.key_data=key};
            if (ath12k_wmi_vdev_install_key(&ar,&arg)) return 1;
        }
    }
    return 0;
}
