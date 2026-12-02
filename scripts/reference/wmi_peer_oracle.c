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
#define WMI_TLV_CMD(grp_id) (((grp_id)<<12)|1)
#define WMI_CMD_GRP(grp_id) WMI_TLV_CMD(grp_id)
#define WMI_EVT_GRP_START_ID(grp_id) WMI_TLV_CMD(grp_id)
#define BIT(n) (1u<<(n))
#define GENMASK(h,l) (((~0u)<<(l)) & ((~0u)>>(31-(h))))
#define cpu_to_le32 htole32
#define le32_encode_bits(v,mask) htole32(((u32)(v)<<__builtin_ctz(mask))&(mask))
#define ether_addr_copy(d,s) memcpy(d,s,6)
#define WARN_ON(v) (v)
#define ath12k_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)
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
static int emit_event(u32 id, u32 tag, const void *payload, size_t len) {
    u32 hdr[2] = {htole32(id), ath12k_wmi_tlv_hdr(tag, len)};
    return fwrite(hdr, sizeof(hdr), 1, stdout) != 1 || fwrite(payload, len, 1, stdout) != 1;
}
int main(void) {
    struct ath12k_wmi_pdev wmi = {0};
    struct ath12k ar = {.wmi=&wmi};
    for (u32 vdev=0; vdev<256; ++vdev) {
        for (u32 kind=WMI_PEER_TYPE_DEFAULT; kind<=WMI_PEER_TYPE_TDLS; ++kind) {
            for (u32 mlo=0; mlo<2; ++mlo) {
                u8 mac[6] = {2, (u8)vdev, (u8)kind, (u8)mlo, 0xa5, 0x5a};
                struct ath12k_wmi_peer_create_arg arg = {.peer_addr=mac,.peer_type=kind,.vdev_id=vdev,.ml_enabled=mlo};
                struct wmi_peer_assoc_conf_event assoc = {.vdev_id=htole32(vdev)};
                struct wmi_peer_delete_resp_event del = {.vdev_id=htole32(vdev)};
                memcpy(assoc.peer_macaddr.addr, mac, 6);
                memcpy(del.peer_macaddr.addr, mac, 6);
                if (ath12k_wmi_send_peer_create_cmd(&ar, &arg) || ath12k_wmi_send_peer_delete_cmd(&ar,mac,(u8)vdev) ||
                    emit_event(WMI_PEER_ASSOC_CONF_EVENTID,WMI_TAG_PEER_ASSOC_CONF_EVENT,&assoc,sizeof(assoc)) ||
                    emit_event(WMI_PEER_DELETE_RESP_EVENTID,WMI_TAG_PEER_DELETE_RESP_EVENT,&del,sizeof(del))) return 1;
            }
        }
    }
    return fflush(stdout)==EOF;
}
