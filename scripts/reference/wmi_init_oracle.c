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
typedef uint64_t u64;
typedef u32 __le32;
typedef u64 dma_addr_t;
#define __packed __attribute__((packed))
#define TLV_HDR_SIZE 4
#define ENOMEM 12
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_PREP(mask,val) (((u32)(val) << __builtin_ctz(mask)) & (mask))
#define cpu_to_le32 htole32
#define le32_encode_bits(val,mask) htole32(FIELD_PREP(mask,val))
#define min_not_zero(a,b) (!(a) ? (b) : !(b) ? (a) : (a)<(b) ? (a) : (b))
#define ath12k_dbg(...) ((void)0)
#define ath12k_warn(...) ((void)0)

#include "wmi_init_definitions.inc"

#define ATH12K_FLAG_RAW_MODE 0
struct ath12k_base;
struct ath12k_wmi_base {
    struct ath12k_base *ab;
    unsigned long svc_map[8];
};
struct ath12k_wmi_pdev {
    struct ath12k_wmi_base *wmi_ab;
};
struct profile {
    u32 num_vdevs, max_client_single;
};
struct hw {
    bool reoq_lut_support;
    struct { u32 max_client_single; } client;
};
struct ath12k_pdev {
    u32 pdev_id;
    struct { u32 supported_bands; } cap;
};
struct ath12k_base {
    u32 num_radios;
    struct { u32 num_rf_chains; } target_caps;
    unsigned long dev_flags;
    struct ath12k_wmi_base wmi_ab;
    const struct profile *profile_param;
    const struct hw *hw_params;
    struct ath12k_pdev pdevs[1];
    struct ath12k_wmi_hal_reg_capabilities_ext_arg hal_reg_cap[1];
};
static bool test_bit(unsigned int bit, const unsigned long *map) {
    return (map[bit / 64] >> (bit % 64)) & 1;
}
static void set_bit(unsigned int bit, unsigned long *map) {
    map[bit / 64] |= 1UL << (bit % 64);
}
static u32 ath12k_core_get_max_peers_per_radio(struct ath12k_base *ab) {
    return TARGET_NUM_STATIONS_SINGLE(ab) + TARGET_NUM_VDEVS(ab);
}
struct sk_buff {
    size_t len;
    u8 data[];
};
static struct sk_buff *ath12k_wmi_alloc_skb(void *ab, size_t len) {
    struct sk_buff *skb = calloc(1,sizeof(*skb)+len);
    if (skb) skb->len = len;
    return skb;
}
static void dev_kfree_skb(struct sk_buff *skb) { free(skb); }
static int ath12k_wmi_cmd_send(struct ath12k_wmi_pdev *wmi,struct sk_buff *skb,u32 id) {
    u32 header = htole32(id);
    if (fwrite(&header,4,1,stdout)!=1 || fwrite(skb->data,1,skb->len,stdout)!=skb->len)
        return -1;
    free(skb);
    return 0;
}
#include "wmi_init_helpers.inc"

int main(void) {
    const struct profile profiles[] = {{17,512},{9,128},{9,128}};
    for (u32 profile=0; profile<3; ++profile)
    for (u32 decap=0; decap<2; ++decap)
    for (u32 chains=1; chains<=8; ++chains)
    for (u32 flags=0; flags<8; ++flags)
    for (u32 bands=1; bands<=3; ++bands) {
        /* Wave 7 patch 730 enables the same capability on IPQ5332. */
        struct hw hw = {.reoq_lut_support=true,.client={256}};
        struct ath12k_base ab = {
            .num_radios=1,.target_caps={chains},.dev_flags=decap==0,
            .profile_param=&profiles[profile],.hw_params=&hw,
            .pdevs={{.pdev_id=42,.cap={bands}}},
            .hal_reg_cap={{.low_2ghz_chan=2400,.high_2ghz_chan=2500,
                           .low_5ghz_chan=5000,.high_5ghz_chan=7100}}
        };
        ab.wmi_ab.ab = &ab;
        if (flags & 1) set_bit(WMI_TLV_SERVICE_REG_CC_EXT_EVENT_SUPPORT,ab.wmi_ab.svc_map);
        if (flags & 2) set_bit(WMI_TLV_SERVICE_PEER_METADATA_V1A_V1B_SUPPORT,ab.wmi_ab.svc_map);
        if (flags & 4) set_bit(WMI_TLV_SERVICE_WDS_NULL_FRAME_SUPPORT,ab.wmi_ab.svc_map);
        struct ath12k_wmi_pdev wmi = {&ab.wmi_ab};
        struct ath12k_wmi_init_cmd_arg arg = {.hw_mode_id=WMI_HOST_HW_MODE_SINGLE,.num_band_to_mac=1};
        arg.res_cfg.is_reg_cc_ext_event_supported = flags & 1;
        arg.res_cfg.is_wds_null_frame_supported = flags & 4;
        ath12k_wifi7_wmi_init_qcn9274(&ab,&arg.res_cfg);
        ath12k_fill_band_to_mac_param(&ab,arg.band_to_mac);
        if (ath12k_init_cmd_send(&wmi,&arg)) return 1;
    }
    return fflush(stdout) == EOF;
}
