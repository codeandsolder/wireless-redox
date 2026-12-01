/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef u64 dma_addr_t;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define BIT(n) (UINT32_C(1) << (n))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define le32_get_bits(value, mask) ((le32toh(value) & (mask)) >> __builtin_ctz(mask))
#define le32_encode_bits(value, mask) htole32(((u32)(value) << __builtin_ctz(mask)) & (mask))
#define lower_32_bits(value) ((u32)(value))
#define upper_32_bits(value) ((u32)((value) >> 32))
#define le32_to_cpu(value) le32toh(value)
#define WARN_ON(value) ((void)(value))
#define ath12k_warn(...) ((void)0)
#define fallthrough __attribute__((fallthrough))
#include "rx_definitions.inc"
struct ath12k_hal { const struct ath12k_hw_hal_params *hal_params; };
struct ath12k_dp {
    void *ab;
    struct ath12k_hal *hal;
    struct { u32 invalid_rbm; } device_stats;
};
#include "rx_helpers.inc"
_Static_assert(sizeof(struct ath12k_buffer_addr) == 8, "RX refill stride");
_Static_assert(sizeof(struct hal_reo_dest_ring) == 32, "REO destination stride");
_Static_assert(sizeof(struct hal_wbm_release_ring) == 32, "WBM release stride");
_Static_assert(sizeof(struct hal_wbm_release_ring_cc_rx) == 32, "WBM converted release stride");

static u32 next_word(u32 *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

static int refill(void)
{
    for (u32 i = 0; i < 65536; i++) {
        struct ath12k_buffer_addr buffer = {0};
        dma_addr_t address = ((u64)(i & 255) << 32) | (i * 4096 + 128);
        u32 cookie = (i * 17) & 0xfffff;
        u8 manager = i & 15;
        dma_addr_t decoded;
        u32 decoded_cookie;
        u8 decoded_manager;
        ath12k_wifi7_hal_rx_buf_addr_info_set(&buffer, address, cookie, manager);
        ath12k_wifi7_hal_rx_buf_addr_info_get(&buffer, &decoded, &decoded_cookie, &decoded_manager);
        if (decoded != address || decoded_cookie != cookie || decoded_manager != manager)
            return 1;
        if (fwrite(&buffer, sizeof(buffer), 1, stdout) != 1)
            return 1;
    }
    return 0;
}

static void peer_metadata(struct ath12k_dp *dp, enum ath12k_peer_metadata_version version, u32 raw)
{
    __le32 metadata = htole32(raw);
    u32 vdev, link = 255, kind = 0, lmac = 255, device = 255;
    switch (version) {
    case ATH12K_PEER_METADATA_V0:
        vdev = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V0_VDEV_ID);
        break;
    case ATH12K_PEER_METADATA_V1:
        vdev = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1_VDEV_ID);
        link = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1_LOGICAL_LINK_ID);
        lmac = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1_LMAC_ID);
        device = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1_DEVICE_ID);
        kind = 1;
        break;
    case ATH12K_PEER_METADATA_V1A:
        vdev = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1A_VDEV_ID);
        link = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1A_LOGICAL_LINK_ID);
        device = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1A_DEVICE_ID);
        kind = 1;
        break;
    case ATH12K_PEER_METADATA_V1B:
        vdev = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1B_VDEV_ID);
        link = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1B_HW_LINK_ID);
        device = le32_get_bits(metadata, RX_MPDU_DESC_META_DATA_V1B_DEVICE_ID);
        kind = 2;
        break;
    default:
        return;
    }
    printf("%u %u %u %u %u %u\n",
        ath12k_wifi7_dp_rx_get_peer_id(dp, version, metadata), vdev, kind, link, lmac, device);
}

static void releases(struct ath12k_dp *dp, const struct ath12k_hw_hal_params *params,
                     const struct ath12k_hal_tcl_to_wbm_rbm_map *map)
{
    dp->hal->hal_params = params;
    printf("%u %u %u %u\n", params->rx_buf_rbm, params->rx_rel_ring_num,
           ath12k_hal_rx_rel_rbm(params), params->wbm2sw_cc_enable);
    for (unsigned int index = 0; index < DP_TCL_NUM_RING_MAX; index++)
        printf("%u %u\n", map[index].wbm_ring_num, map[index].rbm_id);
    u32 random = 0x13579bdf;
    for (u32 i = 0; i < 65536; i++) {
        u32 words[8];
        for (u32 j = 0; j < 8; j++)
            words[j] = htole32(next_word(&random));
        bool converted = i & 1;
        u32 source = (i >> 1) & 7;
        u32 type = (i >> 4) & 7;
        u32 manager = (i >> 7) & 15;
        u32 info = le32toh(words[2]);
        info &= ~(HAL_WBM_RELEASE_RX_INFO0_CC_STATUS | HAL_WBM_RELEASE_INFO0_REL_SRC_MODULE |
                  HAL_WBM_RELEASE_INFO0_DESC_TYPE);
        info |= (converted ? HAL_WBM_RELEASE_RX_INFO0_CC_STATUS : 0) |
                source | (type << 6);
        if (converted) {
            info = (info & ~HAL_WBM_RELEASE_RX_CC_INFO0_RBM) | (manager << 9);
        } else {
            words[1] = htole32((le32toh(words[1]) & ~BUFFER_ADDR_INFO1_RET_BUF_MGR) | (manager << 8));
        }
        words[2] = htole32(info);
        struct hal_wbm_release_ring desc;
        memcpy(&desc, words, sizeof(desc));
        struct hal_rx_wbm_rel_info rel = {0};
        if (ath12k_wifi7_hal_wbm_desc_parse_err(dp, &desc, &rel)) {
            puts("0");
            continue;
        }
        u64 physical = converted ? le32toh(words[6]) :
            (u64)le32toh(words[0]) | ((u64)le32_get_bits(words[1], BUFFER_ADDR_INFO1_ADDR) << 32);
        printf("1 %u %u %u %u %u %u %u %u %llu %u %llu %u\n",
            rel.cookie, rel.err_rel_src, rel.push_reason, rel.push_reason == 0 ? rel.err_code : 0,
            rel.first_msdu, rel.last_msdu, rel.continuation, rel.hw_cc_done,
            (unsigned long long)(uintptr_t)rel.rx_desc, le32toh(rel.peer_metadata),
            (unsigned long long)physical, !!(info & HAL_WBM_RELEASE_INFO0_WBM_INTERNAL_ERROR));
    }
}

int main(void)
{
    struct ath12k_hal hal = {0};
    struct ath12k_dp dp = { .hal = &hal };
    if (refill()) return 1;
    u32 random = 0x9a36c85d;
    for (u32 i = 0; i < 65536; i++) {
        u32 raw = next_word(&random);
        for (unsigned int version = 0; version < 4; version++)
            peer_metadata(&dp, version, raw);
    }
    releases(&dp, &ath12k_hw_hal_params_qcn9274, ath12k_hal_tcl_to_wbm_rbm_map_qcn9274);
    releases(&dp, &ath12k_hw_hal_params_ipq5332, ath12k_hal_tcl_to_wbm_rbm_map_ipq5332);
    return ferror(stdout) ? 1 : 0;
}
