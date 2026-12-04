/* SPDX-License-Identifier: GPL-2.0-only */
/* Minimal packet and HAL environment for original HTT constructors. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __le32;
typedef uint64_t u64;
typedef uint64_t dma_addr_t;

#define __packed __attribute__((packed))
#define BIT(x) (UINT32_C(1) << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define le32_encode_bits(v, mask) htole32(((u32)(v) << __builtin_ctz(mask)) & (mask))
#define cpu_to_le32(v) htole32((u32)(v))
#define lower_32_bits(v) ((u32)(v))
#define upper_32_bits(v) ((u32)((u64)(v) >> 32))
#define ath12k_dbg(ab, ...) ((void)(ab))
#define ath12k_warn(ab, ...) ((void)(ab))
#define ath12k_err(ab, ...) ((void)(ab))
#define HZ 1000

#define SKB_DATA_ALIGN(x) (((x) + 127) & ~127)
struct skb_shared_info { u32 dummy; };
#define lockdep_assert_wiphy(...) ((void)0)

#include "htt_definitions.inc"

struct hal_srng {
    struct hal_srng_params params;
    dma_addr_t head, tail;
};
struct ath12k_hal { struct hal_srng srng_list[163]; };
struct ath12k_hw_params {
    bool rx_mac_buf_ring, rxdma1_enable;
    int num_rxdma_per_pdev;
};
struct ring_id { u32 ring_id; };
struct ath12k_pdev_dp {
    struct ring_id rxdma_mon_dst_ring[3];
    int mac_id;
};
struct ath12k_dp {
    int eid;
    int htt_tgt_version_received;
    int htt_tgt_ver_major;
    struct ring_id rx_mac_buf_ring[3];
    struct { struct ring_id refill_buf_ring; } rx_mon_status_refill_ring[3];
};
struct ath12k_htc { int unused; };
struct ath12k_base {
    struct ath12k_hal hal;
    struct ath12k_dp dp;
    struct ath12k_htc htc;
    struct ath12k_hw_params *hw_params;
    int entry_size;
};
struct ath12k { struct ath12k_base *ab; struct ath12k_pdev_dp dp; };
static bool ath12k_debugfs_is_extd_rx_stats_enabled(struct ath12k *ar) { (void)ar; return false; }
static u32 ath12k_debugfs_rx_filter(struct ath12k *ar) { (void)ar; return 0; }

struct sk_buff {
    u32 storage[17];
    void *data;
    size_t len;
};
static bool ath12k_ftm_mode;

static void init_completion(int *completion) { *completion = 0; }
static int wait_for_completion_timeout(int *completion, int timeout)
{
    (void)completion;
    (void)timeout;
    return 1;
}
static struct ath12k_dp *ath12k_ab_to_dp(struct ath12k_base *ab)
{
    return &ab->dp;
}
static struct sk_buff *ath12k_htc_alloc_skb(struct ath12k_base *ab, int len)
{
    (void)ab;
    if (len < 0 || (size_t)len > sizeof(((struct sk_buff *)0)->storage))
        return NULL;
    struct sk_buff *skb = calloc(1, sizeof(*skb));
    if (skb)
        skb->data = skb->storage;
    return skb;
}
static void skb_put(struct sk_buff *skb, int len) { skb->len += (size_t)len; }
static void dev_kfree_skb_any(struct sk_buff *skb) { free(skb); }
static int ath12k_htc_send(struct ath12k_htc *htc, int eid, struct sk_buff *skb)
{
    (void)htc;
    (void)eid;
    if (fwrite(skb->data, 1, skb->len, stdout) != skb->len)
        return -EIO;
    free(skb);
    return 0;
}
static void ath12k_hal_srng_get_params(struct ath12k_base *ab, struct hal_srng *ring, struct hal_srng_params *params)
{
    (void)ab;
    *params = ring->params;
}
static dma_addr_t ath12k_hal_srng_get_hp_addr(struct ath12k_base *ab, struct hal_srng *ring)
{
    (void)ab;
    return ring->head;
}
static dma_addr_t ath12k_hal_srng_get_tp_addr(struct ath12k_base *ab, struct hal_srng *ring)
{
    (void)ab;
    return ring->tail;
}
static int ath12k_hal_srng_get_entrysize(struct ath12k_base *ab, enum hal_ring_type type)
{
    (void)type;
    return ab->entry_size;
}

#include "htt_helpers.inc"

int main(void)
{
    struct ath12k_hw_params hw = {0};
    struct ath12k_base ab = {.hw_params = &hw, .dp.htt_tgt_ver_major = HTT_TARGET_VERSION_MAJOR};
    for (unsigned int ftm = 0; ftm < 2; ftm++) {
        ath12k_ftm_mode = ftm != 0;
        if (ath12k_dp_tx_htt_h2t_ver_req_msg(&ab))
            return 1;
    }
    const struct { enum hal_ring_type type; u32 ring_id; bool fw_first; } roles[] = {
        {HAL_RXDMA_BUF, HAL_SRNG_SW2RXDMA_BUF0, false},
        {HAL_RXDMA_BUF, HAL_SRNG_SW2RXDMA_BUF1, false},
        {HAL_RXDMA_BUF, HAL_SRNG_SW2RXDMA_BUF0, true},
        {HAL_RXDMA_BUF, HAL_SRNG_SW2RXDMA_BUF1, true},
        {HAL_RXDMA_DST, 1, false},
        {HAL_RXDMA_MONITOR_BUF, 1, false},
        {HAL_RXDMA_MONITOR_STATUS, 1, false},
        {HAL_RXDMA_MONITOR_DST, 1, false},
        {HAL_RXDMA_MONITOR_DESC, 1, false},
    };
    for (size_t role = 0; role < sizeof(roles)/sizeof(roles[0]); role++) {
        hw.rx_mac_buf_ring = roles[role].fw_first;
        struct hal_srng *ring = &ab.hal.srng_list[roles[role].ring_id];
        ring->head = UINT64_C(0x1111222233334444);
        ring->tail = UINT64_C(0xaaaabbbbccccdddc);
        for (int mac = 0; mac < 3; mac++)
            for (unsigned int words = 1; words <= 255; words++)
                for (unsigned int geometry = 0; geometry < 2; geometry++)
                    for (unsigned int flags = 0; flags < 16; flags++) {
                        int entries = geometry ? (int)(UINT16_MAX / words) : 1;
                        ab.entry_size = (int)(words * 4);
                        ring->params = (struct hal_srng_params){
                            .ring_base_paddr = UINT64_C(0x0123456789abcdec),
                            .num_entries = entries,
                            .intr_batch_cntr_thres_entries = (u32)(entries / 2),
                            .intr_timer_thres_us = words * 2048 + flags,
                            .low_threshold = (u32)(entries / 4),
                            .msi_addr = UINT64_C(0x1111000011110000),
                            .msi_data = UINT32_C(0x12345678),
                            .flags = ((flags & 1) ? HAL_SRNG_FLAGS_MSI_SWAP : 0) |
                                     ((flags & 2) ? HAL_SRNG_FLAGS_RING_PTR_SWAP : 0) |
                                     ((flags & 4) ? HAL_SRNG_FLAGS_DATA_TLV_SWAP : 0) |
                                     ((flags & 8) ? HAL_SRNG_FLAGS_LOW_THRESH_INTR_EN : 0),
                        };
                        if (ath12k_dp_tx_htt_srng_setup(&ab, roles[role].ring_id, mac, roles[role].type))
                            return 1;
                    }
    }
    for (size_t role = 0; role < sizeof(roles)/sizeof(roles[0]); role++) {
        hw.rx_mac_buf_ring = roles[role].fw_first;
        struct hal_srng *ring = &ab.hal.srng_list[roles[role].ring_id];
        for (int mac = 0; mac < 3; mac++)
            for (u32 n = 0; n < 256; n++) {
                ring->params.flags = ((n & 1) ? HAL_SRNG_FLAGS_MSI_SWAP : 0) |
                    ((n & 2) ? HAL_SRNG_FLAGS_DATA_TLV_SWAP : 0);
                struct htt_rx_ring_tlv_filter filter = {
                    .rx_filter = n * 257,
                    .pkt_filter_flags0 = n * 0x10101,
                    .pkt_filter_flags1 = n * 31,
                    .pkt_filter_flags2 = n * 65537,
                    .pkt_filter_flags3 = ~n,
                    .offset_valid = !!(n & 4),
                    .rx_packet_offset = n * 13,
                    .rx_header_offset = n * 17,
                    .rx_mpdu_end_offset = n * 19,
                    .rx_mpdu_start_offset = n * 23,
                    .rx_msdu_end_offset = n * 29,
                    .rx_msdu_start_offset = n * 31,
                    .rx_attn_offset = n * 37,
                    .rx_mpdu_start_wmask = (n & 8) ? (n + 1) * 31 : 0,
                    .rx_mpdu_end_wmask = n & 7,
                    .rx_msdu_end_wmask = (n & 8) ? (n + 1) * 257 : 0,
                    .conf_len_mgmt = n & 7,
                    .conf_len_ctrl = (n >> 2) & 7,
                    .conf_len_data = (n >> 4) & 7,
                    .drop_threshold_valid = !!(n & 16),
                    .rx_drop_threshold = (n & 16) ? n * 3 : 0,
                    .enable_log_mgmt_type = !!(n & 1),
                    .enable_log_ctrl_type = !!(n & 2),
                    .enable_log_data_type = !!(n & 128),
                    .enable_rx_tlv_offset = !!(n & 32),
                    .rx_tlv_offset = (n & 32) ? n * 61 : 0,
                    .rxmon_disable = !!(n & 64),
                };
                if (ath12k_dp_tx_htt_rx_filter_setup(&ab, roles[role].ring_id,
                    mac, roles[role].type, 1 + n * 127, &filter))
                    return 1;
            }
    }
    // Actual Wave 7 monitor destination policy, all relevant MAC IDs and
    // swap combinations. A monitor stop restores the same status filter.
    hw.rxdma1_enable = true;
    hw.num_rxdma_per_pdev = 1;
    struct ath12k ar = { .ab = &ab, .dp.rxdma_mon_dst_ring[0].ring_id = 1 };
    for (int mac = 0; mac < 3; mac++) {
        ar.dp.mac_id = mac;
        for (u32 flags = 0; flags < 4; flags++) {
            ab.hal.srng_list[1].params.flags =
                ((flags & 1) ? HAL_SRNG_FLAGS_MSI_SWAP : 0) |
                ((flags & 2) ? HAL_SRNG_FLAGS_DATA_TLV_SWAP : 0);
            if (ath12k_mac_config_mon_status_default(&ar, true) ||
                ath12k_dp_tx_htt_rx_monitor_mode_ring_config(&ar, false) ||
                ath12k_dp_tx_htt_rx_monitor_mode_ring_config(&ar, true) ||
                ath12k_mac_config_mon_status_default(&ar, false))
                return 1;
        }
    }
    return ferror(stdout) ? 1 : 0;
}
