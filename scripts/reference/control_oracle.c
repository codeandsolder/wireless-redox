/* SPDX-License-Identifier: GPL-2.0-only */
/* Minimal userspace environment for original ath12k wire helpers. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __le32;
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define BIT(x) (1UL << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
#define spin_lock_bh(x) ((void)(x))
#define spin_unlock_bh(x) ((void)(x))
#define le32_encode_bits(v, mask) htole32(((u32)(v) << __builtin_ctz(mask)) & (mask))
#define le32_get_bits(v, mask) ((le32toh(v) & (mask)) >> __builtin_ctz(mask))

#include "control_definitions.inc"

#define BITS_PER_LONG (sizeof(unsigned long) * CHAR_BIT)
#define MAP_WORDS ((WMI_MAX_EXT2_SERVICE + BITS_PER_LONG - 1) / BITS_PER_LONG)

struct ath12k_wmi_base { unsigned long svc_map[MAP_WORDS]; };
struct ath12k_wmi_pdev { struct ath12k_wmi_base *wmi_ab; };
struct ath12k_htc { int tx_lock; };
struct ath12k_htc_ep {
    struct ath12k_htc *htc;
    u8 eid, seq_no;
    bool tx_credit_flow_enabled;
};
struct sk_buff { size_t len; void *data; };

static void set_bit(unsigned int bit, unsigned long *map)
{
    map[bit / BITS_PER_LONG] |= BIT(bit % BITS_PER_LONG);
}

static u32 get_unaligned_le32(const void *p)
{
    u32 value;
    memcpy(&value, p, sizeof(value));
    return le32toh(value);
}

#include "control_helpers.inc"

static void print_map(const unsigned long *map)
{
    for (unsigned int service = 0; service < WMI_MAX_EXT2_SERVICE; service++)
        if (map[service / BITS_PER_LONG] & BIT(service % BITS_PER_LONG))
            printf("%u,", service);
    putchar('\n');
}

int main(void)
{
    printf("%u %u %u %u %u %u %u\n", WMI_TAG_ARRAY_UINT32,
           WMI_TAG_SERVICE_READY_EVENT, WMI_TAG_SERVICE_AVAILABLE_EVENT,
           WMI_MAX_SERVICE, WMI_MAX_EXT_SERVICE, WMI_MAX_EXT2_SERVICE,
           WMI_TLV_SERVICE_ETH_OFFLOAD);
    struct ath12k_htc htc = {0};
    for (unsigned int ep = 0; ep < ATH12K_HTC_EP_COUNT; ep++)
        for (unsigned int len = 0; len <= ATH12K_HTC_MAX_LEN - sizeof(struct ath12k_htc_hdr); len++)
            for (unsigned int flow = 0; flow < 2; flow++) {
                struct ath12k_htc_hdr hdr;
                struct ath12k_htc_ep endpoint = {&htc, (u8)ep, 0x82, flow != 0};
                struct sk_buff skb = {len + sizeof(hdr), &hdr};
                ath12k_htc_prepare_tx_skb(&endpoint, &skb);
                printf("%08x %08x\n", le32toh(hdr.htc_info), le32toh(hdr.ctrl_info));
            }
    for (unsigned int raw = 0; raw <= UINT16_MAX; raw++) {
        u32 value = le32_encode_bits(raw, WMI_TLV_TAG) |
                    le32_encode_bits(UINT16_MAX - raw, WMI_TLV_LEN);
        printf("%08x %u %u\n", le32toh(value),
               le32_get_bits(value, WMI_TLV_TAG), le32_get_bits(value, WMI_TLV_LEN));
    }
    for (unsigned int service = 0; service < WMI_MAX_SERVICE; service++) {
        struct ath12k_wmi_base base = {0};
        struct ath12k_wmi_pdev pdev = {&base};
        u32 words[WMI_SERVICE_BM_SIZE];
        for (unsigned int i = 0; i < WMI_SERVICE_BM_SIZE; i++)
            words[i] = UINT32_C(0xfffffff0);
        words[service / WMI_SERVICE_BITS_IN_SIZE32] |= BIT(service % WMI_SERVICE_BITS_IN_SIZE32);
        ath12k_wmi_service_bitmap_copy(&pdev, words);
        print_map(base.svc_map);
    }
    for (u32 offset = WMI_MAX_SERVICE; offset <= WMI_MAX_EXT2_SERVICE + 1; offset++) {
        for (unsigned int bit = 0; bit < 128; bit++) {
            struct ath12k_wmi_base base = {0};
            u32 words[4] = {0};
            words[bit / 32] = htole32(UINT32_C(1) << (bit % 32));
            ath12k_wmi_decode_service_bitmap(base.svc_map, words, offset, 4);
            print_map(base.svc_map);
        }
        struct ath12k_wmi_base base = {0};
        u32 words[4] = {htole32(0xaabbccdd), htole32(0x01234567), htole32(0xfedcba98), htole32(UINT32_MAX)};
        ath12k_wmi_decode_service_bitmap(base.svc_map, words, offset, 4);
        print_map(base.svc_map);
    }
    return ferror(stdout) ? 1 : 0;
}
