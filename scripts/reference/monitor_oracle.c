/* SPDX-License-Identifier: GPL-2.0-only */
/* Original HAL definitions from the pinned backports archive. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint32_t __le32;
typedef uint64_t __le64;
#define __packed __attribute__((packed))
#define BIT(x) (UINT32_C(1) << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define GET(mask, value) (((value) & (mask)) >> __builtin_ctzll(mask))

#include "monitor_definitions.inc"

static void source_vectors(void)
{
    for (u32 n = 0; n < 4096; n++) {
        const u64 address = UINT64_C(0x1234560000) + (u64)n * 0x800;
        const u32 id = (n * 97) & DP_RXDMA_BUF_COOKIE_BUF_ID;
        struct hal_mon_buf_ring record = {
            .paddr_lo = htole32((u32)address),
            .paddr_hi = htole32((u32)(address >> 32)),
            .cookie = htole64(id),
        };
        const u8 *bytes = (const u8 *)&record;
        for (size_t i = 0; i < sizeof(record); i++)
            printf("%02x", bytes[i]);
        puts("");
    }
}

static void destination_vectors(void)
{
    for (u32 n = 0; n < 65536; n++) {
        const struct hal_mon_dest_desc record = {
            .cookie = htole32(n * 97 | UINT32_C(0xfffc0000)),
            .ppdu_id = htole32(n * 257),
            .info0 = htole32((n & 0x7ff) | (((n >> 11) & 15) << 16) |
                             ((n & 255) << 20) | (((n >> 8) & 15) << 28)),
        };
        const u32 info = le32toh(record.info0);
        if (GET(HAL_MON_DEST_INFO0_EMPTY_DESC, info)) {
            puts("empty");
            continue;
        }
        printf("%u %u %u %u %u %u %u\n",
               GET(DP_RXDMA_BUF_COOKIE_BUF_ID, le32toh(record.cookie)),
               le32toh(record.ppdu_id),
               GET(HAL_MON_DEST_INFO0_END_OFFSET, info),
               GET(HAL_MON_DEST_INFO0_END_REASON, info),
               GET(HAL_MON_DEST_INFO0_INITIATOR, info),
               GET(HAL_MON_DEST_INFO0_RING_ID, info),
               GET(HAL_MON_DEST_INFO0_LOOPING_COUNT, info));
    }
}

static void status_vectors(void)
{
    for (u32 tag = 0; tag < 512; tag++) {
        for (u32 n = 0; n < 64; n++) {
            const u32 length = tag == HAL_MON_BUF_ADDR ?
                sizeof(struct dp_mon_packet_info) : (tag * 13 + n * 31) & 0xfff;
            const struct hal_tlv_64_hdr header = {
                .tl = htole64(((u64)tag << 1) | ((u64)length << 10) |
                              ((u64)n << 26) | UINT64_C(0x9876543200000000)),
            };
            const u64 wire = le64toh(header.tl);
            const u64 parsed_tag = GET(HAL_TLV_64_HDR_TAG, wire);
            const u64 parsed_length = GET(HAL_TLV_64_HDR_LEN, wire);
            const u64 user = GET(HAL_TLV_64_USR_ID, wire);
            const size_t physical = parsed_tag == HAL_RX_PPDU_END ?
                sizeof(struct hal_rx_rxpcu_classification_overview) : parsed_length;
            printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %zu\n",
                   parsed_tag, parsed_length, user, physical);
            if (parsed_tag == HAL_MON_BUF_ADDR) {
                const struct dp_mon_packet_info packet = {
                    .cookie = UINT64_C(0x12345678fffc0000) | (n * 97),
                    .dma_length = (u16)(n * 31),
                };
                printf("%" PRIu64 " %" PRIu64 " %u %u\n",
                       packet.cookie, GET((u64)DP_RXDMA_BUF_COOKIE_BUF_ID, packet.cookie),
                       packet.dma_length,
                       packet.dma_length + ATH12K_MON_RX_DOT11_OFFSET);
            }
        }
    }
}

int main(void)
{
    source_vectors();
    destination_vectors();
    status_vectors();
    return ferror(stdout) ? 1 : 0;
}
