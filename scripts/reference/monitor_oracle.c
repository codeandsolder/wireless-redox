/* SPDX-License-Identifier: GPL-2.0-only */
/* Original HAL definitions from the pinned backports archive. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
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
                    .msdu_continuation = (n & 1) != 0,
                    .truncated = (n & 2) != 0,
                };
                printf("%" PRIu64 " %" PRIu64 " %u %u %u %u %u\n",
                       packet.cookie, GET((u64)DP_RXDMA_BUF_COOKIE_BUF_ID, packet.cookie),
                       packet.dma_length,
                       packet.dma_length + ATH12K_MON_RX_DOT11_OFFSET,
                       packet.msdu_continuation, packet.truncated,
                       ATH12K_MON_RX_PKT_OFFSET);
            }
        }
    }
}


/* Exercise original packed structs, offsets and masks independently of Rust. */
static void fill_words(void *record, size_t size, u32 seed)
{
    u8 *bytes = record;
    for (size_t offset = 0; offset < size; offset += sizeof(u32)) {
        const u32 word = htole32(seed * UINT32_C(0x9e3779b9) +
                                (u32)(offset / sizeof(u32)) * UINT32_C(0x85ebca6b));
        memcpy(bytes + offset, &word, sizeof(word));
    }
}

#define EMIT(value) printf("%" PRIu64 " ", (u64)(value))
#define FIELD(mask, word) EMIT(GET(mask, le32toh(word)))
#define RAW(word) EMIT(le32toh(word))
#define VALID(mask, value) EMIT((le32toh(stats.info1) & (mask)) ? (u64)(value) : UINT64_MAX)

static void telemetry_vectors(void)
{
    for (u32 n = 0; n < 256; n++) {
        struct hal_rx_ppdu_start start;
        struct hal_rx_phyrx_rssi_legacy_info rssi;
        struct hal_rx_ppdu_end_duration timing;
        struct hal_phyrx_common_user_info common;
        struct hal_receive_user_info phy;
        struct hal_rx_ppdu_end_user_stats stats;
        struct hal_rx_ppdu_end_user_stats_ext ext;
        fill_words(&start, sizeof(start), n);
        fill_words(&rssi, sizeof(rssi), n);
        fill_words(&timing, sizeof(timing), n);
        fill_words(&common, sizeof(common), n);
        fill_words(&phy, sizeof(phy), n);
        fill_words(&stats, sizeof(stats), n);
        fill_words(&ext, sizeof(ext), n);
        FIELD(HAL_RX_PPDU_START_INFO0_PPDU_ID, start.info0);
        FIELD(HAL_RX_PPDU_START_INFO1_CHAN_NUM, start.info1);
        FIELD(HAL_RX_PPDU_START_INFO1_CHAN_FREQ, start.info1);
        EMIT((u64)le32toh(start.ppdu_start_ts_31_0) |
             ((u64)le32toh(start.ppdu_start_ts_63_32) << 32));
        FIELD(HAL_RX_RSSI_LEGACY_INFO_INFO0_RECEPTION, rssi.info0);
        FIELD(HAL_RX_RSSI_LEGACY_INFO_INFO0_RX_BW, rssi.info0);
        FIELD(HAL_RX_RSSI_LEGACY_INFO_INFO2_RSSI_COMB_PPDU, rssi.info2);
        EMIT((u64)le32toh(timing.rsvd0[0]) | ((u64)le32toh(timing.rsvd0[1]) << 32));
        FIELD(HAL_RX_PPDU_END_DURATION, timing.info0);
        FIELD(HAL_RX_CMN_USR_INFO0_CP_SETTING, common.info0);
        FIELD(HAL_RX_CMN_USR_INFO0_LTF_SIZE, common.info0);
        FIELD(HAL_RX_USR_INFO0_PHY_PPDU_ID, phy.info0);
        FIELD(HAL_RX_USR_INFO0_USR_RSSI, phy.info0);
        FIELD(HAL_RX_USR_INFO0_PKT_TYPE, phy.info0);
        FIELD(HAL_RX_USR_INFO0_RECEPTION_TYPE, phy.info0);
        FIELD(HAL_RX_USR_INFO1_MCS, phy.info1);
        FIELD(HAL_RX_USR_INFO1_SGI, phy.info1);
        FIELD(HAL_RX_USR_INFO1_HE_RANGING_NDP, phy.info1);
        FIELD(HAL_RX_USR_INFO1_MIMO_SS_BITMAP, phy.info1);
        FIELD(HAL_RX_USR_INFO1_RX_BW, phy.info1);
        FIELD(HAL_RX_USR_INFO1_DL_OFMDA_USR_IDX, phy.info1);
        FIELD(HAL_RX_USR_INFO2_DL_OFDMA_CONTENT_CHAN, phy.info2);
        EMIT(GET(HAL_RX_USR_INFO2_NSS, le32toh(phy.info2)) + 1);
        FIELD(HAL_RX_USR_INFO2_STREAM_OFFSET, phy.info2);
        FIELD(HAL_RX_USR_INFO0_STBC, phy.info0);
        FIELD(HAL_RX_USR_INFO2_STA_DCM, phy.info2);
        FIELD(HAL_RX_USR_INFO2_LDPC, phy.info2);
        FIELD(HAL_RX_USR_INFO2_RU_TYPE_80_0, phy.info2);
        FIELD(HAL_RX_USR_INFO3_RU_START_IDX_80_0, phy.info3);
        FIELD(HAL_RX_USR_INFO2_RU_TYPE_80_1, phy.info2);
        FIELD(HAL_RX_USR_INFO3_RU_START_IDX_80_1, phy.info3);
        FIELD(HAL_RX_USR_INFO2_RU_TYPE_80_2, phy.info2);
        FIELD(HAL_RX_USR_INFO3_RU_START_IDX_80_2, phy.info3);
        FIELD(HAL_RX_USR_INFO2_RU_TYPE_80_3, phy.info2);
        FIELD(HAL_RX_USR_INFO3_RU_START_IDX_80_3, phy.info3);
        RAW(phy.user_fd_rssi_seg0); RAW(phy.user_fd_rssi_seg1);
        RAW(phy.user_fd_rssi_seg2); RAW(phy.user_fd_rssi_seg3);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO0_PEER_ID, stats.info0);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO0_DEVICE_ID, stats.info0);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO1_MPDU_CNT_FCS_OK, stats.info1);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO0_MPDU_CNT_FCS_ERR, stats.info0);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO1_PKT_TYPE, stats.info1);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO2_AST_INDEX, stats.info2);
        VALID(HAL_RX_PPDU_END_USER_STATS_INFO1_FC_VALID,
              GET(HAL_RX_PPDU_END_USER_STATS_INFO2_FRAME_CTRL, le32toh(stats.info2)));
        VALID(HAL_RX_PPDU_END_USER_STATS_INFO1_QOS_CTRL_VALID,
              GET(HAL_RX_PPDU_END_USER_STATS_INFO3_QOS_CTRL, le32toh(stats.info3)));
        VALID(HAL_RX_PPDU_END_USER_STATS_INFO1_HT_CTRL_VALID, le32toh(stats.ht_ctrl));
        RAW(stats.rsvd1[0]); RAW(stats.rsvd1[1]);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO4_UDP_MSDU_CNT, stats.info4);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO4_TCP_MSDU_CNT, stats.info4);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO5_OTHER_MSDU_CNT, stats.info5);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO5_TCP_ACK_MSDU_CNT, stats.info5);
        RAW(stats.usr_resp_ref); RAW(stats.usr_resp_ref_ext);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO6_TID_BITMAP, stats.info6);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO6_TID_EOSP_BITMAP, stats.info6);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO7_MPDU_OK_BYTE_COUNT, stats.info7);
        FIELD(HAL_RX_PPDU_END_USER_STATS_INFO8_MPDU_ERR_BYTE_COUNT, stats.info8);
        RAW(ext.info1); RAW(ext.info2); RAW(ext.info3);
        RAW(ext.info4); RAW(ext.info5); RAW(ext.info6);
        puts("");
    }
}

static void mpdu_vectors(void)
{
    for (u32 n = 0; n < 256; n++) {
        struct hal_rx_mpdu_start start;
        struct hal_rx_msdu_end end;
        fill_words(&start, sizeof(start), n);
        fill_words(&end, sizeof(end), n);
        FIELD(HAL_RX_MPDU_START_INFO0_PPDU_ID, start.info0);
        FIELD(HAL_RX_MPDU_START_INFO1_PEERID, start.info1);
        FIELD(HAL_RX_MPDU_START_INFO1_DEVICE_ID, start.info1);
        FIELD(HAL_RX_MPDU_START_INFO2_MPDU_LEN, start.info2);
        FIELD(RX_MSDU_END_INFO11_DECAP_FORMAT, end.info1);
        EMIT(le32toh(end.info2) & (RX_MSDU_END_INFO13_FCS_ERR |
            RX_MSDU_END_INFO13_DECRYPT_ERR | RX_MSDU_END_INFO13_TKIP_MIC_ERR |
            RX_MSDU_END_INFO13_A_MSDU_ERROR | RX_MSDU_END_INFO13_OVERFLOW_ERR |
            RX_MSDU_END_INFO13_MSDU_LEN_ERR | RX_MSDU_END_INFO13_MPDU_LEN_ERR));
        puts("");
    }
}

/* U-SIG has distinct packed hardware and radiotap layouts. The output
 * uses the on-air field values, not the C consumer's forced validate bits.
 * TB disregard is six bits per the radiotap.org U-SIG specification;
 * the pinned kernel enum is one bit short. CRC error is !integrity_pass.
 */
#define SET(mask, value) (((u32)(value) << __builtin_ctzll(mask)) & (u32)(mask))
#define MAP(source, target, word) SET(target, GET(source, word))
static void usig_vectors(void)
{
    for (u32 seed = 0; seed < 16384; seed++) {
        struct hal_mon_usig_hdr input;
        fill_words(&input, sizeof(input), seed);
        /* Enumerate every combination of version, UL/DL and PPDU type
         * while varying every other original HAL field. */
        const u32 first = (le32toh(input.cmn.info0) & ~(UINT32_C(7) | BIT(6))) |
                          (seed & 7) | (((seed >> 3) & 1) << 6);
        const u32 second = (le32toh(input.non_cmn.mu.info0) & ~UINT32_C(3)) |
                           ((seed >> 4) & 3);
        u32 common = IEEE80211_RADIOTAP_EHT_USIG_COMMON_PHY_VER_KNOWN |
                     IEEE80211_RADIOTAP_EHT_USIG_COMMON_BW_KNOWN |
                     IEEE80211_RADIOTAP_EHT_USIG_COMMON_UL_DL_KNOWN |
                     IEEE80211_RADIOTAP_EHT_USIG_COMMON_BSS_COLOR_KNOWN |
                     IEEE80211_RADIOTAP_EHT_USIG_COMMON_TXOP_KNOWN |
                     MAP(HAL_RX_USIG_CMN_INFO0_PHY_VERSION, IEEE80211_RADIOTAP_EHT_USIG_COMMON_PHY_VER, first) |
                     MAP(HAL_RX_USIG_CMN_INFO0_BW, IEEE80211_RADIOTAP_EHT_USIG_COMMON_BW, first) |
                     MAP(HAL_RX_USIG_CMN_INFO0_UL_DL, IEEE80211_RADIOTAP_EHT_USIG_COMMON_UL_DL, first) |
                     MAP(HAL_RX_USIG_CMN_INFO0_BSS_COLOR, IEEE80211_RADIOTAP_EHT_USIG_COMMON_BSS_COLOR, first) |
                     MAP(HAL_RX_USIG_CMN_INFO0_TXOP, IEEE80211_RADIOTAP_EHT_USIG_COMMON_TXOP, first);
        if (!GET(HAL_RX_USIG_MU_INFO0_RX_INTEG_CHECK_PASS, second))
            common |= IEEE80211_RADIOTAP_EHT_USIG_COMMON_BAD_USIG_CRC;
        u32 value = 0, mask = 0;
        const u32 mode = GET(HAL_RX_USIG_MU_INFO0_PPDU_TYPE_COMP_MODE, second);
        const bool ul = GET(HAL_RX_USIG_CMN_INFO0_UL_DL, first);
        if (GET(HAL_RX_USIG_CMN_INFO0_PHY_VERSION, first) == 0) {
            if (ul && mode == 0) {
                value = MAP(HAL_RX_USIG_CMN_INFO0_DISREGARD, GENMASK(5, 0), first) |
                    MAP(HAL_RX_USIG_TB_INFO0_PPDU_TYPE_COMP_MODE, IEEE80211_RADIOTAP_EHT_USIG2_TB_B0_B1_PPDU_TYPE, second) |
                    MAP(HAL_RX_USIG_TB_INFO0_VALIDATE, IEEE80211_RADIOTAP_EHT_USIG2_TB_B2_VALIDATE, second) |
                    MAP(HAL_RX_USIG_TB_INFO0_SPATIAL_REUSE_1, IEEE80211_RADIOTAP_EHT_USIG2_TB_B3_B6_SPATIAL_REUSE_1, second) |
                    MAP(HAL_RX_USIG_TB_INFO0_SPATIAL_REUSE_2, IEEE80211_RADIOTAP_EHT_USIG2_TB_B7_B10_SPATIAL_REUSE_2, second) |
                    MAP(HAL_RX_USIG_TB_INFO0_DISREGARD_1, IEEE80211_RADIOTAP_EHT_USIG2_TB_B11_B15_DISREGARD, second) |
                    MAP(HAL_RX_USIG_TB_INFO0_CRC, IEEE80211_RADIOTAP_EHT_USIG2_TB_B16_B19_CRC, second) |
                    MAP(HAL_RX_USIG_TB_INFO0_TAIL, IEEE80211_RADIOTAP_EHT_USIG2_TB_B20_B25_TAIL, second);
                mask = UINT32_MAX;
            } else if ((!ul && mode <= 2) || (ul && mode == 1)) {
                value = MAP(HAL_RX_USIG_CMN_INFO0_DISREGARD, IEEE80211_RADIOTAP_EHT_USIG1_MU_B20_B24_DISREGARD, first) |
                    MAP(HAL_RX_USIG_CMN_INFO0_VALIDATE, IEEE80211_RADIOTAP_EHT_USIG1_MU_B25_VALIDATE, first) |
                    MAP(HAL_RX_USIG_MU_INFO0_PPDU_TYPE_COMP_MODE, IEEE80211_RADIOTAP_EHT_USIG2_MU_B0_B1_PPDU_TYPE, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_VALIDATE_1, IEEE80211_RADIOTAP_EHT_USIG2_MU_B2_VALIDATE, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_PUNC_CH_INFO, IEEE80211_RADIOTAP_EHT_USIG2_MU_B3_B7_PUNCTURED_INFO, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_VALIDATE_2, IEEE80211_RADIOTAP_EHT_USIG2_MU_B8_VALIDATE, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_EHT_SIG_MCS, IEEE80211_RADIOTAP_EHT_USIG2_MU_B9_B10_SIG_MCS, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_NUM_EHT_SIG_SYM, IEEE80211_RADIOTAP_EHT_USIG2_MU_B11_B15_EHT_SIG_SYMBOLS, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_CRC, IEEE80211_RADIOTAP_EHT_USIG2_MU_B16_B19_CRC, second) |
                    MAP(HAL_RX_USIG_MU_INFO0_TAIL, IEEE80211_RADIOTAP_EHT_USIG2_MU_B20_B25_TAIL, second);
                mask = UINT32_MAX;
            }
        }
        EMIT(common); EMIT(value); EMIT(mask);
        puts("");
    }
}
#undef MAP
#undef SET

int main(void)
{
    source_vectors();
    destination_vectors();
    status_vectors();
    telemetry_vectors();
    mpdu_vectors();
    usig_vectors();
    return ferror(stdout) ? 1 : 0;
}
