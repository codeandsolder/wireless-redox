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
#define ETH_ALEN 6
#define __packed __attribute__((packed))
#define BIT(x) (UINT32_C(1) << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define GENMASK_ULL(high, low) ((UINT64_MAX >> (63 - (high))) & (UINT64_MAX << (low)))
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

/* Full original QCN9274-family MPDU-start structure. The monitor
 * TLV and normal receive descriptor share these header field offsets.
 * Independently check every validity mask for all data MAC layouts.
 */
static void header_vectors(void)
{
    const u16 controls[] = {0x0008, 0x0108, 0x0208, 0x0308,
                            0x0088, 0x0188, 0x0288, 0x0388,
                            0x8088, 0x8188, 0x8288, 0x8388};
    for (u32 kind = 0; kind < sizeof(controls) / sizeof(controls[0]); kind++) {
        for (u32 mask = 0; mask < 512; mask++) {
            struct rx_mpdu_start_qcn9274 start;
            fill_words(&start, sizeof(start), kind * 512 + mask);
            start.info4 = htole32((le32toh(start.info4) & ~UINT32_C(511)) | mask);
            start.frame_ctrl = htole16(controls[kind]);
            RAW(start.info4); RAW(start.info5); RAW(start.info6);
            const u8 *fields = (const u8 *)&start + offsetof(struct rx_mpdu_start_qcn9274, frame_ctrl);
            for (size_t i = 0; i < 36; i++)
                printf("%02x", fields[i]);
            putchar(' ');
            const bool four = (controls[kind] & 0x300) == 0x300;
            const bool qos = (controls[kind] & 0x80) != 0;
            const bool ht = qos && (controls[kind] & 0x8000);
            u32 required = RX_MPDU_START_INFO4_MPDU_FCTRL_VALID |
                           RX_MPDU_START_INFO4_MPDU_DUR_VALID |
                           RX_MPDU_START_INFO4_MAC_ADDR1_VALID |
                           RX_MPDU_START_INFO4_MAC_ADDR2_VALID |
                           RX_MPDU_START_INFO4_MAC_ADDR3_VALID |
                           RX_MPDU_START_INFO4_MPDU_SEQ_CTRL_VALID;
            if (four) required |= RX_MPDU_START_INFO4_MAC_ADDR4_VALID;
            if (qos) required |= RX_MPDU_START_INFO4_MPDU_QOS_CTRL_VALID;
            if (ht) required |= RX_MPDU_START_INFO4_MPDU_HT_CTRL_VALID;
            if ((mask & required) != required) {
                puts("none");
                continue;
            }
            const size_t base = four ? 30 : 24;
            for (size_t i = 0; i < base; i++)
                printf("%02x", fields[i]);
            if (qos) {
                const u8 *q = (const u8 *)&start + offsetof(struct rx_mpdu_start_qcn9274, qos_ctrl);
                for (size_t i = 0; i < 2; i++) printf("%02x", q[i]);
            }
            if (ht) {
                const u8 *h = (const u8 *)&start + offsetof(struct rx_mpdu_start_qcn9274, ht_ctrl);
                for (size_t i = 0; i < 4; i++) printf("%02x", h[i]);
            }
            puts("");
        }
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

/* Decode the reference masks independently from the Rust bit placement.
 * The on-air NDP fields after LTF are corrected for overlapping masks in
 * the pinned HAL; no CRC tail bits are synthesized. */
#define K(field) IEEE80211_RADIOTAP_EHT_KNOWN_##field
#define D(field) IEEE80211_RADIOTAP_EHT_DATA##field
#define U(field) IEEE80211_RADIOTAP_EHT_USER_INFO_##field
#define O(field) HAL_RX_EHT_SIG_OVERFLOW_INFO0_##field
#define N(field) HAL_RX_EHT_SIG_NON_MUMIMO_USER_INFO0_##field
#define M(field) HAL_RX_EHT_SIG_MUMIMO_USER_INFO0_##field
#define A(field) HAL_RX_EHT_SIG_OFDMA_EB1_##field
#define B(field) HAL_RX_EHT_SIG_OFDMA_EB2_##field

static u32 eht_user(u32 raw, bool mu)
{
    u32 value = U(STA_ID_KNOWN) | U(MCS_KNOWN) | U(CODING_KNOWN);
    if (mu) {
        value |= MAP(M(STA_ID), U(STA_ID), raw) |
                 MAP(M(MCS), U(MCS), raw) | MAP(M(CODING), U(CODING), raw);
        const u32 spatial = GET(M(SPATIAL_CODING), raw);
        if (spatial <= 63)
            value |= U(SPATIAL_CONFIG_KNOWN_M) | SET(U(SPATIAL_CONFIG_M), spatial);
    } else {
        value |= U(NSS_KNOWN_O) | U(BEAMFORMING_KNOWN_O) |
                 MAP(N(STA_ID), U(STA_ID), raw) |
                 MAP(N(MCS), U(MCS), raw) | MAP(N(CODING), U(CODING), raw) |
                 MAP(N(NSS), U(NSS_O), raw) | MAP(N(BEAMFORMED), U(BEAMFORMING_O), raw);
    }
    return value;
}

static void eht_vectors(void)
{
    for (u32 seed = 0; seed < 4096; seed++) {
        struct hal_eht_sig_ofdma_cmn_eb input;
        fill_words(&input, sizeof(input), seed);
        const u64 first = le64toh(input.eb1.info0);
        const u64 second = le64toh(input.eb2.info0);
        const u32 raw = (u32)first;
        const u32 mode = seed % 9; /* NDP, SU, MU-MIMO, six OFDMA widths */
        const u32 gi[] = {0, 1, 0, 2};
        const u32 ltf_size[] = {2, 2, 3, 3};
        const u32 cp = GET(O(GI_LTF), raw);
        const u32 ltf_count = GET(O(NUM_LTF_SYM), raw);
        u32 known = K(SPATIAL_REUSE) | K(GI);
        u32 data[9] = { MAP(O(SPATIAL_REUSE), D(0_SPATIAL_REUSE), raw) |
                         SET(D(0_GI), gi[cp]) | SET(D(0_LTF), ltf_size[cp]) };
        if (ltf_count <= 4) {
            known |= K(EHT_LTF);
            data[0] |= SET(D(0_EHT_LTF), ltf_count);
        }
        u32 user = 0;
        if (mode == 0) {
            known |= K(DISREGARD_S) | K(CRC1) | K(NSS_S) | K(BEAMFORMED_S);
            data[0] |= MAP(GENMASK(15,14), D(0_DISREGARD_S), raw) |
                       MAP(GENMASK(19,16), D(0_CRC1_O), raw);
            data[7] = MAP(GENMASK(12,9), D(7_NSS_S), raw) |
                      MAP(BIT(13), D(7_BEAMFORMED_S), raw);
        } else {
            known |= K(LDPC_EXTRA_SYM_OM) | K(PRE_PADD_FACOR_OM) |
                     K(PE_DISAMBIGUITY_OM) | K(DISREGARD_O);
            data[0] |= MAP(O(LDPC_EXTA_SYM), D(0_LDPC_EXTRA_SYM_OM), raw) |
                       MAP(O(PRE_FEC_PAD_FACTOR), D(0_PRE_PADD_FACOR_OM), raw) |
                       MAP(O(DISAMBIGUITY), D(0_PE_DISAMBIGUITY_OM), raw) |
                       MAP(O(DISREGARD), D(0_DISREGARD_O), raw);
            if (mode < 3) {
                known |= K(NR_NON_OFDMA_USERS_M);
                data[7] = MAP(HAL_RX_EHT_SIG_NON_OFDMA_INFO0_NUM_USERS,
                              D(7_NUM_OF_NON_OFDMA_USERS), raw);
                user = (u32)(first >> 32);
            } else {
                const u32 count[] = {1,1,2,4,8,8};
                const u32 values[] = {
                    GET(A(RU_ALLOC_1_1), first), GET(A(RU_ALLOC_1_2), first),
                    GET(B(RU_ALLOC_2_1), second), GET(B(RU_ALLOC_2_2), second),
                    GET(B(RU_ALLOC_2_3), second), GET(B(RU_ALLOC_2_4), second),
                    GET(B(RU_ALLOC_2_5), second), GET(B(RU_ALLOC_2_6), second),
                };
                const u32 words[] = {1,2,3,3,4,5,5,6};
                const u32 masks[] = {D(1_RU_ALLOC_CC_1_1_1), D(2_RU_ALLOC_CC_1_1_2),
                    D(3_RU_ALLOC_CC_1_2_1), D(3_RU_ALLOC_CC_1_2_2),
                    D(4_RU_ALLOC_CC_1_2_3), D(5_RU_ALLOC_CC_1_2_4),
                    D(5_RU_ALLOC_CC_1_2_5), D(6_RU_ALLOC_CC_1_2_6)};
                const u32 valid[] = {D(1_RU_ALLOC_CC_1_1_1_KNOWN), D(2_RU_ALLOC_CC_1_1_2_KNOWN),
                    D(3_RU_ALLOC_CC_1_2_1_KNOWN), D(3_RU_ALLOC_CC_1_2_2_KNOWN),
                    D(4_RU_ALLOC_CC_1_2_3_KNOWN), D(5_RU_ALLOC_CC_1_2_4_KNOWN),
                    D(5_RU_ALLOC_CC_1_2_5_KNOWN), D(6_RU_ALLOC_CC_1_2_6_KNOWN)};
                for (u32 i = 0; i < count[mode-3]; i++)
                    data[words[i]] |= SET(masks[i], values[i]) | valid[i];
                user = le32toh(input.user_field.mu_mimo.info0);
            }
        }
        EMIT(known);
        for (u32 i = 0; i < 9; i++) EMIT(data[i]);
        EMIT(user); EMIT(eht_user(user, false)); EMIT(eht_user(user, true));
        puts("");
    }
}

static void mru_vectors(void)
{
    const u64 ru_11[] = {
        HAL_EHT_RU_996_484_0,
        HAL_EHT_RU_996_484_1,
        HAL_EHT_RU_996_484_2,
        HAL_EHT_RU_996_484_3,
        HAL_EHT_RU_996_484_4,
        HAL_EHT_RU_996_484_5,
        HAL_EHT_RU_996_484_6,
        HAL_EHT_RU_996_484_7
    };
    for (u32 i=0; i<8; i++) { EMIT(ru_11[i]); EMIT(11); EMIT(i); puts(""); }
    const u64 ru_13[] = {
        HAL_EHT_RU_996x2_484_0,
        HAL_EHT_RU_996x2_484_1,
        HAL_EHT_RU_996x2_484_2,
        HAL_EHT_RU_996x2_484_3,
        HAL_EHT_RU_996x2_484_4,
        HAL_EHT_RU_996x2_484_5,
        HAL_EHT_RU_996x2_484_6,
        HAL_EHT_RU_996x2_484_7,
        HAL_EHT_RU_996x2_484_8,
        HAL_EHT_RU_996x2_484_9,
        HAL_EHT_RU_996x2_484_10,
        HAL_EHT_RU_996x2_484_11
    };
    for (u32 i=0; i<12; i++) { EMIT(ru_13[i]); EMIT(13); EMIT(i); puts(""); }
    const u64 ru_15[] = {
        HAL_EHT_RU_996x3_484_0,
        HAL_EHT_RU_996x3_484_1,
        HAL_EHT_RU_996x3_484_2,
        HAL_EHT_RU_996x3_484_3,
        HAL_EHT_RU_996x3_484_4,
        HAL_EHT_RU_996x3_484_5,
        HAL_EHT_RU_996x3_484_6,
        HAL_EHT_RU_996x3_484_7
    };
    for (u32 i=0; i<8; i++) { EMIT(ru_15[i]); EMIT(15); EMIT(i); puts(""); }
}
#undef K
#undef D
#undef U
#undef O
#undef N
#undef M
#undef A
#undef B
/* HE-MU common data and one OFDMA user's SIG-B, using the original
 * masks and the independently generated QCN9224 corrections. See reference.md. */
#define A0(name) HAL_RX_HE_SIG_A_MU_DL_INFO0_##name
#define A1(name) HAL_RX_HE_SIG_A_MU_DL_INFO1_##name
#define B0(name) HAL_RX_HE_SIG_B2_OFDMA_INFO_INFO0_##name
#define HE(n,name) IEEE80211_RADIOTAP_HE_DATA##n##_##name
#define HM(n,name) IEEE80211_RADIOTAP_HE_MU_FLAGS##n##_##name
static void he_vectors(void)
{
    for (u32 n=0; n<4096; n++) {
        const u32 r = n * UINT32_C(0x9e3779b9);
        const u32 a = ((r & UINT32_C(0x03ffffff)) & ~(BIT(22) | GENMASK(17,15))) |
                      (n % 8) << 15;
        const u32 b = (r >> 8 & UINT32_C(0x0000efff)) | BIT(31);
        const u32 u = (r & UINT32_C(0x000007ff)) | BIT(31) | BIT(20) |
                      BIT(14) | (1 << 11) | (5 << 15);
        const u32 bw = GET(A0(TRANSMIT_BW), a);
        const u32 width = bw <= 3 ? bw : bw <= 5 ? 2 : 3;
        const u32 puncture = bw <= 3 ? 0 : bw <= 5 ? bw-3 : bw-5;
        const u32 cp = GET(A0(CP_LTF_SIZE), a);
        const u32 gi[] = {0, 0, 1, 2};
        const u32 ltf[] = {3, 2, 2, 3};
        const u32 count = GET(A1(NUM_LTF_SYMB), b);
        u32 d1 = HE(1,FORMAT_MU) | HE(1,BSS_COLOR_KNOWN) | HE(1,UL_DL_KNOWN) |
                 HE(1,DATA_MCS_KNOWN) | HE(1,DATA_DCM_KNOWN) | HE(1,CODING_KNOWN) |
                 HE(1,LDPC_XSYMSEG_KNOWN) | HE(1,STBC_KNOWN) |
                 HE(1,SPTL_REUSE_KNOWN) | HE(1,SPTL_REUSE2_KNOWN) |
                 HE(1,BW_RU_ALLOC_KNOWN) | HE(1,DOPPLER_KNOWN);
        u32 d2 = HE(2,GI_KNOWN) | HE(2,PRE_FEC_PAD_KNOWN) | HE(2,TXBF_KNOWN) |
                 HE(2,PE_DISAMBIG_KNOWN) | HE(2,TXOP_KNOWN) | HE(2,RU_OFFSET_KNOWN);
        if (count <= 4) d2 |= HE(2,NUM_LTF_SYMS_KNOWN);
        const u32 d3 = MAP(A0(BSS_COLOR), HE(3,BSS_COLOR), a) |
                       MAP(BIT(0), HE(3,UL_DL), a) | SET(HE(3,DATA_MCS), 5) |
                       HE(3,CODING) | MAP(A1(LDPC_EXTRA), HE(3,LDPC_XSYMSEG), b);
        const u32 d4 = MAP(A0(SPATIAL_REUSE), HE(4,SU_MU_SPTL_REUSE), a) |
                       MAP(B0(STA_ID), HE(4,MU_STA_ID), u);
        const u32 d5 = HE(5,DATA_BW_RU_ALLOC_242T) | SET(HE(5,GI), gi[cp]) |
                       SET(HE(5,LTF_SIZE), ltf[cp]) |
                       (count <= 4 ? SET(HE(5,NUM_LTF_SYMS), count) : 0) |
                       MAP(A1(PKT_EXT_FACTOR), HE(5,PRE_FEC_PAD), b) |
                       MAP(B0(STA_TXBF), HE(5,TXBF), u) |
                       MAP(A1(PKT_EXT_PE_DISAM), HE(5,PE_DISAMBIG), b);
        const u32 d6 = 2 | MAP(A0(DOPPLER_INDICATION), HE(6,DOPPLER), a) |
                       MAP(A1(TXOP_DURATION), HE(6,TXOP), b);
        const u32 mcs = GET(A0(MCS_OF_SIGB), a);
        u32 f1 = HM(1,SIG_B_DCM_KNOWN) | HM(1,SIG_B_COMP_KNOWN) |
                 HM(1,SIG_B_SYMS_USERS_KNOWN) | MAP(A0(DCM_OF_SIGB), HM(1,SIG_B_DCM), a);
        if (mcs <= 5) f1 |= HM(1,SIG_B_MCS_KNOWN) | SET(HM(1,SIG_B_MCS), mcs);
        if (bw == 0) f1 |= HM(1,CH1_RU_KNOWN);
        const u32 f2 = HM(2,BW_FROM_SIG_A_BW_KNOWN) | HM(2,PUNC_FROM_SIG_A_BW_KNOWN) |
                       SET(HM(2,BW_FROM_SIG_A_BW), width) |
                       SET(HM(2,PUNC_FROM_SIG_A_BW), puncture) |
                       MAP(A0(NUM_SIGB_SYMB), HM(2,SIG_B_SYMS_USERS), a);
        EMIT(d1); EMIT(d2); EMIT(d3); EMIT(d4); EMIT(d5); EMIT(d6);
        EMIT(f1); EMIT(f2); EMIT(bw == 0 ? 0x99 : 0); puts("");
    }
}
#undef A0
#undef A1
#undef B0
#undef HE
#undef HM

#undef MAP
#undef SET

int main(void)
{
    source_vectors();
    destination_vectors();
    status_vectors();
    telemetry_vectors();
    mpdu_vectors();
    header_vectors();
    usig_vectors();
    eht_vectors();
    mru_vectors();
    he_vectors();
    return ferror(stdout) ? 1 : 0;
}
