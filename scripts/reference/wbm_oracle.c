/* SPDX-License-Identifier: GPL-2.0-only */
/* Original Wave 7 terminal predicate and upstream cookie/descriptor fields. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define __le32 u32
#define __packed __attribute__((packed))
#define BIT(n) (UINT32_C(1) << (n))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define le32_get_bits(value, mask) ((le32toh(value) & (mask)) >> __builtin_ctz(mask))
#define u32_get_bits(value, mask) (((value) & (mask)) >> __builtin_ctz(mask))
#define ath12k_warn(...) ((void)0)

#include "wbm_definitions.inc"

struct ath12k_dp { void *ab; };
struct ath12k_tx_completion_stats {
    u32 tx_wbm_rel_source[HAL_WBM_REL_SRC_MODULE_MAX];
    u32 tqm_rel_reason[MAX_TQM_RELEASE_REASON];
    u32 fw_tx_status[MAX_FW_TX_STATUS];
};

#include "wbm_helpers.inc"

static u32 next_word(u32 *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

int main(void)
{
    struct ath12k_dp dp = {0};
    struct ath12k_tx_completion_stats stats = {0};
    for (unsigned int src = 0; src < 8; src++)
        for (unsigned int status = 0; status < 16; status++)
            printf("%u\n", ath12k_wifi7_tx_completion_is_release(&dp, &stats, src, status));
    for (unsigned int i = 0; i < ARRAY_SIZE(stats.tx_wbm_rel_source); i++)
        printf("%u\n", stats.tx_wbm_rel_source[i]);
    for (unsigned int i = 0; i < ARRAY_SIZE(stats.tqm_rel_reason); i++)
        printf("%u\n", stats.tqm_rel_reason[i]);
    for (unsigned int i = 0; i < ARRAY_SIZE(stats.fw_tx_status); i++)
        printf("%u\n", stats.fw_tx_status[i]);

    for (unsigned int ppt = 0; ppt < 2048; ppt++)
        for (unsigned int spt = 0; spt < ATH12K_MAX_SPT_ENTRIES; spt++) {
            u32 cookie = ath12k_dp_cc_cookie_gen(ppt, spt);
            u32 info = htole32((cookie << 12) | 0xabc);
            u32 value[3] = {
                htole32(le32_get_bits(info, BUFFER_ADDR_INFO1_SW_COOKIE)),
                htole32(u32_get_bits(cookie, ATH12K_DP_CC_COOKIE_PPT)),
                htole32(u32_get_bits(cookie, ATH12K_DP_CC_COOKIE_SPT)),
            };
            if (fwrite(value, sizeof(value), 1, stdout) != 1)
                return 1;
        }

    /* Exercise the actual packed fields, including FW/TQM overlay differences. */
    u32 random = 0xc36a984d;
    for (unsigned int i = 0; i < 8192; i++) {
        u32 words[8];
        for (unsigned int j = 0; j < ARRAY_SIZE(words); j++)
            words[j] = htole32(next_word(&random));
        struct hal_wbm_completion_ring_tx desc;
        memcpy(&desc, words, sizeof(desc));
        u32 src = le32_get_bits(desc.info0, HAL_WBM_COMPL_TX_INFO0_REL_SRC_MODULE);
        u32 reason = le32_get_bits(desc.info0, HAL_WBM_COMPL_TX_INFO0_TQM_RELEASE_REASON);
        u32 cc_done = le32_get_bits(desc.info0, HAL_WBM_COMPL_TX_INFO0_CC_DONE);
        u32 cookie = le32_get_bits(desc.info0, HAL_WBM_COMPL_TX_INFO0_SW_COOKIE_LO) |
            (le32_get_bits(desc.info3, HAL_WBM_COMPL_TX_INFO3_SW_COOKIE_HI) << 12);
        printf("%u %u %u %u %u ", src, reason, cc_done, cookie,
               le32_get_bits(desc.info0, HAL_WBM_COMPL_TX_INFO0_WBM_INTERNAL_ERROR));
        if (cc_done)
            printf("%u %u ", le32toh(desc.buf_va_hi), le32toh(desc.buf_va_lo));
        else
            printf("0 %u ", le32_get_bits(desc.buf_va_hi, BUFFER_ADDR_INFO1_SW_COOKIE));
        if (src == HAL_WBM_REL_SRC_MODULE_TQM) {
            printf("%u %u %u %u %u %u %u %u %u %u ",
                   le32_get_bits(desc.info1, HAL_WBM_COMPL_TX_INFO1_TQM_STATUS_NUMBER),
                   le32_get_bits(desc.info1, HAL_WBM_COMPL_TX_INFO1_TRANSMIT_COUNT),
                   le32_get_bits(desc.info1, HAL_WBM_COMPL_TX_INFO1_SW_REL_DETAILS_VALID),
                   le32_get_bits(desc.info2, HAL_WBM_COMPL_TX_INFO2_ACK_FRAME_RSSI),
                   le32_get_bits(desc.info2, HAL_WBM_COMPL_TX_INFO2_FIRST_MSDU),
                   le32_get_bits(desc.info2, HAL_WBM_COMPL_TX_INFO2_LAST_MSDU),
                   le32_get_bits(desc.info2, HAL_WBM_COMPL_TX_INFO2_FW_TX_NOTIF_FRAME),
                   le32_get_bits(desc.info2, HAL_WBM_COMPL_TX_INFO2_BUFFER_TIMESTAMP),
                   le32_get_bits(desc.info3, HAL_WBM_COMPL_TX_INFO3_PEER_ID),
                   le32_get_bits(desc.info3, HAL_WBM_COMPL_TX_INFO3_TID));
            u32 valid = le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_VALID);
            printf("%u ", valid);
            if (valid)
                printf("%u %u %u %u %u %u %u %u %u ",
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_BW),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_PKT_TYPE),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_STBC),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_LDPC),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_SGI),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_MCS),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_OFDMA_TX),
                       le32_get_bits(desc.rate_stats.info0, HAL_TX_RATE_STATS_INFO0_TONES_IN_RU),
                       le32toh(desc.rate_stats.tsf));
        } else if (src == HAL_WBM_REL_SRC_MODULE_FW) {
            printf("%u %u %u %u ",
                   le32_get_bits(desc.info1, HTT_TX_WBM_COMP_INFO1_REINJECT_REASON),
                   le32_get_bits(desc.info1, HTT_TX_WBM_COMP_INFO1_EXCEPTION_FRAME),
                   le32_get_bits(desc.info2, HTT_TX_WBM_COMP_INFO2_ACK_RSSI),
                   le32_get_bits(desc.info3, HAL_WBM_COMPL_TX_INFO3_PEER_ID));
        }
        putchar('\n');
    }
    return ferror(stdout) ? 1 : 0;
}
