/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint64_t __le64;
#define ETH_ALEN 6
#define __packed __attribute__((packed))
#define BIT(n) (UINT32_C(1) << (n))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define le16_get_bits(value, mask) ((le16toh(value) & (mask)) >> __builtin_ctz(mask))
#define le32_get_bits(value, mask) ((le32toh(value) & (mask)) >> __builtin_ctz(mask))
#define le64_get_bits(value, mask) ((le64toh(value) & (mask)) >> __builtin_ctz(mask))
#define __le16_to_cpu(value) le16toh(value)
#define __le32_to_cpu(value) le32toh(value)
#define hweight8(value) __builtin_popcount((u8)(value))
#include "compact_definitions.inc"
struct hal_rx_desc {
    union { struct hal_rx_desc_qcn9274_compact qcn9274_compact; } u;
} __packed;
#include "compact_helpers.inc"
_Static_assert(sizeof(struct hal_rx_desc_qcn9274_compact) == 128, "compact prefix");
_Static_assert(offsetof(struct hal_rx_desc_qcn9274_compact, mpdu_start) == 48, "MPDU prefix");
static u32 next_word(u32 *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}
static void randomize(struct hal_rx_desc *desc, u32 *state)
{
    for (size_t offset = 0; offset < sizeof(*desc); offset += 4) {
        u32 word = htole32(next_word(state));
        memcpy((u8 *)desc + offset, &word, sizeof(word));
    }
}
static void row(u32 *fields, size_t count)
{
    for (size_t i = 0; i < count; i++) fields[i] = htole32(fields[i]);
    if (fwrite(fields, sizeof(*fields), count, stdout) != count)
        return;
}
int main(void)
{
    u32 config[] = {
        ath12k_hal_get_rx_desc_size_qcn9274(),
        ath12k_hal_rx_desc_get_mpdu_start_offset_qcn9274(),
        ath12k_hal_rx_desc_get_msdu_end_offset_qcn9274(),
        ath12k_hal_rx_mpdu_start_wmask_get_qcn9274(),
        ath12k_hal_rx_msdu_end_wmask_get_qcn9274()
    };
    row(config, sizeof(config) / sizeof(config[0]));
    u32 random = 0xc36a984d;
    for (unsigned int i = 0; i < 65536; i++) {
        struct hal_rx_desc first, last;
        randomize(&first, &random);
        randomize(&last, &random);
        last.u.qcn9274_compact.msdu_end.info14 |= htole32(RX_MSDU_END_INFO14_MSDU_DONE);
        struct hal_rx_desc_data data = {0};
        ath12k_hal_extract_rx_desc_data_qcn9274(&data, &first, &last);
        u32 fields[] = {
            data.msdu_done, data.msdu_len, data.l3_pad_bytes, data.is_first_msdu,
            data.is_last_msdu, data.enctype, data.decap_type, data.mesh_ctrl_present,
            data.seq_ctl_valid, data.fc_valid, data.is_from_ds, data.is_to_ds,
            data.seq_no, data.sgi, data.rate_mcs, data.bw, data.phy_meta_data,
            data.pkt_type, data.nss, data.tid, data.peer_id, data.addr2_present,
            data.is_mcbc, data.l4_csum_fail, data.ip_csum_fail, data.is_decrypted,
            data.err_bitmap, ath12k_hal_rx_desc_get_msdu_src_link_qcn9274(&last),
            ath12k_hal_rx_desc_get_mpdu_ppdu_id_qcn9274(&first),
        };
        row(fields, sizeof(fields) / sizeof(fields[0]));
        if (fwrite(data.addr2, ETH_ALEN, 1, stdout) != 1)
            return 1;
    }
    return ferror(stdout) ? 1 : 0;
}
