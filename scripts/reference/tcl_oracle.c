/* SPDX-License-Identifier: GPL-2.0-only */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t dma_addr_t;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define BIT(x) (UINT32_C(1) << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define le32_encode_bits(v, m) htole32(((u32)(v) << __builtin_ctz(m)) & (m))
#define cpu_to_le32(v) htole32(v)
#define lower_32_bits(v) ((u32)(v))
#define upper_32_bits(v) ((u32)((v) >> 32))
#define ATH12K_TX_EXT_MAX_FRAGS 5
#define TCPHDR_CWR 128
#define TCPHDR_FIN 1
#define TCPHDR_PSH 8
#include "tcl_defs.inc"
struct ath12k_base { int unused; };
struct ath12k_wifi7_tso_layout {
    unsigned int hdr_len, l2_len, ip_off, mss, count;
    u32 seq;
    u16 flags, ip_id;
    bool fixed_id, accecn;
};
#include "tcl_helpers.inc"
_Static_assert(sizeof(struct hal_tcl_data_cmd) == 32, "TCL stride");
_Static_assert(sizeof(struct hal_tx_msdu_ext_desc) == 72, "extension stride");

static int emit(const void *p, size_t n)
{
    return fwrite(p, n, 1, stdout) != 1;
}

int main(void)
{
    struct ath12k_base ab = {0};
    for (u32 i = 0; i < 65536; i++) {
        struct hal_tcl_data_cmd cmd = {0};
        struct hal_tx_info ti = {
            .paddr = ((uint64_t)(i & 255) << 32) | (i * 4096 + 128),
            .desc_id = (i * 17) & 0xfffff,
            .rbm_id = i & 15, .bank_id = (i >> 2) & 63,
            .type = i & 1, .meta_data_flags = i,
            .data_len = 72 + (i % 2048), .pkt_offset = i & 1 ? 0 : (i >> 1) & 511,
            .flags0 = ((i >> 3) & 63) << 16,
            .flags1 = BIT(0) | BIT(1) | (((i >> 4) & 3) << 2) |
                (((i >> 6) & 1) << 8) | (((i >> 7) & 3) << 11),
            .tid = (i >> 3) & 15, .lmac_id = (i >> 5) & 3, .vdev_id = i >> 8,
            .bss_ast_idx = i, .bss_ast_hash = (i >> 5) & 15,
            .lookup_override = i & 2,
        };
        ath12k_wifi7_hal_tx_cmd_desc_setup(&ab, &cmd, &ti);
        if (emit(&cmd, sizeof(cmd))) return 1;
    }
    for (u32 i = 0; i < 8192; i++) {
        struct hal_tx_msdu_ext_desc ext = {0};
        for (u32 j = 0; j < 1 + i % 6; j++)
            ath12k_wifi7_hal_tx_ext_set_buffer(&ext.buf[j],
                ((uint64_t)((i+j)&255) << 32) | (i*4096 + j*256), 1 + (i+j)%65535);
        if (i & 1)
            ext.buf[0].info1 |= le32_encode_bits(1, HAL_TX_MSDU_EXT_INFO1_EXTN_OVERRIDE) |
                le32_encode_bits((i>>1)&3, HAL_TX_MSDU_EXT_INFO1_ENCAP_TYPE) |
                le32_encode_bits((i>>3)%12, HAL_TX_MSDU_EXT_INFO1_ENCRYPT_TYPE);
        if (emit(&ext, sizeof(ext))) return 1;
    }
    for (u32 i = 0; i < 8192; i++) {
        bool v6 = i & 1;
        u32 network = 14 + 4*((i>>3)&3);
        u32 transport = network + (v6 ? 40 : 20 + 4*((i>>5)&3));
        u32 end = transport + 20 + 4*((i>>7)&3);
        u32 mss = 64 + (i%1400);
        struct ath12k_wifi7_tso_layout l = {
            .hdr_len=end,.l2_len=network,.ip_off=v6 ? transport : network,
            .mss=mss,.count=3,.seq=UINT32_MAX-i,.flags=i&511,
            .ip_id=v6 ? 0 : 65535-i,.fixed_id=v6 || (i&2),.accecn=i&4,
        };
        dma_addr_t header = 0x100000 + ((8-end%8)%8);
        for (u32 j=0; j<3; j++) {
            struct hal_tx_msdu_ext_desc ext={0};
            u32 len=j==2 ? mss-1 : mss;
            ath12k_wifi7_tso_encode(&ext,&l,j,j*mss,len,header);
            ath12k_wifi7_hal_tx_ext_set_buffer(&ext.buf[1],0x200000+end+j*mss,len);
            if (emit(&ext,sizeof(ext))) return 1;
        }
    }
    return ferror(stdout) ? 1 : 0;
}
