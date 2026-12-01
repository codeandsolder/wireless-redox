/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile the original Wi-Fi 7 CE descriptor helpers from pinned source. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef u32 __le32;
typedef u64 dma_addr_t;
#define __packed __attribute__((packed))
#define BIT(x) (UINT32_C(1) << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define le32_encode_bits(v, m) htole32(((u32)(v) << __builtin_ctz(m)) & (m))
#define le32_get_bits(v, m) ((le32toh(v) & (m)) >> __builtin_ctz(m))
#define cpu_to_le32(v) htole32(v)
#define READ_ONCE(v) (v)

#include "ce_definitions.inc"
#include "ce_helpers.inc"

int main(void)
{
    for (u32 index = 0; index < 131072; index++) {
        u32 length = 1 + index % 65535;
        u64 address = ((u64)(index & 255) << 32) | (index * UINT32_C(65521));
        if (index & 256)
            address = (UINT64_C(1) << 40) - length - (index & 127);
        struct hal_ce_srng_src_desc src;
        struct hal_ce_srng_dest_desc dst;
        struct hal_ce_srng_dst_status_desc status;
        memset(&src, 0xa5, sizeof(src));
        memset(&dst, 0x5a, sizeof(dst));
        ath12k_wifi7_hal_ce_src_set_desc(&src, address, length, index & 65535, (index >> 16) & 1);
        ath12k_wifi7_hal_ce_dst_set_desc(&dst, address);
        status.flags = htole32(index * UINT32_C(0x9e3779b9));
        status.toeplitz_hash0 = htole32(index ^ UINT32_C(0x12345678));
        status.toeplitz_hash1 = htole32(~index);
        status.meta_info = htole32(index * 17);
        u32 completed = htole32(ath12k_wifi7_hal_ce_dst_status_get_length(&status));
        if (fwrite(&src, sizeof(src), 1, stdout) != 1 ||
            fwrite(&dst, sizeof(dst), 1, stdout) != 1 ||
            fwrite(&completed, sizeof(completed), 1, stdout) != 1 ||
            fwrite(&status, sizeof(status), 1, stdout) != 1)
            return 1;
    }
    return fflush(stdout) == EOF;
}
