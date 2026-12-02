// SPDX-License-Identifier: GPL-2.0-only
// Harness for hash-checked upstream TXP and RX drop helpers.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint16_t u16;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint32_t u32;
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define FIELD_GET(mask, value) (((uint32_t)(value) & (mask)) >> __builtin_ctz(mask))
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This oracle requires a little-endian host"
#endif
#define cpu_to_le16(x) ((uint16_t)(x))
#define cpu_to_le32(x) ((uint32_t)(x))

struct mt76_dev { u32 chip; };
struct mt76_tx_info {
    int nbuf;
    struct { u32 addr, len; } buf[5];
};
static bool is_mt7663(const struct mt76_dev *dev) { return dev->chip == 0x7663; }
static bool is_connac2(const struct mt76_dev *dev) { return dev->chip == 0x7921; }
static bool is_connac3(const struct mt76_dev *dev) { return dev->chip == 0x7925; }

#include "definitions.inc"
#include "helpers.inc"

_Static_assert(sizeof(struct mt76_connac_hw_txp) == 32, "TXP layout");

int main(void)
{
    struct mt76_dev dev = { .chip = 0x7925 };
    for (u32 token = 0; token < 8192; ++token) {
        for (int count = 1; count <= 4; ++count) {
            struct mt76_tx_info info = { .nbuf = count + 1 };
            struct mt76_connac_hw_txp txp = {0};
            for (int i = 0; i < count; ++i) {
                info.buf[i + 1].addr = 0x12340000U + (u32)i * 0x10000000U + token;
                info.buf[i + 1].len = (token + 1031U * (u32)i) % 4095 + 1;
            }
            mt76_connac_write_hw_txp(&dev, &info, &txp, token);
            if (info.nbuf != 1 || info.buf[0].len != 64 ||
                fwrite(&txp, 1, sizeof(txp), stdout) != sizeof(txp))
                abort();
        }
    }
    for (u32 flags = 0; flags < 16; ++flags)
        for (u32 reason = 0; reason < 16; ++reason)
            for (u32 frag = 0; frag < 2; ++frag) {
                bool drop = false;
                u32 ctrl = BIT(31) | (512U << 16) | ((flags & 1) << 7) | ((flags & 14) << 11);
                mt76_dma_should_drop_buf(&drop, ctrl, reason << 12, frag << 9);
                if (putchar(drop) == EOF)
                    abort();
            }
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
