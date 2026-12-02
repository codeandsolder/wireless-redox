// SPDX-License-Identifier: GPL-2.0-only
// Harness for hash-checked upstream vendor firmware mode helpers.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint8_t u8;
typedef uint32_t u32;
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define FIELD_GET(mask, value) (((uint32_t)(value) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, value) (((uint32_t)(value) << __builtin_ctz(mask)) & (mask))
#define dev_err(dev, ...) do { (void)(dev); abort(); } while (0)
struct mt76_dev { int dev; };
static bool is_connac2(const struct mt76_dev *dev) { (void)dev; return false; }
static bool is_connac3(const struct mt76_dev *dev) { (void)dev; return true; }

#include "definitions.inc"
#include "helpers.inc"

static void emit(u32 value)
{
    for (unsigned int i = 0; i < 4; ++i)
        if (putchar((int)((value >> (i * 8)) & 255U)) == EOF)
            abort();
}

int main(void)
{
    struct mt76_dev dev = {0};
    for (unsigned int features = 0; features <= 255; ++features)
        emit(mt76_connac_mcu_gen_dl_mode(&dev, (u8)features, false));
    for (u32 kind = 0; kind < 3; ++kind)
        for (u32 low = 0; low <= 255; ++low)
            emit(mt76_connac2_get_data_mode(&dev, (kind << 24) | low));
    emit(mt76_connac2_get_data_mode(&dev, UINT32_MAX));
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
