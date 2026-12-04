// SPDX-License-Identifier: GPL-2.0-only
// Compile the original hash-checked HIF command encoder.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint8_t u8;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#define cpu_to_le16(x) ((uint16_t)(x))
#define MCU_UNI_CMD(x) 7

struct mt76_dev { u8 interface; };
static bool mt76_is_mmio(struct mt76_dev *dev) { return dev->interface == 2; }
static bool mt76_is_usb(struct mt76_dev *dev) { return dev->interface == 1; }
static bool mt76_is_sdio(struct mt76_dev *dev) { return dev->interface == 0; }
static int mt76_mcu_send_msg(struct mt76_dev *dev, int cmd, const void *buf,
                            size_t len, bool wait)
{
    if (cmd != 7 || wait || len != 16 || ((const u8 *)buf)[0] != dev->interface)
        return -1;
    return fwrite(buf, len, 1, stdout) == 1 ? 0 : -1;
}

#include "helpers.inc"

int main(void)
{
    for (u8 interface=0; interface<3; ++interface) {
        struct mt76_dev dev = { .interface=interface };
        for (u8 suspend=0; suspend<2; ++suspend) {
            if (mt76_connac_mcu_set_hif_suspend(&dev, suspend, false))
                return EXIT_FAILURE;
        }
    }
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
