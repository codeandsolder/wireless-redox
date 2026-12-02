// SPDX-License-Identifier: GPL-2.0-only
// Userspace harness for the exact upstream MT7925 MCU TX function.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t __le16;
typedef uint32_t __le32;
typedef uint32_t u32;
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define BIT(n) (1U << (n))
#define GENMASK(h, l) ((UINT32_MAX >> (31 - (h))) & (UINT32_MAX << (l)))
#define FIELD_PREP(mask, value) (((uint32_t)(value) << __builtin_ctz(mask)) & (mask))
#define FIELD_GET(mask, value) (((uint32_t)(value) & (mask)) >> __builtin_ctz(mask))
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This oracle requires a little-endian host"
#endif
#define cpu_to_le16(x) ((uint16_t)(x))
#define cpu_to_le32(x) ((uint32_t)(x))
#define HZ 1000

struct mt76_dev {
    struct { unsigned int timeout, msg_seq; } mcu;
};
struct sk_buff {
    unsigned int len;
    uint32_t head[16];
};
static void *skb_push(struct sk_buff *skb, unsigned int len)
{
    if (len > sizeof(skb->head))
        abort();
    skb->len += len;
    return skb->head;
}

#include "definitions.inc"
#include "helpers.inc"

_Static_assert(sizeof(struct mt76_connac2_mcu_txd) == 64, "legacy layout");
_Static_assert(sizeof(struct mt76_connac2_mcu_uni_txd) == 48, "unified layout");
_Static_assert(sizeof(struct mt7925_mcu_rxd) == 44, "RX layout");

static void emit(unsigned int cmd, unsigned int initial, unsigned int payload)
{
    struct mt76_dev dev = { .mcu.msg_seq = initial };
    struct sk_buff skb = { .len = payload };
    int sequence = -1;
    if (mt7925_mcu_fill_message(&dev, &skb, (int)cmd, &sequence))
        abort();
    const unsigned int length = skb.len - payload;
    if (putchar(sequence) == EOF || putchar((int)length) == EOF ||
        fwrite(skb.head, 1, length, stdout) != length)
        abort();
}

int main(void)
{
    // All command IDs; all four-bit sequence counter states; zero, odd
    // and maximum representable payload. Legacy CE and extended variants
    // exercise both operations and destinations.
    for (unsigned int id = 0; id < 256; ++id) {
        for (unsigned int initial = 0; initial < 16; ++initial) {
            for (unsigned int mode = 0; mode < 12; ++mode) {
                unsigned int cmd;
                unsigned int limit;
                if (mode < 2) {
                    cmd = id | __MCU_CMD_FIELD_UNI;
                    if (mode == 0)
                        cmd |= __MCU_CMD_FIELD_QUERY;
                    limit = 65535 - 48;
                } else {
                    unsigned int kind = (mode - 2) % 5;
                    cmd = id;
                    if (mode >= 7)
                        cmd |= __MCU_CMD_FIELD_WA;
                    if (kind == 1 || kind == 2)
                        cmd |= __MCU_CMD_FIELD_CE;
                    if (kind == 3 || kind == 4)
                        cmd |= ((id % 255 + 1) << 8);
                    if (kind == 1 || kind == 3)
                        cmd |= __MCU_CMD_FIELD_QUERY;
                    limit = 65535 - 64;
                }
                emit(cmd, initial, 0);
                emit(cmd, initial, 17);
                emit(cmd, initial, limit);
            }
        }
    }
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
