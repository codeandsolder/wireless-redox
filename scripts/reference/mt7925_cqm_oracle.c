// SPDX-License-Identifier: GPL-2.0-only
// Compile the original pinned CQM programming function.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>

typedef uint8_t u8;
typedef int8_t s8;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#define cpu_to_le16(x) ((uint16_t)(x))
#define MCU_UNI_CMD(x) (x)
#define RSSI_MONITOR 0x41
#define UNI_CMD_RSSI_MONITOR_SET 0

struct mt792x_bss_conf { struct { u8 idx; } mt76; };
struct ieee80211_bss_conf {
    struct mt792x_bss_conf mconf;
    int cqm_rssi_thold;
    unsigned int cqm_rssi_hyst;
};
struct ieee80211_vif {
    struct ieee80211_bss_conf bss_conf;
    struct { bool assoc; } cfg;
};
struct mt792x_dev { int mt76; };

static struct mt792x_bss_conf *mt792x_link_conf_to_mconf(struct ieee80211_bss_conf *conf)
{
    return &conf->mconf;
}

static int mt76_mcu_send_msg(int *dev, int command, const void *payload, size_t len, bool wait)
{
    (void)dev;
    if (command != RSSI_MONITOR || len != 12 || wait)
        abort();
    const u8 *bytes = payload;
    for (size_t i = 0; i < len; ++i)
        if (printf("%02x", bytes[i]) < 0)
            return -1;
    return puts("") < 0 ? -1 : 0;
}

#include "cqm_function.inc"

int main(void)
{
    struct mt792x_dev dev = {0};
    for (int center = INT8_MIN; center <= INT8_MAX; ++center) {
        for (int hyst = 0; hyst <= UINT8_MAX; ++hyst) {
            if (center + hyst > INT8_MAX || center - hyst < INT8_MIN)
                continue;
            for (u8 bss = 0; bss < 4; ++bss) {
                for (int enabled = 0; enabled < 2; ++enabled) {
                    struct ieee80211_vif vif = {
                        .bss_conf = {
                            .mconf = {.mt76 = {.idx = bss}},
                            .cqm_rssi_thold = center,
                            .cqm_rssi_hyst = (unsigned int)hyst,
                        },
                        .cfg = {.assoc = enabled},
                    };
                    if (mt7925_mcu_set_rssimonitor(&dev, &vif))
                        return EXIT_FAILURE;
                }
            }
        }
    }
    return fflush(stdout) == EOF ? EXIT_FAILURE : EXIT_SUCCESS;
}
