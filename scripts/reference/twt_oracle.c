// SPDX-License-Identifier: GPL-2.0-only
/* Original packed IEEE fields, setup commands and mt7915 admission geometry.
 * The shared native owner deliberately does not pretend every adapter has
 * mt7915's subset of qualified capabilities. */
#include <endian.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint64_t u64;
typedef u16 __le16;
typedef u64 __le64;
#define __packed __attribute__((packed))
#define BIT(n) (1UL << (n))
#define GENMASK(h, l) (((1UL << ((h) - (l) + 1)) - 1) << (l))
#define FIELD_GET(mask, value) (((value) & (mask)) / ((mask) & -(mask)))
#define cpu_to_le16(x) htole16(x)
#define le16_to_cpu(x) le16toh(x)
#include "twt-wire.inc"
#include "twt-mt7915.inc"

static void transcript(u16 raw, u8 control)
{
    struct ieee80211_twt_params params = {
        .req_type = htole16(raw),
        .twt = htole64(UINT64_C(0x1122334455667788) ^ ((u64)raw << 16)),
        .min_twt_dur = raw % 255 + 1,
        .mantissa = htole16(raw % 4096 + 1),
        .channel = 0,
    };
    u8 body[2 + sizeof(struct ieee80211_twt_setup) + sizeof(params)] = {
        WLAN_CATEGORY_S1G, WLAN_S1G_TWT_SETUP,
    };
    struct ieee80211_twt_setup *setup = (void *)&body[2];
    setup->dialog_token = (u8)raw;
    setup->element_id = WLAN_EID_S1G_TWT;
    setup->length = sizeof(setup->control) + sizeof(params);
    setup->control = control;
    memcpy(setup->params, &params, sizeof(params));

    const u64 interval = (u64)le16toh(params.mantissa) <<
        FIELD_GET(IEEE80211_TWT_REQTYPE_WAKE_INT_EXP, raw);
    const u64 duration = (u64)params.min_twt_dur *
        (control & IEEE80211_TWT_CONTROL_WAKE_DUR_UNIT ? 1024 : 256);
    printf("%u %u %u %lu %u %u %u %lu %lu %u %" PRIu64 " %" PRIu64 " %u",
        (unsigned)raw, (unsigned)control,
        !!(raw & IEEE80211_TWT_REQTYPE_REQUEST),
        FIELD_GET(IEEE80211_TWT_REQTYPE_SETUP_CMD, raw),
        !!(raw & IEEE80211_TWT_REQTYPE_TRIGGER),
        !!(raw & IEEE80211_TWT_REQTYPE_IMPLICIT),
        !!(raw & IEEE80211_TWT_REQTYPE_FLOWTYPE),
        FIELD_GET(IEEE80211_TWT_REQTYPE_FLOWID, raw),
        FIELD_GET(IEEE80211_TWT_REQTYPE_WAKE_INT_EXP, raw),
        !!(raw & IEEE80211_TWT_REQTYPE_PROTECTION),
        interval, duration, !mt7915_mac_check_twt_req(setup));
    for (size_t i = 0; i < sizeof(body); ++i)
        printf(" %02x", body[i]);
    putchar('\n');
}

int main(void)
{
    _Static_assert(sizeof(struct ieee80211_twt_params) == 14, "packed TWT fields");
    _Static_assert(sizeof(struct ieee80211_twt_setup) == 4, "packed setup header");
    for (unsigned raw = 0; raw <= UINT16_MAX; ++raw) {
        transcript((u16)raw, IEEE80211_TWT_CONTROL_RX_DISABLED);
        transcript((u16)raw, IEEE80211_TWT_CONTROL_RX_DISABLED |
                              IEEE80211_TWT_CONTROL_WAKE_DUR_UNIT);
    }
    for (unsigned id = 0; id < 8; ++id)
        printf("T %02x %02x %02x\n", WLAN_CATEGORY_S1G, WLAN_S1G_TWT_TEARDOWN, id);
    return ferror(stdout) ? 1 : 0;
}
