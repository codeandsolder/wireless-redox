// SPDX-License-Identifier: GPL-2.0-only
// Compile original pinned Linux FTM layout and classification functions.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
#include <endian.h>

typedef uint8_t u8;
typedef uint16_t __le16;
#define ETH_ALEN 6
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define struct_group(name, ...) union { struct { __VA_ARGS__ }; struct { __VA_ARGS__ } name; }
#define cpu_to_le16(x) htole16(x)
#define offsetofend(type, member) (offsetof(type, member) + sizeof(((type *)0)->member))
struct sk_buff { u8 *data; size_t len; };
#include "definitions.inc"
#include "mgmt.inc"
#include "predicates.inc"

_Static_assert(IEEE80211_MIN_ACTION_SIZE(ftm) == 44, "FTM fixed layout");

static void emit(struct ieee80211_mgmt *mgmt, size_t len)
{
    u8 *bytes = (u8 *)mgmt;
    struct sk_buff skb = { .data = bytes, .len = len };
    printf("%zu ", len);
    for (size_t i = 0; i < len; ++i)
        printf("%02x", bytes[i]);
    if (!len)
        printf("-");
    bool accepted = ieee80211_is_ftm(&skb);
    printf(" %d", accepted);
    if (accepted) {
        uint64_t tod = 0, toa = 0;
        for (unsigned i = 0; i < 6; ++i) {
            tod |= (uint64_t)mgmt->u.action.ftm.tod[i] << (8 * i);
            toa |= (uint64_t)mgmt->u.action.ftm.toa[i] << (8 * i);
        }
        printf(" %u %u %" PRIu64 " %" PRIu64 " %u %u",
            mgmt->u.action.ftm.dialog_token, mgmt->u.action.ftm.follow_up,
            tod, toa, le16toh(mgmt->u.action.ftm.tod_error),
            le16toh(mgmt->u.action.ftm.toa_error));
    }
    puts("");
}

int main(void)
{
    struct ieee80211_mgmt mgmt = {0};
    mgmt.u.action.ftm.follow_up = 1;
    const u8 categories[] = {0, 4, 9};
    const u8 actions[] = {0, 32, 33};
    // Canonical version-zero, unfragmented, no-HTC headers only.
    for (unsigned fc = 0; fc < 256; fc += 4) {
        mgmt.frame_control = htole16(fc);
        for (size_t c = 0; c < sizeof(categories); ++c) {
            mgmt.u.action.category = categories[c];
            for (size_t a = 0; a < sizeof(actions); ++a) {
                mgmt.u.action.action_code = actions[a];
                for (size_t len = 0; len <= sizeof(mgmt); ++len)
                    emit(&mgmt, len);
            }
        }
    }

    mgmt.frame_control = htole16(IEEE80211_STYPE_ACTION);
    mgmt.u.action.category = WLAN_CATEGORY_PUBLIC;
    mgmt.u.action.action_code = WLAN_PUB_ACTION_FTM_RESPONSE;
    // Vary every possible error word and both timestamp byte lanes.
    uint64_t state = 0x123456789abc;
    for (unsigned word = 0; word <= UINT16_MAX; ++word) {
        mgmt.u.action.ftm.dialog_token = word & 255;
        mgmt.u.action.ftm.follow_up = (word % 255) + 1;
        mgmt.u.action.ftm.tod_error = htole16(word);
        mgmt.u.action.ftm.toa_error = htole16(UINT16_MAX - word);
        for (unsigned i = 0; i < 6; ++i) {
            state = state * UINT64_C(6364136223846793005) + 1;
            mgmt.u.action.ftm.tod[i] = state >> 56;
            mgmt.u.action.ftm.toa[i] = state >> 48;
        }
        emit(&mgmt, sizeof(mgmt));
    }
    return 0;
}
