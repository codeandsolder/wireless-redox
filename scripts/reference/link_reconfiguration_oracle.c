// SPDX-License-Identifier: GPL-2.0-only
/* Extracted original common/profile geometry and cfg80211 mask check. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <errno.h>
#include <endian.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef u16 __le16;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define le16_to_cpu(x) le16toh(x)
#define u16_get_bits(v, m) (((v) & (m)) / ((m) & -(m)))
#include "reconf-wire.inc"
#include "reconf-functions.inc"
#include "reconf-commands.inc"

static bool masks_ok(u16 valid, u16 add_links, u16 remove)
{
    struct { u16 valid_links; } dev = { valid }, *wdev = &dev;
    struct { u16 rem_links; } req = { remove };
    int err = 0;
#include "reconf-masks.inc"
out:
    return err == 0;
}

int main(void)
{
    printf("U %d %d %d %d %d %d\n", NL80211_CMD_ASSOC_MLO_RECONF,
        WLAN_CATEGORY_PROTECTED_EHT, WLAN_PROTECTED_EHT_ACTION_LINK_RECONFIG_REQ,
        WLAN_PROTECTED_EHT_ACTION_LINK_RECONFIG_RESP, WLAN_EID_EXT_EHT_MULTI_LINK,
        IEEE80211_MLD_MAX_NUM_LINKS);
    for (unsigned control = 0; control <= UINT16_MAX; ++control) {
        u8 data[18] = { control & 255, control >> 8 };
        printf("G %u", control);
        for (unsigned len = 0; len <= sizeof(data); ++len) {
            unsigned common = 0, profile = 0;
            for (unsigned info = 0; info <= 18; ++info) {
                data[2] = info;
                common |= (unsigned)ieee80211_mle_type_ok(data, IEEE80211_ML_CONTROL_TYPE_RECONF, len) << info;
                profile |= (unsigned)ieee80211_mle_reconf_sta_prof_size_ok(data, len) << info;
            }
            printf(" %05x:%05x", common, profile);
        }
        putchar('\n');
    }
    for (unsigned valid = 0; valid < 32; ++valid)
        for (unsigned add = 0; add < 32; ++add)
            for (unsigned remove = 0; remove < 32; ++remove)
                printf("M %u %u %u %u\n", valid, add, remove, masks_ok(valid, add, remove));
    return ferror(stdout) ? 1 : 0;
}
