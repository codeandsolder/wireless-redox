// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdio.h>
#include "constants.inc"
#include "uapi.inc"

/* Minimal enclosing objects for the unmodified Linux projection. */
static int smps(uint8_t raw)
{
    struct {
        struct { struct { struct { uint8_t smps_control; } ht_smps; } action; } u;
    } frame = { .u.action.ht_smps.smps_control = raw }, *mgmt = &frame;
    enum ieee80211_smps_mode smps_mode;
#include "smps-switch.inc"
    return ieee80211_smps_mode_to_smps_mode(smps_mode);
invalid:
    return -1;
}

enum {
    IEEE80211_STA_RX_BW_20, IEEE80211_STA_RX_BW_40,
    IEEE80211_STA_RX_BW_80, IEEE80211_STA_RX_BW_160,
};

static void vht(uint8_t opmode)
{
    /* The native decoder rejects reserved width encodings, whereas Linux
     * ignores the inconsistent wide bit. BF is not ordinary RX NSS.
     * Compare the common, admitted projection only. */
    unsigned width = opmode & 7;
    if ((opmode & IEEE80211_OPMODE_NOTIF_RX_NSS_TYPE_BF) ||
        (width > 3 && width != 6))
        return;
    uint8_t nss;
    struct { unsigned op_mode_bw; } state = {0}, *link_sta = &state;
#include "nss.inc"
#include "width-switch.inc"
    printf("V %u %u %u\n", opmode, nss, link_sta->op_mode_bw);
}

int main(void)
{
    for (unsigned raw = 0; raw < 256; ++raw)
        printf("S %u %d\n", raw, smps(raw));
    for (unsigned raw = 0; raw < 256; ++raw)
        vht(raw);
    return 0;
}
