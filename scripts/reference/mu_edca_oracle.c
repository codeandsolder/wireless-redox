// SPDX-License-Identifier: GPL-2.0-only
/* Pinned Linux HE MU element and MLME projection; hardware I/O is stubbed. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
#define __packed __attribute__((packed))
#include "structs.inc"
enum {
#include "eid.inc"
};
enum { IEEE80211_CONN_MODE_HE = 1 };
enum { IEEE80211_AC_VO, IEEE80211_AC_VI, IEEE80211_AC_BE, IEEE80211_AC_BK, IEEE80211_NUM_ACS };
#define BIT(n) (1U << (n))
#define IEEE80211_STA_UAPSD_ENABLED BIT(0)
#define IEEE80211_WMM_IE_STA_QOSINFO_AC_BK BIT(0)
#define IEEE80211_WMM_IE_STA_QOSINFO_AC_BE BIT(1)
#define IEEE80211_WMM_IE_STA_QOSINFO_AC_VI BIT(2)
#define IEEE80211_WMM_IE_STA_QOSINFO_AC_VO BIT(3)
#define link_info(...) ((void)0)
struct ieee80211_tx_queue_params {
    u16 txop, cw_min, cw_max;
    u8 aifs;
    bool acm, uapsd, mu_edca;
    struct ieee80211_he_mu_edca_param_ac_rec mu_edca_param_rec;
};
struct ieee80211_if_managed { unsigned int flags; u8 uapsd_queues; };
struct ieee80211_sub_if_data { struct { struct ieee80211_if_managed mgd; } u; unsigned int wmm_acm; };
struct ieee80211_link_data {
    struct ieee80211_sub_if_data *sdata;
    struct { struct { int wmm_last_param_set, mu_edca_last_param_set; } mgd; } u;
    struct ieee80211_tx_queue_params tx_conf[IEEE80211_NUM_ACS];
};
struct ieee80211_local { struct { bool conf_tx; } *ops; struct { int queues; } hw; };
static u16 ecw2cw(u8 ecw) { return (1U << ecw) - 1; }
static u16 get_unaligned_le16(const u8 *p) { return (u16)(p[0] | p[1] << 8); }
static void ieee80211_regulatory_limit_wmm_params(struct ieee80211_sub_if_data *s, struct ieee80211_tx_queue_params *p, int ac) {
    (void)s; (void)p; (void)ac;
}
#include "wmm.inc"
struct ieee802_11_elems { const struct ieee80211_mu_edca_param_set *mu_edca_param_set; };
static const struct ieee80211_mu_edca_param_set *parse(const void *data, size_t len, unsigned int mode) {
    struct ieee802_11_elems storage = {0}, *elems = &storage;
    struct { unsigned int mode; } p = {mode}, *params = &p;
    bool calc_crc = false;
    switch (WLAN_EID_EXT_HE_MU_EDCA) {
#include "case.inc"
    }
    (void)calc_crc;
    return elems->mu_edca_param_set;
}
int main(void) {
    unsigned int he, len;
    while (scanf("%u %u", &he, &len) == 2) {
        u8 data[13] = {0};
        if (len > sizeof(data)) return 2;
        for (unsigned int i = 0; i < len; i++) {
            unsigned int value;
            if (scanf("%u", &value) != 1 || value > 255) return 2;
            data[i] = value;
        }
        const struct ieee80211_mu_edca_param_set *mu = parse(data, len, he);
        struct ieee80211_sub_if_data sdata = {0};
        struct ieee80211_link_data link = { .sdata = &sdata, .u.mgd = {-1,-1} };
        typeof(*((struct ieee80211_local *)0)->ops) ops = {true};
        struct ieee80211_local local = { .ops = &ops, .hw.queues = 4 };
        u8 wmm[24] = {0,0,0,0,0,1,0,0, 2,0x53,0,0, 0x22,0x53,0,0, 0x42,0x53,0,0, 0x62,0x53,0,0};
        if (!_ieee80211_sta_wmm_params(&local, &link, wmm, sizeof(wmm), mu)) return 3;
        printf("%d", link.u.mgd.mu_edca_last_param_set);
        for (int ac = 0; ac < IEEE80211_NUM_ACS; ac++) {
            struct ieee80211_tx_queue_params *p = &link.tx_conf[ac];
            if (p->mu_edca) {
                struct ieee80211_he_mu_edca_param_ac_rec r = p->mu_edca_param_rec;
                printf(" %u %u %u %u %u", r.aifsn & 15, r.ecw_min_max & 15, r.ecw_min_max >> 4,
                    (r.aifsn >> 4) & 1, r.mu_edca_timer);
            }
        }
        /* Same WMM/MU count is unchanged; disappearing element updates. */
        bool duplicate = _ieee80211_sta_wmm_params(&local,&link,wmm,sizeof(wmm),mu);
        bool removed = _ieee80211_sta_wmm_params(&local,&link,wmm,sizeof(wmm),NULL);
        printf(" %u %u\n", duplicate, removed);
    }
    return ferror(stdin) ? 2 : 0;
}
