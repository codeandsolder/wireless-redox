// SPDX-License-Identifier: GPL-2.0-only
/* Isolate the original Linux parser and advertisement timer from kernel I/O. */
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define __packed __attribute__((packed))
#define BIT(n) (1U << (n))
#define GENMASK_ULL(h,l) (((UINT64_MAX) >> (63 - (h))) & (UINT64_MAX << (l)))
#define USEC_PER_MSEC 1000
#define BSS_CHANGED_MLD_VALID_LINKS 1
#define sdata_info(...) ((void)0)
#define mlme_dbg(...) ((void)0)
static u8 hweight8(u8 value) { return __builtin_popcount(value); }
static u16 get_unaligned_le16(const u8 *p) { return p[0] | (u16)p[1] << 8; }
static u8 u8_get_bits(u8 v, u8 mask) { return (v & mask) >> __builtin_ctz(mask); }
static u64 ieee80211_tu_to_usec(u16 tu) { return (u64)tu * 1024; }
static u64 us_to_ktime(u64 us) { return us; }
#include "constants.inc"
struct timer { bool armed; u64 delay; };
struct ieee80211_sub_if_data {
    struct { u16 valid_links; u16 dormant_links; } vif;
    struct { struct { struct ieee80211_adv_ttlm_info ttlm_info; struct timer ttlm_work; } mgd; } u;
    struct { struct { void *wiphy; } hw; } *local;
    bool disconnected;
};
struct ieee802_11_elems {
    u8 ttlm_num;
    const struct ieee80211_ttlm_elem *ttlm[2];
};
static bool ieee80211_vif_is_mld(const void *vif) { return true; }
static int ieee80211_vif_set_links(struct ieee80211_sub_if_data *sdata, u16 valid, u16 dormant) {
    sdata->vif.valid_links = valid;
    sdata->vif.dormant_links = dormant;
    return 0;
}
static void ieee80211_vif_cfg_change_notify(struct ieee80211_sub_if_data *sdata, int mask) {}
static void __ieee80211_disconnect(struct ieee80211_sub_if_data *sdata) { sdata->disconnected = true; }
static void wiphy_hrtimer_work_cancel(void *wiphy, struct timer *timer) { timer->armed = false; }
static void wiphy_hrtimer_work_queue(void *wiphy, struct timer *timer, u64 delay) {
    timer->armed = true;
    timer->delay = delay;
}
#include "functions.inc"

static void wire(const u8 *bytes, size_t len) {
    if (!ieee80211_tid_to_link_map_size_ok(bytes, len)) {
        puts("0");
        return;
    }
    const struct ieee80211_ttlm_elem *element = (const void *)bytes;
    struct ieee80211_sub_if_data sdata = { .vif.valid_links = 0x7fff };
    struct ieee80211_neg_ttlm neg = {0};
    struct ieee80211_adv_ttlm_info adv = {0};
    u8 direction = 0;
    int n = ieee80211_parse_neg_ttlm(&sdata, element, &neg, &direction);
    int a = ieee80211_parse_adv_t2l(&sdata, element, &adv);
    printf("1 %u", n == 0);
    if (!n) {
        printf(" %u", direction);
        for (size_t i = 0; i < 8; i++) printf(" %u", neg.downlink[i]);
        for (size_t i = 0; i < 8; i++) printf(" %u", neg.uplink[i]);
    }
    printf(" %u", a == 0);
    if (!a) printf(" %u %u %u", adv.map, adv.switch_time, adv.duration);
    putchar('\n');
}

static void schedule(const u8 *bytes, size_t len, u64 ts) {
    if (!ieee80211_tid_to_link_map_size_ok(bytes, len)) exit(2);
    struct ieee80211_sub_if_data sdata = { .vif.valid_links = 0x7fff };
    typeof(*sdata.local) local = {0};
    sdata.local = &local;
    struct ieee802_11_elems elems = { .ttlm_num = 1, .ttlm = {(const void *)bytes} };
    ieee80211_process_adv_ttlm(&sdata, &elems, ts);
    const struct timer *timer = &sdata.u.mgd.ttlm_work;
    printf("%u", timer->armed);
    if (timer->armed) printf(" %" PRIu64, timer->delay);
    elems.ttlm_num = 0;
    ieee80211_process_adv_ttlm(&sdata, &elems, ts);
    printf(" %u\n", !timer->armed && !sdata.u.mgd.ttlm_info.switch_time);
}

int main(void) {
    char op;
    unsigned int len;
    while (scanf(" %c %u", &op, &len) == 2) {
        u8 bytes[23] = {0};
        if (len > sizeof(bytes)) return 2;
        for (unsigned int i = 0; i < len; i++) {
            unsigned int value;
            if (scanf("%u", &value) != 1 || value > 255) return 2;
            bytes[i] = value;
        }
        if (op == 'W') wire(bytes, len);
        else if (op == 'S') {
            u64 ts;
            if (scanf("%" SCNu64, &ts) != 1) return 2;
            schedule(bytes, len, ts);
        } else return 2;
    }
    return feof(stdin) ? 0 : 2;
}
