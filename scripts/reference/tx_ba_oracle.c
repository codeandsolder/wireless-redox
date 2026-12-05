// SPDX-License-Identifier: GPL-2.0-only
// Minimal fake kernel for the pinned agg-tx.c/agg-rx.c/ht.c functions.
// Only the kernel services (storage, locking, timers and device calls) are
// mocked. Negotiation, action construction and state transitions are original.
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#define HZ 1000UL
#define BIT(n) (1UL << (n))
#define GENMASK(h,l) (((~0UL) << (l)) & ((~0UL) >> (sizeof(unsigned long) * 8 - 1 - (h))))
#define min(a,b) ((a) < (b) ? (a) : (b))
#define min_t(t,a,b) min((t)(a),(t)(b))
#define lockdep_assert_wiphy(x) ((void)0)
#define spin_lock_bh(x) ((void)0)
#define spin_unlock_bh(x) ((void)0)
#define ht_dbg(...) ((void)0)
#define kfree_rcu(...) ((void)0)
#define STRICT strict
#define ieee80211_hw_check(hw,flag) ((hw)->flag)
#define timer_container_of(var,ptr,member) ((typeof(var))((char *)(ptr) - offsetof(typeof(*var), member)))
#define TXQ_NO_AMSDU 0
#define IEEE80211_TXQ_NO_AMSDU TXQ_NO_AMSDU
#define IEEE80211_FTYPE_MGMT 0
#define IEEE80211_STYPE_ACTION 0xd0

struct ieee80211_sta;
#include "constants.inc"

static unsigned long jiffies;
static unsigned long usecs_to_jiffies(unsigned long us) { return (us + 999) / 1000; }
static bool time_is_after_jiffies(unsigned long time) { return (long)(time - jiffies) > 0; }
static bool warn_on(bool cond) { return cond; }
#define WARN_ON(x) warn_on(!!(x))
#define WARN_ON_ONCE(x) warn_on(!!(x))
#define WARN(x,...) warn_on(!!(x))
static bool test_bit(unsigned int bit, const unsigned long *p) { return !!(*p & BIT(bit)); }
static void set_bit(unsigned int bit, unsigned long *p) { *p |= BIT(bit); }
static void clear_bit(unsigned int bit, unsigned long *p) { *p &= ~BIT(bit); }
static bool test_and_set_bit(unsigned int bit, unsigned long *p) {
    bool old = test_bit(bit, p);
    set_bit(bit, p);
    return old;
}
static u16 cpu_to_le16(u16 v) { return v; }
static u16 le16_to_cpu(__le16 v) { return v; }
static unsigned int field_shift(unsigned long mask) { return __builtin_ctzl(mask); }
static u16 u16_encode_bits(u16 v, unsigned long mask) { return (u16)((v << field_shift(mask)) & mask); }
static u16 u16_get_bits(u16 v, unsigned long mask) { return (u16)((v & mask) >> field_shift(mask)); }
static u8 u8_encode_bits(u8 v, unsigned long mask) { return (u8)u16_encode_bits(v, mask); }
static u8 u8_get_bits(u8 v, unsigned long mask) { return (u8)u16_get_bits(v, mask); }

struct timer_list { bool armed; unsigned long expires; };
static void mod_timer(struct timer_list *t, unsigned long expires) { t->armed = true; t->expires = expires; }
static void timer_delete_sync(struct timer_list *t) { t->armed = false; }

struct ieee80211_mgmt {
    u8 header[24];
    struct {
        struct {
            u8 category, action_code;
            union {
                struct { u8 dialog_token; __le16 capab, timeout, start_seq_num; u8 variable[]; } __packed addba_req;
                struct { u8 dialog_token; __le16 status, capab, timeout; u8 variable[]; } __packed addba_resp;
                struct { __le16 params, reason_code; } __packed delba;
            };
        } __packed action;
    } __packed u;
} __packed;
#define IEEE80211_MIN_ACTION_SIZE(name) (offsetof(struct ieee80211_mgmt, u.action.name) + sizeof(((struct ieee80211_mgmt *)0)->u.action.name))
struct sk_buff { u8 data[64]; size_t len; };
struct ieee80211_txq { unsigned long flags; };
struct ieee80211_hw {
    u16 max_tx_aggregation_subframes;
    unsigned int extra_tx_headroom;
    bool strict;
    void *wiphy;
};
struct ieee80211_local { struct ieee80211_hw hw; bool in_reconfig; };
struct ieee80211_sub_if_data { struct ieee80211_local *local; };
struct ieee80211_sta {
    u8 addr[6];
    u16 valid_links;
    struct {
        struct { bool has_he; } he_cap;
        struct { bool has_eht; } eht_cap;
    } deflink;
    struct ieee80211_txq *txq[16];
};
struct sta_info;
struct tid_ampdu_tx {
    unsigned long state, last_tx;
    u8 tid, dialog_token, stop_initiator;
    u16 ssn, buf_size, timeout;
    bool ndp, amsdu, tx_stop;
    struct timer_list addba_resp_timer, session_timer;
    struct sta_info *sta;
};
struct sta_info {
    struct ieee80211_sta sta;
    struct ieee80211_local *local;
    struct ieee80211_sub_if_data *sdata;
    u16 tid_seq[16];
    struct {
        struct tid_ampdu_tx *tid_tx[16], *tid_start_tx[16];
        unsigned long last_addba_req_time[16];
        unsigned int addba_req_num[16];
    } ampdu_mlme;
};
static struct ieee80211_txq *to_txq_info(struct ieee80211_txq *q) { return q; }
static struct tid_ampdu_tx *rcu_dereference_protected_tid_tx(struct sta_info *sta, u16 tid) { return sta->ampdu_mlme.tid_tx[tid]; }
static void ieee80211_assign_tid_tx(struct sta_info *sta, int tid, struct tid_ampdu_tx *tx) { sta->ampdu_mlme.tid_tx[tid] = tx; }
static void ieee80211_remove_tid_tx(struct sta_info *sta, int tid) { sta->ampdu_mlme.tid_tx[tid] = NULL; }
static void ieee80211_agg_splice_packets(struct ieee80211_sub_if_data *sdata, struct tid_ampdu_tx *tx, u16 tid) {}
static void ieee80211_agg_splice_finish(struct ieee80211_sub_if_data *sdata, u16 tid) {}
static void ieee80211_agg_stop_txq(struct sta_info *sta, int tid) {}
static void ieee80211_agg_start_txq(struct sta_info *sta, int tid, bool enabled) {}
static void synchronize_net(void) {}
static void kfree(void *p) {}

static struct sk_buff packet;
static struct sk_buff *dev_alloc_skb(size_t n) {
    if (n > sizeof(packet.data)) abort();
    memset(&packet, 0, sizeof(packet));
    return &packet;
}
static void skb_reserve(struct sk_buff *skb, size_t n) { if (n) abort(); }
static void *skb_put(struct sk_buff *skb, size_t n) {
    if (skb->len + n > sizeof(skb->data)) abort();
    void *p = skb->data + skb->len;
    skb->len += n;
    return p;
}
static void *skb_put_zero(struct sk_buff *skb, size_t n) { return memset(skb_put(skb,n), 0,n); }
static struct ieee80211_mgmt *ieee80211_mgmt_ba(struct sk_buff *skb, const u8 *da, struct ieee80211_sub_if_data *sdata) {
    skb_put(skb, offsetof(struct ieee80211_mgmt, u.action));
    return (struct ieee80211_mgmt *)skb->data;
}
static void ieee80211_tx_skb(struct ieee80211_sub_if_data *sdata, struct sk_buff *skb) {
    printf("W ");
    for (size_t i = offsetof(struct ieee80211_mgmt, u.action); i < skb->len; i++) printf("%02x", skb->data[i]);
    puts("");
}
static void ieee80211_tx_skb_tid(struct ieee80211_sub_if_data *sdata, struct sk_buff *skb, u16 tid, int link) {
    ieee80211_tx_skb(sdata, skb);
}
struct ieee802_11_elems {
    bool parse_error;
    const struct ieee80211_addba_ext_ie *addba_ext_ie;
};
static struct ieee802_11_elems parsed;
static struct ieee802_11_elems *ieee802_11_parse_elems(const void *data, ssize_t len, u16 control, void *unused) {
    const u8 *ie = data;
    parsed = (struct ieee802_11_elems){0};
    // This oracle feeds only a canonical, single, complete extension.
    if (len == 3 && ie[0] == WLAN_EID_ADDBA_EXT && ie[1] == 1)
        parsed.addba_ext_ie = (const struct ieee80211_addba_ext_ie *)(ie + 2);
    else parsed.parse_error = true;
    return &parsed;
}
static bool use_ndp;
static bool ieee80211_s1g_use_ndp_ba(struct ieee80211_sub_if_data *sdata, struct sta_info *sta) { return use_ndp; }
static int driver_result;
static u16 driver_ssn;
static int drv_ampdu_action(struct ieee80211_local *local, struct ieee80211_sub_if_data *sdata, struct ieee80211_ampdu_params *params) {
    switch (params->action) {
    case IEEE80211_AMPDU_TX_START:
        printf("A %u\n", params->ssn);
        params->ssn = driver_ssn;
        return driver_result;
    case IEEE80211_AMPDU_TX_OPERATIONAL:
        printf("O %u %u\n", params->buf_size, params->amsdu);
        return 0;
    case IEEE80211_AMPDU_TX_STOP_CONT:
        puts("S 0");
        return 0;
    default:
        abort();
    }
}

int __ieee80211_stop_tx_ba_session(struct sta_info *, u16, enum ieee80211_agg_stop_reason);
static int ieee80211_stop_tx_ba_session(struct ieee80211_sta *sta, u16 tid) {
    // At the serialized worker boundary, drain WANT_STOP immediately.
    return __ieee80211_stop_tx_ba_session((struct sta_info *)((char *)sta - offsetof(struct sta_info, sta)), tid, AGG_STOP_LOCAL_REQUEST);
}
#include "functions.inc"

static void state(struct sta_info *sta, unsigned int tid) {
    struct tid_ampdu_tx *tx = sta->ampdu_mlme.tid_tx[tid];
    printf("Q %u\n", tx ? (test_bit(HT_AGG_STATE_OPERATIONAL, &tx->state) ? 2 : 1) : 0);
}
struct input {
    unsigned int mode, strict, maximum, tid, ndp, ssn, adjusted, timeout, result,
        order, width, status, amsdu, inactivity, stop_case;
};
static void run(const struct input *c) {
    struct ieee80211_local local = {.hw = {.max_tx_aggregation_subframes = c->maximum, .strict = c->strict}};
    struct ieee80211_sub_if_data sdata = {.local = &local};
    struct ieee80211_txq queue = {0};
    struct sta_info sta = {.local = &local, .sdata = &sdata};
    struct tid_ampdu_tx tx = {.tid = c->tid, .dialog_token = 1, .timeout = c->timeout, .sta = &sta};
    unsigned int tid = c->tid;
    sta.sta.valid_links = c->mode == 3;
    sta.sta.deflink.he_cap.has_he = c->mode >= 1;
    sta.sta.deflink.eht_cap.has_eht = c->mode >= 2;
    sta.sta.txq[tid] = &queue;
    sta.tid_seq[tid] = (u16)(c->ssn << 4);
    sta.ampdu_mlme.tid_tx[tid] = &tx;
    set_bit(HT_AGG_STATE_WANT_START, &tx.state);
    driver_result = c->result == 3 ? -EINVAL : (int)c->result;
    driver_ssn = c->adjusted;
    use_ndp = c->ndp;
    jiffies = 100;
    ieee80211_tx_ba_session_handle_start(&sta, tid);
    state(&sta, tid);
    if (!sta.ampdu_mlme.tid_tx[tid]) return;
    if (c->result == 2 || (c->result == 0 && !c->order)) {
        ieee80211_start_tx_ba_cb(&sta, tid, &tx);
        state(&sta, tid);
    }
    if (c->stop_case == 2) {
        if (!tx.addba_resp_timer.armed) abort();
        jiffies = tx.addba_resp_timer.expires;
        sta_addba_resp_timer_expired(&tx.addba_resp_timer);
        state(&sta, tid);
    } else {
        struct sk_buff response = {0};
        struct ieee80211_mgmt *mgmt = (struct ieee80211_mgmt *)response.data;
        mgmt->u.action.addba_resp.dialog_token = tx.dialog_token;
        mgmt->u.action.addba_resp.status = c->status;
        mgmt->u.action.addba_resp.capab = (u16)((c->width & 1023) << 6 | tid << 2 | 2 | c->amsdu);
        mgmt->u.action.addba_resp.timeout = c->inactivity;
        size_t length = offsetof(struct ieee80211_mgmt, u.action.addba_resp.variable);
        if (c->mode >= 1) {
            u8 ext[] = {WLAN_EID_ADDBA_EXT, 1, (u8)(1 | (c->width >> 10) << 5)};
            memcpy(response.data + length, ext, sizeof(ext));
            length += sizeof(ext);
        }
        ieee80211_process_addba_resp(&local, &sta, mgmt, length);
        state(&sta, tid);
        if (!test_bit(HT_AGG_STATE_STOPPING, &tx.state) && c->result == 0 && c->order) {
            ieee80211_start_tx_ba_cb(&sta, tid, &tx);
            state(&sta, tid);
        }
        if (!test_bit(HT_AGG_STATE_STOPPING, &tx.state)) {
            if (c->stop_case == 3 && tx.session_timer.armed) {
                jiffies = tx.session_timer.expires;
                sta_tx_agg_session_timer_expired(&tx.session_timer);
            } else {
                __ieee80211_stop_tx_ba_session(&sta, tid, c->stop_case == 1 ? AGG_STOP_PEER_REQUEST : AGG_STOP_LOCAL_REQUEST);
            }
            state(&sta, tid);
        }
    }
    ieee80211_stop_tx_ba_cb(&sta, tid, &tx);
    state(&sta, tid);
}
int main(void) {
    struct input c;
    unsigned int index = 0;
    int count;
    while ((count = scanf("%u %u %u %u %u %u %u %u %u %u %u %u %u %u %u",
        &c.mode, &c.strict, &c.maximum, &c.tid, &c.ndp, &c.ssn, &c.adjusted, &c.timeout, &c.result,
        &c.order, &c.width, &c.status, &c.amsdu, &c.inactivity, &c.stop_case)) == 15) {
        printf("C %u\n", index++);
        run(&c);
    }
    return count == EOF ? 0 : 1;
}
