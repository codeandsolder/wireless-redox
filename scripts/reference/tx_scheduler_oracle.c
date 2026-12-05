// SPDX-License-Identifier: GPL-2.0-only
/* Userspace scaffolding for the original backports 7.2 mac80211 functions.
 * No scheduler policy is reimplemented in this harness. Kernel list/lock,
 * clock, packet storage and atomics are provided by a serialized fake host.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int32_t s32;
typedef int atomic_t;
#define BIT(n) (1UL << (n))
#define HZ 1000000UL
#define IEEE80211_NUM_TIDS 16
#define IEEE80211_TXQ_STOP 0
#define AIRTIME_USE_TX BIT(0)
#define AIRTIME_USE_RX BIT(1)
#define NL80211_EXT_FEATURE_AQL 1
#define NL80211_EXT_FEATURE_AIRTIME_FAIRNESS 2
#define EXPORT_SYMBOL(symbol)
#define DEFINE_STATIC_KEY_FALSE(name) bool name = false
#define static_branch_unlikely(key) (*(key))
#define unlikely(expr) (expr)
#define WARN_ONCE(cond, ...) (cond)
#define min_t(type, a, b) ((type)(a) < (type)(b) ? (type)(a) : (type)(b))
#define spin_lock_bh(lock) ((void)(lock))
#define spin_unlock_bh(lock) ((void)(lock))
#define container_of(ptr, type, member) ((type *)((char *)(ptr) - offsetof(type, member)))
#define time_before_eq(a, b) ((long)((a) - (b)) <= 0)

static unsigned long jiffies;
static int atomic_read(const atomic_t *a) { return *a; }
static void atomic_add(int v, atomic_t *a) { *a += v; }
static void atomic_sub(int v, atomic_t *a) { *a -= v; }
static int atomic_sub_return(int v, atomic_t *a) { return *a -= v; }
static int atomic_cmpxchg(atomic_t *a, int old, int new)
{
    int previous = *a;
    if (previous == old)
        *a = new;
    return previous;
}
static bool test_bit(int n, const unsigned long *flags) { return (*flags & BIT(n)) != 0; }

struct list_head { struct list_head *next, *prev; };
static void list_init(struct list_head *head) { head->next = head; head->prev = head; }
static bool list_empty(const struct list_head *head) { return head->next == head; }
static void list_between(struct list_head *node, struct list_head *prev, struct list_head *next)
{
    node->prev = prev;
    node->next = next;
    prev->next = node;
    next->prev = node;
}
static void list_add(struct list_head *node, struct list_head *head)
{
    list_between(node, head, head->next);
}
static void list_add_tail(struct list_head *node, struct list_head *head)
{
    list_between(node, head->prev, head);
}
static void list_del_init(struct list_head *node)
{
    node->prev->next = node->next;
    node->next->prev = node->prev;
    list_init(node);
}
static void list_move_tail(struct list_head *node, struct list_head *head)
{
    list_del_init(node);
    list_add_tail(node, head);
}
#define list_first_entry_or_null(head, type, member) \
    (list_empty(head) ? NULL : container_of((head)->next, type, member))
#define list_for_each_entry(pos, head, member) \
    for (struct list_head *cursor = (head)->next; \
         cursor != (head) && ((pos) = container_of(cursor, __typeof__(*(pos)), member), true); \
         cursor = cursor->next)

#include "tx_enum.inc"
struct ieee80211_sta { unsigned char placeholder; };
struct wiphy { bool aql, fairness; };
static bool wiphy_ext_feature_isset(const struct wiphy *w, int feature)
{
    return feature == NL80211_EXT_FEATURE_AQL ? w->aql : w->fairness;
}
struct ieee80211_local;
struct ieee80211_hw { struct ieee80211_local *local; struct wiphy *wiphy; };
struct airtime_info {
    uint64_t rx_airtime, tx_airtime;
    unsigned long last_active;
    s32 deficit;
    atomic_t aql_tx_pending;
    u32 aql_limit_low, aql_limit_high;
};
struct sta_info {
    struct ieee80211_sub_if_data *sdata;
    struct ieee80211_sta sta;
    struct ieee80211_local *local;
    struct airtime_info airtime[4];
    u16 airtime_weight;
    int reserved_tid;
};
struct ieee80211_txq { struct ieee80211_sta *sta; u8 ac, tid; };
struct txq_info {
    struct ieee80211_txq txq;
    struct list_head schedule_order;
    unsigned long flags;
    u16 schedule_round;
    unsigned int head, tail;
};
struct ieee80211_local {
    struct ieee80211_hw hw;
    struct list_head active_txqs[4];
    int active_txq_lock[4];
    u16 schedule_round[4];
    unsigned long airtime_flags;
    atomic_t aql_total_pending_airtime, aql_ac_pending_airtime[4];
    u32 aql_threshold, aql_txq_limit_low[4], aql_txq_limit_high[4];
};
struct ieee80211_tx_info { unsigned int tx_time_est : 10; };
struct sk_buff { u32 priority; };
struct tspec { u32 admitted_time; u8 up; };
struct ieee80211_if_managed { struct tspec tx_tspec[4]; };
struct ieee80211_sub_if_data {
    struct ieee80211_local *local;
    union { struct ieee80211_if_managed mgd; } u;
    u8 wmm_acm;
};
static struct ieee80211_local *hw_to_local(struct ieee80211_hw *hw) { return hw->local; }
static struct txq_info *to_txq_info(struct ieee80211_txq *txq)
{
    return container_of(txq, struct txq_info, txq);
}
static bool txq_has_queue(struct ieee80211_txq *txq)
{
    struct txq_info *q = to_txq_info(txq);
    return q->head != q->tail;
}
bool ieee80211_txq_airtime_check(struct ieee80211_hw *hw, struct ieee80211_txq *txq);
#include "tx_helpers.inc"

enum { PEERS = 3, QUEUES = 10, PACKETS = 16384 };
static struct wiphy wiphy = {true, true};
static struct ieee80211_local local;
static struct ieee80211_sub_if_data sdata;
static struct sta_info sta[PEERS];
static struct txq_info queues[QUEUES];
static unsigned int fifo[QUEUES][PACKETS];
struct pending {
    unsigned int packet, queue;
    u16 estimate;
};
static struct pending pending[PACKETS];
static unsigned int num_pending;

static void setup(void)
{
    static const int owners[QUEUES] = {0, 0, 1, 2, 0, 1, -1, 2, 1, 2};
    static const u8 tids[QUEUES] = {0, 3, 0, 3, 6, 7, 0, 16, 2, 4};
    local.hw.local = &local;
    sdata.local = &local;
    local.hw.wiphy = &wiphy;
    local.airtime_flags = AIRTIME_USE_TX | AIRTIME_USE_RX;
    local.aql_threshold = 2500;
    for (int ac = 0; ac < 4; ++ac) {
        list_init(&local.active_txqs[ac]);
        local.aql_txq_limit_low[ac] = 400;
        local.aql_txq_limit_high[ac] = 1200;
    }
    for (int p = 0; p < PEERS; ++p) {
        sta[p].local = &local;
        sta[p].sdata = &sdata;
        sta[p].airtime_weight = 100 + 150 * p;
        for (int ac = 0; ac < 4; ++ac) {
            sta[p].airtime[ac].deficit = 100;
            sta[p].airtime[ac].aql_limit_low = 400;
            sta[p].airtime[ac].aql_limit_high = 1200;
        }
    }
    for (int q = 0; q < QUEUES; ++q) {
        list_init(&queues[q].schedule_order);
        queues[q].txq.sta = owners[q] < 0 ? NULL : &sta[owners[q]].sta;
        queues[q].txq.tid = tids[q];
        queues[q].txq.ac = tids[q] == 16 ? IEEE80211_AC_VO : ieee80211_ac_from_tid(tids[q]);
    }
}

static struct sta_info *queue_peer(struct txq_info *q)
{
    return q->txq.sta ? container_of(q->txq.sta, struct sta_info, sta) : NULL;
}

static void snapshot(void)
{
    printf(" A %d", local.aql_total_pending_airtime);
    for (int ac = 0; ac < 4; ++ac)
        printf(" %d", local.aql_ac_pending_airtime[ac]);
    for (int p = 0; p < PEERS; ++p) {
        for (int ac = 0; ac < 4; ++ac) {
            struct airtime_info *a = &sta[p].airtime[ac];
            printf(" %d:%d:%llu:%llu", a->deficit, a->aql_tx_pending,
                   (unsigned long long)a->tx_airtime, (unsigned long long)a->rx_airtime);
        }
    }
    for (int q = 0; q < QUEUES; ++q)
        printf(" %u", queues[q].tail - queues[q].head);
    printf("\n");
}

static void burst(unsigned int ac, unsigned int count, unsigned int raw)
{
    struct ieee80211_txq *txq;
    u16 previous_round = local.schedule_round[ac];
    ieee80211_txq_schedule_start(&local.hw, ac);
    /* The native scheduler never reuses a live round identity. Normalize
     * the C harness markers when Linux restarts at one after AQL blocking
     * or wraps, without changing its original scheduling functions. */
    if (local.schedule_round[ac] == 1 && previous_round != 1) {
        for (int q = 0; q < QUEUES; ++q)
            if (queues[q].txq.ac == ac)
                queues[q].schedule_round = 0;
    }
    while ((txq = ieee80211_next_txq(&local.hw, ac))) {
        struct txq_info *q = to_txq_info(txq);
        unsigned int index = (unsigned int)(q - queues);
        printf(" n%u", index);
        for (unsigned int i = 0; i < count && txq_has_queue(txq); ++i) {
            if (!ieee80211_txq_airtime_check(&local.hw, txq))
                break;
            unsigned int packet = fifo[index][q->head++ % PACKETS];
            u16 estimate = 0;
            struct sta_info *peer = queue_peer(q);
            if (peer) {
                struct ieee80211_tx_info info = {0};
                estimate = ieee80211_info_set_tx_time_est(&info, raw);
                ieee80211_sta_update_pending_airtime(&local, peer, ac, estimate, false);
            }
            if (num_pending == PACKETS)
                exit(3);
            pending[num_pending++] = (struct pending){packet, index, estimate};
            printf(" d%u", packet);
        }
        __ieee80211_schedule_txq(&local.hw, txq, false);
    }
}

static void complete(unsigned int selector, unsigned int actual)
{
    if (!num_pending)
        return;
    unsigned int index = selector % num_pending;
    struct pending p = pending[index];
    pending[index] = pending[--num_pending];
    struct txq_info *q = &queues[p.queue];
    struct sta_info *peer = queue_peer(q);
    if (peer) {
        static const u8 ac_tid[4] = {6, 4, 0, 1};
        ieee80211_sta_update_pending_airtime(&local, peer, q->txq.ac, p.estimate, true);
        ieee80211_sta_register_airtime(&peer->sta, ac_tid[q->txq.ac], actual, 0);
    }
    printf(" c%u", p.packet);
}

int main(void)
{
    char command;
    unsigned int a, b, c, d;
    unsigned long now;
    setup();
    while (scanf(" %c", &command) == 1) {
        if (command == 'w') {
            if (scanf("%u %u %u %u", &a, &b, &c, &d) != 4)
                return 2;
            struct ieee80211_sub_if_data sdata = {0};
            struct sta_info peer = {0};
            struct sk_buff skb = {.priority = a};
            sdata.wmm_acm = b;
            peer.reserved_tid = c;
            if (d < 8) {
                sdata.u.mgd.tx_tspec[ieee802_1d_to_ac[d]].admitted_time = 1;
                sdata.u.mgd.tx_tspec[ieee802_1d_to_ac[d]].up = d;
            }
            u16 ac = ieee80211_downgrade_queue(&sdata, &peer, &skb);
            printf("w %u %u\n", skb.priority, ac);
        } else if (command == 'a') {
            if (scanf("%u", &a) != 1)
                return 2;
            struct ieee80211_tx_info info = {0};
            printf("a %u\n", ieee80211_info_set_tx_time_est(&info, a));
        } else if (command == 'e') {
            if (scanf("%u %u %lu", &a, &b, &now) != 3 || a >= QUEUES)
                return 2;
            jiffies = now;
            struct txq_info *q = &queues[a];
            if (q->tail - q->head == PACKETS)
                return 3;
            fifo[a][q->tail++ % PACKETS] = b;
            __ieee80211_schedule_txq(&local.hw, &q->txq, false);
            printf("e");
            snapshot();
        } else if (command == 'r') {
            if (scanf("%u %u %u %lu", &a, &b, &c, &now) != 4 || a >= 4)
                return 2;
            jiffies = now;
            printf("r");
            burst(a, b, c);
            snapshot();
        } else if (command == 'c') {
            if (scanf("%u %u %lu", &a, &b, &now) != 3)
                return 2;
            jiffies = now;
            printf("c");
            complete(a, b);
            snapshot();
        } else if (command == 'x') {
            if (scanf("%u %u %u %lu", &a, &b, &c, &now) != 4 || a >= PEERS || b >= 8)
                return 2;
            jiffies = now;
            ieee80211_sta_register_airtime(&sta[a].sta, b, 0, c);
            printf("x");
            snapshot();
        } else {
            return 2;
        }
    }
    return ferror(stdin) ? 2 : 0;
}

