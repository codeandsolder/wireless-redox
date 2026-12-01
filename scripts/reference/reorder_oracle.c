/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host harness for original Linux mac80211 reorder functions. The implementation
 * is extracted unmodified from the digest-pinned backports source; this file
 * supplies only the necessary packet-queue, timer and locking environment.
 * Single-threaded replay, no hardware or kernel ABI emulation.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint16_t u16;
typedef uint64_t u64;
#define IEEE80211_SN_MASK 4095
#define IEEE80211_SN_MODULO 4096
#define RX_FLAG_AMSDU_MORE 1u
#define IEEE80211_RX_DEFERRED_RELEASE 1u
#define BIT_ULL(n) (UINT64_C(1) << (n))
#define HZ 1000
#define unlikely(x) (x)
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define lockdep_assert_held(x) ((void)(x))
#define spin_lock(x) ((void)(x))
#define spin_unlock(x) ((void)(x))
#define ht_dbg_ratelimited(sdata, ...) ((void)(sdata))

static unsigned long jiffies;
struct ieee80211_sub_if_data { int unused; };
struct ieee80211_hdr { u16 seq_ctrl; };
struct ieee80211_rx_status { unsigned flag, rx_flags; };
struct sk_buff {
    struct sk_buff *next;
    struct ieee80211_hdr hdr;
    struct ieee80211_rx_status status;
    void *data;
    unsigned id;
};
struct sk_buff_head { struct sk_buff *first, *last; };
struct timer_list { unsigned long deadline; };
struct reorder_slot { struct sk_buff_head buf; unsigned long time; };
struct tid_ampdu_rx {
    bool auto_seq, started, removed;
    u16 ssn, head_seq_num, buf_size;
    int reorder_lock, stored_mpdu_num;
    u64 reorder_buf_filtered;
    struct timer_list reorder_timer;
    struct reorder_slot *reorder;
};
#define IEEE80211_SKB_RXCB(skb) (&(skb)->status)

static unsigned *dropped;
static size_t dropped_len, dropped_capacity;

static void die(const char *message)
{
    fprintf(stderr, "reorder oracle: %s\n", message);
    exit(EXIT_FAILURE);
}

static u16 ieee80211_get_sn(const struct ieee80211_hdr *hdr)
{
    return hdr->seq_ctrl >> 4;
}

static struct sk_buff *skb_peek_tail(const struct sk_buff_head *q)
{
    return q->last;
}

static bool skb_queue_empty(const struct sk_buff_head *q)
{
    return !q->first;
}

static void __skb_queue_tail(struct sk_buff_head *q, struct sk_buff *skb)
{
    skb->next = NULL;
    if (q->last)
        q->last->next = skb;
    else
        q->first = skb;
    q->last = skb;
}

static struct sk_buff *__skb_dequeue(struct sk_buff_head *q)
{
    struct sk_buff *skb = q->first;
    if (skb) {
        q->first = skb->next;
        if (!q->first)
            q->last = NULL;
        skb->next = NULL;
    }
    return skb;
}

static void dev_kfree_skb(struct sk_buff *skb)
{
    if (dropped_len == dropped_capacity) {
        size_t new_capacity = dropped_capacity ? dropped_capacity * 2 : 32;
        if (new_capacity > SIZE_MAX / sizeof(*dropped))
            die("drop vector overflow");
        unsigned *replacement = realloc(dropped, new_capacity * sizeof(*dropped));
        if (!replacement)
            die("drop vector allocation");
        dropped = replacement;
        dropped_capacity = new_capacity;
    }
    dropped[dropped_len++] = skb->id;
    free(skb);
}

static void __skb_queue_purge(struct sk_buff_head *q)
{
    struct sk_buff *skb;
    while ((skb = __skb_dequeue(q)))
        dev_kfree_skb(skb);
}

static void mod_timer(struct timer_list *timer, unsigned long deadline)
{
    timer->deadline = deadline;
}

static void timer_delete(struct timer_list *timer)
{
    timer->deadline = 0;
}

/* Generated from the actual Linux headers and rx.c, not a second port. */
#include "reorder_helpers.inc"

static int compare_ids(const void *a, const void *b)
{
    unsigned left = *(const unsigned *)a;
    unsigned right = *(const unsigned *)b;
    return (left > right) - (left < right);
}

static void trace(const struct tid_ampdu_rx *tid, struct sk_buff_head *frames)
{
    unsigned head = tid && !tid->auto_seq ? tid->head_seq_num : 4096;
    int count = tid ? tid->stored_mpdu_num : 0;
    printf("H %u C %d D", head, count);
    struct sk_buff *skb;
    while ((skb = __skb_dequeue(frames))) {
        printf(" %c%u", skb->status.rx_flags & IEEE80211_RX_DEFERRED_RELEASE ? 'd' : 'i',
               skb->id);
        free(skb);
    }
    if (dropped_len > 1)
        qsort(dropped, dropped_len, sizeof(*dropped), compare_ids);
    printf(" X");
    for (size_t i = 0; i < dropped_len; ++i)
        printf(" %u", dropped[i]);
    putchar('\n');
    dropped_len = 0;
}

int main(void)
{
    struct tid_ampdu_rx tid = {0};
    struct ieee80211_sub_if_data sdata = {0};
    struct sk_buff_head frames = {0};
    char op;
    while (scanf(" %c", &op) == 1) {
        unsigned sn, width, id, more, automatic;
        switch (op) {
        case 'S':
            if (tid.reorder || scanf("%u %u %u", &width, &sn, &automatic) != 3 ||
                !width || width >= IEEE80211_SN_MODULO / 2 || sn > IEEE80211_SN_MASK ||
                automatic > 1)
                die("invalid start");
            tid = (struct tid_ampdu_rx){
                .auto_seq = automatic,
                .head_seq_num = (u16)sn,
                .ssn = (u16)sn,
                .buf_size = (u16)width,
            };
            tid.reorder = calloc(width, sizeof(*tid.reorder));
            if (!tid.reorder)
                die("slot allocation");
            break;
        case 'R': {
            if (!tid.reorder || scanf("%u %u %u %lu", &sn, &id, &more, &jiffies) != 4 ||
                sn > IEEE80211_SN_MASK || more > 1)
                die("invalid receive");
            struct sk_buff *skb = calloc(1, sizeof(*skb));
            if (!skb)
                die("packet allocation");
            skb->hdr.seq_ctrl = (u16)(sn << 4);
            skb->data = &skb->hdr;
            skb->id = id;
            skb->status.flag = more ? RX_FLAG_AMSDU_MORE : 0;
            if (!ieee80211_sta_manage_reorder_buf(&sdata, &tid, skb, &frames))
                __skb_queue_tail(&frames, skb);
            break;
        }
        case 'B':
            if (!tid.reorder || scanf("%u", &sn) != 1 || sn > IEEE80211_SN_MASK)
                die("invalid BAR");
            ieee80211_release_reorder_frames(&sdata, &tid, (u16)sn, &frames);
            break;
        case 'T':
            if (!tid.reorder || scanf("%lu", &jiffies) != 1)
                die("invalid timer");
            ieee80211_sta_reorder_release(&sdata, &tid, &frames);
            break;
        case 'E':
            if (!tid.reorder)
                die("invalid teardown");
            for (unsigned i = 0; i < tid.buf_size; ++i)
                __skb_queue_purge(&tid.reorder[i].buf);
            free(tid.reorder);
            tid.reorder = NULL;
            break;
        default:
            die("unknown operation");
        }
        trace(tid.reorder ? &tid : NULL, &frames);
    }
    if (tid.reorder)
        die("unterminated session");
    free(dropped);
    return fflush(stdout) == EOF || ferror(stdin);
}
