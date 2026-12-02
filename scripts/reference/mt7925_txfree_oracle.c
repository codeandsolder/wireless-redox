/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __le32;
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX >> (31-(h))) & (UINT32_MAX << (l)))
#define FIELD_GET(mask,word) (((word) & (mask)) >> __builtin_ctz(mask))
#define le32_get_bits(word,mask) FIELD_GET(mask,word)
#define le32_to_cpu(word) (word)
#define WARN_ON_ONCE(x) (x)
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t,m)))
#define LIST_HEAD(x) int x = 0
#define list_for_each_entry_safe(s,t,h,m) for ((s) = NULL, (t) = NULL; (s) && (t); )
#define skb_list_del_init(s) ((void)(s))
#define napi_consume_skb(s,n) ((void)(s), (void)(n))
#define mt76_queue_tx_cleanup(...) ((void)0)
#define mt7925_mac_sta_poll(...) ((void)0)
#define mt76_set_tx_blocked(...) ((void)0)
#define mt76_worker_schedule(...) ((void)0)
struct ieee80211_sta { int id; };
struct mt76_wcid { struct { unsigned tx_retries, tx_failed; } stats; unsigned id; };
struct mt792x_link_sta { struct mt76_wcid wcid; struct ieee80211_sta sta; };
struct mt76_dev { int unused; };
struct mt792x_dev { struct mt76_dev mt76; };
struct mt76_txwi_cache { unsigned id; };
struct sk_buff { int unused; };
static struct mt792x_link_sta stations[4096];
static struct mt76_txwi_cache token;
static struct mt76_wcid *mt76_wcid_ptr(struct mt792x_dev *d, u16 id)
{ (void)d; stations[id].wcid.id = id; return &stations[id].wcid; }
static struct ieee80211_sta *wcid_to_sta(struct mt76_wcid *w)
{ return &container_of(w, struct mt792x_link_sta, wcid)->sta; }
static void mt76_wcid_add_poll(struct mt76_dev *d, struct mt76_wcid *w)
{ (void)d; printf("P%u ",w->id); }
static struct mt76_txwi_cache *mt76_token_release(struct mt76_dev *d,u32 id,bool *wake)
{ (void)d; (void)wake; token.id=id; return &token; }
static void mt7925_txwi_free(struct mt792x_dev *d,struct mt76_txwi_cache *t,
                           struct ieee80211_sta *s,struct mt76_wcid *w,int *l)
{ (void)d; (void)s; (void)l; printf("R%u:%u ",t->id,w ? w->id : 65535); }
#include "definitions.inc"
#include "helpers.inc"
int main(void)
{
    struct mt792x_dev dev = {0};
    for (unsigned id=0; id<32767; ++id) {
        unsigned a=id%4096,b=(id+1)%4096,attempts=id%16,status=(id/16)%4;
        unsigned other=(id+1)%32767,third=(id+2)%32767;
        u32 words[]={ (6U<<27)|(3U<<16)|32, (4U+(id%12))<<16,
            (3U<<30)|(a<<12), (1U<<30)|(attempts<<24)|(status<<28),
            id|(other<<15), (1U<<31)|(b<<12),
            (1U<<30)|((15-attempts)<<24)|((3-status)<<28),
            (id&1)? (third<<15)|32767U : third|(32767U<<15) };
        stations[a].wcid.stats.tx_retries=stations[a].wcid.stats.tx_failed=0;
        stations[b].wcid.stats.tx_retries=stations[b].wcid.stats.tx_failed=0;
        mt7925_mac_tx_free(&dev,words,sizeof(words));
        printf("S%u:%u:%u S%u:%u:%u\n",a,stations[a].wcid.stats.tx_retries,
               stations[a].wcid.stats.tx_failed,b,stations[b].wcid.stats.tx_retries,
               stations[b].wcid.stats.tx_failed);
    }
    return ferror(stdout)? EXIT_FAILURE : EXIT_SUCCESS;
}
