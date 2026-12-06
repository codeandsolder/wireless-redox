/* SPDX-License-Identifier: GPL-2.0-only */
/* Isolate original Minstrel HT status accounting; all indexes are qualified
 * fixture indexes. The included body is extracted from pinned Linux. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define IEEE80211_TX_CTL_NO_ACK (1U << 0)
#define IEEE80211_TX_CTL_AMPDU (1U << 1)
#define IEEE80211_TX_STAT_AMPDU (1U << 2)
#define IEEE80211_TX_STAT_ACK (1U << 3)
#define IEEE80211_TX_CTL_RATE_CTRL_PROBE (1U << 4)
#define IEEE80211_TX_MAX_RATES 4
#define RATE_COUNT 8

struct ieee80211_tx_rate { int idx; unsigned int count : 5; };
struct ieee80211_rate_status { int idx; uint8_t try_count; };
struct ieee80211_tx_info {
    unsigned int flags;
    struct { uint8_t ampdu_ack_len, ampdu_len; } status;
};
struct ieee80211_tx_status { struct ieee80211_rate_status *rates; int n_rates; };
struct minstrel_rate_stats { uint16_t attempts, success; };
struct minstrel_ht_sta {
    unsigned int total_packets, sample_packets, ampdu_packets, ampdu_len;
    struct minstrel_rate_stats stats[RATE_COUNT];
};
struct minstrel_priv { int unused; };

static bool minstrel_ht_ri_txstat_valid(struct minstrel_priv *mp,
    struct minstrel_ht_sta *mi, const struct ieee80211_rate_status *r)
{
    (void)mp; (void)mi;
    return r->idx >= 0 && r->idx < RATE_COUNT;
}
static bool minstrel_ht_txstat_valid(struct minstrel_priv *mp,
    struct minstrel_ht_sta *mi, const struct ieee80211_tx_rate *r)
{
    (void)mp; (void)mi;
    return r->idx >= 0 && r->idx < RATE_COUNT;
}
static struct minstrel_rate_stats *minstrel_ht_ri_get_stats(
    struct minstrel_priv *mp, struct minstrel_ht_sta *mi,
    const struct ieee80211_rate_status *r)
{
    (void)mp;
    return &mi->stats[r->idx];
}
static struct minstrel_rate_stats *minstrel_ht_get_stats(
    struct minstrel_priv *mp, struct minstrel_ht_sta *mi,
    const struct ieee80211_tx_rate *r)
{
    (void)mp;
    return &mi->stats[r->idx];
}
static void account(struct minstrel_priv *mp, struct minstrel_ht_sta *mi,
    struct ieee80211_tx_status *st, struct ieee80211_tx_info *info,
    struct ieee80211_tx_rate *ar)
{
    struct minstrel_rate_stats *rate;
    bool last;
    int i;
#include "account.inc"
}

int main(void)
{
    unsigned kind, modern, mpdus, acked, count;
    while (scanf("%u %u %u %u %u", &kind, &modern, &mpdus, &acked, &count) == 5) {
        struct minstrel_priv mp = {0};
        struct minstrel_ht_sta mi = {0};
        struct ieee80211_tx_info info = {0};
        struct ieee80211_rate_status rates[8];
        struct ieee80211_tx_rate ar[IEEE80211_TX_MAX_RATES];
        struct ieee80211_tx_status st = {NULL, 0};
        if (kind > 4 || modern > 1 || mpdus > 255 || acked > mpdus ||
            count > (modern ? 8U : 4U))
            return 2;
        for (size_t i = 0; i < IEEE80211_TX_MAX_RATES; ++i)
            ar[i] = (struct ieee80211_tx_rate){-1, 0};
        for (unsigned i = 0; i < count; ++i) {
            unsigned idx, tries;
            if (scanf("%u %u", &idx, &tries) != 2 || idx >= RATE_COUNT ||
                tries == 0 || tries > (modern ? 255U : 31U))
                return 2;
            if (modern)
                rates[i] = (struct ieee80211_rate_status){(int)idx, (uint8_t)tries};
            else
                ar[i] = (struct ieee80211_tx_rate){(int)idx, tries};
        }
        if (modern && count)
            st = (struct ieee80211_tx_status){rates, (int)count};
        switch (kind) {
        case 0: info.flags = IEEE80211_TX_CTL_NO_ACK; break;
        case 1: info.flags = IEEE80211_TX_CTL_AMPDU; break;
        case 2: break;
        case 3: info.flags = IEEE80211_TX_STAT_ACK; break;
        case 4:
            info.flags = IEEE80211_TX_CTL_AMPDU | IEEE80211_TX_STAT_AMPDU;
            info.status.ampdu_len = (uint8_t)mpdus;
            info.status.ampdu_ack_len = (uint8_t)acked;
            break;
        }
        account(&mp, &mi, &st, &info, ar);
        for (size_t i = 0; i < RATE_COUNT; ++i)
            printf("%s%u %u", i ? " " : "", mi.stats[i].success, mi.stats[i].attempts);
        putchar('\n');
    }
    return ferror(stdin) ? 2 : 0;
}
