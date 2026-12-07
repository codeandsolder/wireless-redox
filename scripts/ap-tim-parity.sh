#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/ap-tim-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/tx.c > "$work/tx.c"
cat > "$work/oracle.c" <<'C'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
typedef uint8_t u8;
#define IEEE80211_MAX_TIM_LEN 251
#define IEEE80211_MAX_AID 2007
#define WLAN_EID_TIM 5
#define NL80211_BAND_S1GHZ 4
struct ps_data {
    unsigned char tim[IEEE80211_MAX_TIM_LEN];
    int num_sta_ps;
    int dtim_count;
    bool dtim_bc_mc;
    int bc_buf;
};
struct ieee80211_sub_if_data { int unused; };
struct ieee80211_bss_conf { int dtim_period; };
struct ieee80211_link_data { struct ieee80211_bss_conf *conf; };
struct ieee80211_supported_band { int band; };
static struct ieee80211_supported_band band;
static struct ieee80211_supported_band *ieee80211_get_link_sband(struct ieee80211_link_data *link)
{ (void)link; return &band; }
struct sk_buff { u8 bytes[256]; size_t len; };
struct element { u8 id, datalen, data[]; };
static void *skb_put(struct sk_buff *skb, size_t n) {
    u8 *p=skb->bytes+skb->len; skb->len+=n;
    if(skb->len>sizeof(skb->bytes)) abort();
    return p;
}
static void skb_put_u8(struct sk_buff *skb, u8 x) { *(u8 *)skb_put(skb,1)=x; }
static void skb_put_data(struct sk_buff *skb, const void *p, size_t n) { memcpy(skb_put(skb,n),p,n); }
static u8 *skb_tail_pointer(struct sk_buff *skb) { return skb->bytes+skb->len; }
static int atomic_read(const int *x) { return *x; }
static bool skb_queue_empty(const int *x) { return *x==0; }
static bool bitmap_empty(const unsigned long *p, unsigned int n) {
    const unsigned char *b=(const unsigned char *)p;
    for(unsigned int i=0;i<n/8;i++) if(b[i]) return false;
    return true;
}
static void ieee80211_s1g_beacon_add_tim_pvb(struct ps_data *ps, struct sk_buff *skb, bool mcast)
{ (void)ps; (void)skb; (void)mcast; abort(); }
C
sed -n '/^static void ieee80211_beacon_add_tim_pvb(/,/^}/p; /^static void __ieee80211_beacon_add_tim(/,/^}/p' "$work/tx.c" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
static void set_aid(struct ps_data *ps, unsigned int aid) {
    if(aid) ps->tim[aid/8] |= 1U<<(aid%8);
}
int main(void) {
    uint32_t rng=0x9e3779b9;
    for(unsigned int i=0;i<8192;i++) {
        struct ps_data ps={.num_sta_ps=1,.bc_buf=i%2};
        struct sk_buff skb={0};
        struct ieee80211_bss_conf conf={.dtim_period=1+(i%255)};
        struct ieee80211_link_data link={.conf=&conf};
        struct ieee80211_sub_if_data sdata={0};
        ps.dtim_count=(i/3)%conf.dtim_period;
        if(i<2008) set_aid(&ps,i);
        else if(i<4016) { set_aid(&ps,i-2008); set_aid(&ps,2007); }
        else {
            for(unsigned int j=0;j<i%48;j++) {
                rng^=rng<<13; rng^=rng>>17; rng^=rng<<5;
                set_aid(&ps,1+(rng%2007));
            }
        }
        __ieee80211_beacon_add_tim(&sdata,&link,&ps,&skb,i%3==0);
        if(fwrite(skb.bytes,1,skb.len,stdout)!=skb.len) return 1;
    }
    return fflush(stdout)==EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -fno-strict-aliasing
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example ap_tim_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 8,192 original C TIM/DTIM elements byte-for-byte."
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/sta_info.c > "$work/sta_info.c"
cat > "$work/ps.c" <<'C'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef uint8_t u8;
#define BIT(n) (1UL << (n))
#define WARN_ON(x) ((void)(x))
#define IEEE80211_NUM_ACS 4
enum { IEEE80211_AC_VO, IEEE80211_AC_VI, IEEE80211_AC_BE, IEEE80211_AC_BK };
static const u8 ieee80211_ac_to_qos_mask[] = {1,2,4,8};
enum ieee80211_frame_release_type {IEEE80211_FRAME_RELEASE_PSPOLL, IEEE80211_FRAME_RELEASE_UAPSD};
struct sk_buff { u8 id; };
struct sk_buff_head { struct sk_buff *items[128]; unsigned first,len; };
static bool skb_queue_empty(const struct sk_buff_head *q) { return !q->len; }
static struct sk_buff *skb_dequeue(struct sk_buff_head *q) {
    if (!q->len) return NULL;
    q->len--;
    return q->items[q->first++];
}
static void __skb_queue_tail(struct sk_buff_head *q,struct sk_buff *p) {
    if (q->first+q->len >= 128) abort();
    q->items[q->first+q->len++]=p;
}
struct ieee80211_local { unsigned total_ps_buffered; };
struct ieee80211_sub_if_data { struct ieee80211_local *local; };
struct sta_info {
    struct ieee80211_sub_if_data *sdata;
    struct sk_buff_head tx_filtered[4],ps_tx_buf[4];
    unsigned long driver_buffered_tids,txq_buffered_tids;
};
static int fls(unsigned long x) { return x ? 64-__builtin_clzl(x) : 0; }
static int hweight16(unsigned long x) { return __builtin_popcount(x&0xffff); }

C
sed -n '/^static unsigned long ieee80211_tids_for_ac(/,/^}/p; /^static int find_highest_prio_tid(/,/^}/p; /^ieee80211_sta_ps_more_data(/,/^}/p; /^ieee80211_sta_ps_get_frames(/,/^}/p' "$work/sta_info.c" |
    sed -e 's/^ieee80211_sta_ps_more_data(/static bool ieee80211_sta_ps_more_data(/' -e 's/^ieee80211_sta_ps_get_frames(/static void ieee80211_sta_ps_get_frames(/' >> "$work/ps.c"
cat >> "$work/ps.c" <<'C'
static uint32_t random_value(uint32_t *r) {
    *r^=*r<<13; *r^=*r>>17; *r^=*r<<5; return *r;
}
int main(void) {
    uint32_t rng=0x9e3779b9;
    for(unsigned i=0;i<16384;i++) {
        struct ieee80211_local local={0};
        struct ieee80211_sub_if_data sdata={.local=&local};
        struct sta_info sta={.sdata=&sdata};
        struct sk_buff packets[4][2][3];
        struct sk_buff_head frames={0};
        u8 delivery=(i>>1)&15;
        bool poll=!(i&1)||!delivery;
        u8 ignored=poll?(delivery==15?0:delivery):(15^delivery);
        int limit=poll?1:(int[]){128,2,4,6}[(i>>5)&3];
        enum ieee80211_frame_release_type reason=poll?IEEE80211_FRAME_RELEASE_PSPOLL:IEEE80211_FRAME_RELEASE_UAPSD;
        sta.driver_buffered_tids=(i%3==0)?random_value(&rng)&255:0;
        sta.txq_buffered_tids=(i%7==0)?random_value(&rng)&255:0;
        for(unsigned ac=0;ac<4;ac++) {
            for(unsigned k=0;k<2;k++) {
                unsigned n=random_value(&rng)%4;
                for(unsigned j=0;j<n;j++) {
                    struct sk_buff *p=&packets[ac][k][j];
                    p->id=1+ac*8+k*4+j;
                    __skb_queue_tail(k?&sta.ps_tx_buf[ac]:&sta.tx_filtered[ac],p);
                    if(k) local.total_ps_buffered++;
                }
            }
        }
        unsigned long tids=0;
        ieee80211_sta_ps_get_frames(&sta,limit,ignored,reason,&frames,&tids);
        bool more=ieee80211_sta_ps_more_data(&sta,ignored,reason,tids);
        if(tids && poll) tids=BIT(find_highest_prio_tid(tids));
        if(tids) {
            printf("E %lu %d %d\n",tids,limit,more);
        } else if(frames.len) {
            printf("H %u %d",frames.len,more);
            struct sk_buff *p;
            while((p=skb_dequeue(&frames))) printf(" %u",p->id);
            puts("");
        } else {
            unsigned ac=0;
            while(ignored & ieee80211_ac_to_qos_mask[ac]) ac++;
            printf("N %u\n",7-2*ac);
        }
    }
    return fflush(stdout)==EOF;
}

C
compile_oracle "$work" "$work/ps.c" ps "$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter
link_oracle "$work" ps "$@"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example ap_tim_reference -- ps > "$work/rust-ps"
"$work/ps" > "$work/c-ps"
require_oracle_evidence "$work/c-ps" "$work/rust-ps"
cmp "$work/c-ps" "$work/rust-ps"
echo "Matched 16,384 original C PS-Poll/U-APSD service selections."
