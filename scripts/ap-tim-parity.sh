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
"$@" -std=c17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -fno-strict-aliasing -c "$work/oracle.c" -o "$work/oracle.o"
"$@" "$work/oracle.o" -o "$work/oracle"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example ap_tim_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 8,192 original C TIM/DTIM elements byte-for-byte."

