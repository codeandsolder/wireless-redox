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
work=$(mktemp -d "$scratch/ap-buffer-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/tx.c > "$work/tx.c"
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/sta_info.c > "$work/sta_info.c"
cat > "$work/oracle.c" <<'C'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long) == sizeof(uint64_t), "64-bit reference clock");
#define GROUPS 4
#define STATIONS 6
#define IEEE80211_AC_VO 0
#define IEEE80211_AC_BK 3
#define NL80211_IFTYPE_AP 3
static int hz;
static unsigned long jiffies;
#define HZ hz
#define STA_TX_BUFFER_EXPIRE (10 * HZ)
#define time_after(a,b) ((long)((b)-(a)) < 0)
struct ieee80211_tx_info { struct { unsigned long jiffies; } control; };
struct sk_buff { unsigned id; struct ieee80211_tx_info info; };
#define IEEE80211_SKB_CB(skb) (&(skb)->info)
struct sk_buff_head { struct sk_buff *items[8]; unsigned first, len; };
struct ps_data { struct sk_buff_head bc_buf; };
struct ieee80211_sub_if_data {
    struct { int type; struct { int beacon_int; } bss_conf; } vif;
    union { struct { struct ps_data ps; } ap, mesh; } u;
};
struct sta_info {
    struct sk_buff_head ps_tx_buf[4];
    struct ieee80211_sub_if_data *sdata;
    int listen_interval;
};
struct ieee80211_local {
    struct { unsigned count; struct ieee80211_sub_if_data *items[GROUPS]; } interfaces;
    struct { unsigned count; struct sta_info *items[STATIONS]; } sta_list;
    int hw, total_ps_buffered;
};
#define list_for_each_entry_rcu(pos,head,member) \
    for (unsigned cursor=0; cursor < (head)->count && ((pos)=(head)->items[cursor],1); ++cursor)
static bool ieee80211_vif_is_mesh(const void *vif) { (void)vif; return false; }
static struct sk_buff *skb_dequeue(struct sk_buff_head *q) {
    if (!q->len) return NULL;
    --q->len;
    return q->items[q->first++];
}
static unsigned skb_queue_len(struct sk_buff_head *q) { return q->len; }
static void ieee80211_free_txskb(void *hw, struct sk_buff *skb) {
    (void)hw; printf(" %u", skb->id);
}
#define ps_dbg_hw(hw,fmt,n) ((void)(hw),(void)(n))
C
sed -n '/^static void purge_old_ps_buffers(/,/^}/p' "$work/tx.c" >> "$work/oracle.c"
sed -n '/^static bool sta_info_buffer_expired(/,/^}/p' "$work/sta_info.c" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
static uint32_t random_value(uint32_t *r) {
    *r^=*r<<13; *r^=*r>>17; *r^=*r<<5; return *r;
}
static void pressure(void) {
    uint32_t rng=0x9e3779b9;
    for(unsigned i=0;i<8192;i++) {
        struct ieee80211_local local={.interfaces.count=GROUPS,.sta_list.count=STATIONS};
        struct ieee80211_sub_if_data interfaces[GROUPS]={0};
        struct sta_info stations[STATIONS]={0};
        struct sk_buff group_packets[GROUPS][7]={0};
        struct sk_buff station_packets[STATIONS][4][6]={0};
        for(unsigned g=0;g<GROUPS;g++) {
            local.interfaces.items[g]=&interfaces[g];
            interfaces[g].vif.type=NL80211_IFTYPE_AP;
            struct sk_buff_head *q=&interfaces[g].u.ap.ps.bc_buf;
            q->len=random_value(&rng)%7;
            for(unsigned j=0;j<q->len;j++) {
                group_packets[g][j].id=g*16+j+1;
                q->items[j]=&group_packets[g][j];
            }
            local.total_ps_buffered+=(int)q->len;
        }
        for(unsigned s=0;s<STATIONS;s++) {
            local.sta_list.items[s]=&stations[s];
            for(unsigned ac=0;ac<4;ac++) {
                struct sk_buff_head *q=&stations[s].ps_tx_buf[ac];
                q->len=random_value(&rng)%6;
                for(unsigned j=0;j<q->len;j++) {
                    station_packets[s][ac][j].id=1000+s*100+ac*10+j;
                    q->items[j]=&station_packets[s][ac][j];
                }
                local.total_ps_buffered+=(int)q->len;
            }
        }
        printf("P");
        if(local.total_ps_buffered) purge_old_ps_buffers(&local);
        puts("");
    }
}
static void expiry(void) {
    uint32_t rng=0x4af2a187;
    for(unsigned i=0;i<65536;i++) {
        struct ieee80211_sub_if_data interface={0};
        struct sta_info sta={.sdata=&interface};
        struct sk_buff skb={0};
        sta.listen_interval=1+random_value(&rng)%1024;
        interface.vif.bss_conf.beacon_int=1+random_value(&rng)%4096;
        hz=(int[]){100,250,1000}[i%3];
        int timeout=(sta.listen_interval*interface.vif.bss_conf.beacon_int*32/15625)*HZ;
        if(timeout<STA_TX_BUFFER_EXPIRE) timeout=STA_TX_BUFFER_EXPIRE;
        uint64_t stamp=(uint64_t)random_value(&rng)<<32;
        stamp|=random_value(&rng);
        if(i%7==0) stamp=UINT64_MAX-(uint64_t)timeout/2;
        uint64_t age;
        switch(i%6) {
            case 0: age=(uint64_t)timeout; break;
            case 1: age=(uint64_t)timeout+1; break;
            case 2: age=(uint64_t)timeout-1; break;
            case 3: age=UINT64_MAX-12; break;
            case 4: age=0; break;
            default: age=random_value(&rng); break;
        }
        skb.info.control.jiffies=stamp;
        jiffies=stamp+age;
        printf("E %d\n",sta_info_buffer_expired(&sta,&skb));
    }
}
int main(void) {
    pressure();
    expiry();
    return fflush(stdout)==EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example ap_buffer_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 8,192 original C pressure purges and 65,536 expiry decisions."
