// SPDX-License-Identifier: GPL-2.0-only
/* Original station and rate encoders from the pinned wireless backports.
 * This shim models skb alignment and qualified station_info values only.
 * The upstream bitrate calculator is not part of this wire-encoding test. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "uapi.h"
typedef uint8_t u8;
typedef int8_t s8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(x) (1U << (x))
#define BIT_ULL(x) (UINT64_C(1) << (x))
#define BUILD_BUG_ON(x) _Static_assert(!(x),"unexpected wide type")
#define WARN_ON(x) ((void)(x))
#define fallthrough __attribute__((fallthrough))
#define ETH_ALEN 6
#define IEEE80211_MAX_CHAINS 8
#define CFG80211_SIGNAL_TYPE_MBM 1
#define BSS_PARAM_FLAGS_CTS_PROT 1
#define BSS_PARAM_FLAGS_SHORT_PREAMBLE 2
#define BSS_PARAM_FLAGS_SHORT_SLOT_TIME 4
#include "rate-types.inc"

struct nlattr { u16 len, type; };
struct sk_buff {
    _Alignas(8) unsigned char bytes[4096];
    size_t len, base;
    bool align64;
};
struct net_device { int ifindex; };
struct wireless_dev { struct net_device *netdev; u64 id; };
struct wiphy { unsigned signal_type; };
struct cfg80211_registered_device { struct wiphy wiphy; };
struct station_info {
    u64 filled, assoc_at, rx_bytes, tx_bytes, rx_duration, tx_duration;
    u64 t_offset, rx_dropped_misc, rx_beacon;
    u32 generation, connected_time, inactive_time, rx_packets, tx_packets;
    u32 tx_retries, tx_failed, expected_throughput, beacon_loss_count;
    u32 airtime_link_metric, local_pm, peer_pm, nonpeer_pm, rx_mpdu_count, fcs_err_count;
    u16 airtime_weight, llid, plid;
    u8 signal, signal_avg, chains, plink_state, connected_to_gate, connected_to_as;
    u8 rx_beacon_signal_avg, ack_signal;
    s8 avg_ack_signal, chain_signal[8], chain_signal_avg[8];
    struct rate_info txrate, rxrate;
    struct { unsigned flags; u8 dtim_period; u16 beacon_interval; } bss_param;
    struct nl80211_sta_flag_update sta_flags;
    size_t assoc_req_ies_len, assoc_resp_ies_len;
    const u8 *assoc_req_ies, *assoc_resp_ies;
    bool mlo_params_valid;
    u8 assoc_link_id, mld_addr[ETH_ALEN];
};
struct link_station_info;

static struct nlattr *nla_add(struct sk_buff *m,unsigned kind,const void *data,size_t n)
{
    size_t len=sizeof(struct nlattr)+n, padded=(len+3)&~(size_t)3;
    if (m->len+padded>sizeof m->bytes || len>UINT16_MAX) return NULL;
    struct nlattr *a=(void *)(m->bytes+m->len);
    struct nlattr header={len,kind};
    memcpy(a,&header,sizeof header);
    if(n) memcpy((unsigned char *)a+sizeof header,data,n);
    memset((unsigned char *)a+len,0,padded-len);
    m->len+=padded; return a;
}
static int nla_put(struct sk_buff *m,unsigned k,size_t n,const void *p){return !nla_add(m,k,p,n);}
static int nla_put_u8(struct sk_buff *m,unsigned k,u8 v){return nla_put(m,k,sizeof v,&v);}
static int nla_put_s8(struct sk_buff *m,unsigned k,s8 v){return nla_put(m,k,sizeof v,&v);}
static int nla_put_u16(struct sk_buff *m,unsigned k,u16 v){return nla_put(m,k,sizeof v,&v);}
static int nla_put_u32(struct sk_buff *m,unsigned k,u32 v){return nla_put(m,k,sizeof v,&v);}
static int nla_put_flag(struct sk_buff *m,unsigned k){return nla_put(m,k,0,NULL);}
static int nla_put_u64_64bit(struct sk_buff *m,unsigned k,u64 v,unsigned pad)
{
    if(m->align64 && (m->base+16+m->len+4)%8 && nla_put_flag(m,pad)) return -EMSGSIZE;
    return nla_put(m,k,sizeof v,&v);
}
static struct nlattr *nla_nest_start_noflag(struct sk_buff *m,unsigned k){return nla_add(m,k,NULL,0);}
static struct nlattr *nla_nest_start(struct sk_buff *m,unsigned k){return nla_add(m,k|0x8000,NULL,0);}
static void nla_nest_cancel(struct sk_buff *m,struct nlattr *a){m->len=(unsigned char *)a-m->bytes;}
static bool is_zero_ether_addr(const u8 *addr){return memcmp(addr,(const u8[ETH_ALEN]){0},ETH_ALEN)==0;}
static void nla_nest_end(struct sk_buff *m,struct nlattr *a)
{
    u16 len=m->bytes+m->len-(unsigned char *)a; memcpy(a,&len,sizeof len);
}
static void *nl80211hdr_put(struct sk_buff *m,u32 port,u32 seq,int flags,unsigned cmd)
{
    unsigned char *p=m->bytes;
    p[0]=cmd; p[1]=1; p[2]=p[3]=0; m->len=4; return p;
}
static void genlmsg_end(struct sk_buff *m,void *h){(void)m;(void)h;}
static void genlmsg_cancel(struct sk_buff *m,void *h){m->len=(unsigned char *)h-m->bytes;}
static void cfg80211_sinfo_release_content(struct station_info *s){(void)s;}
static bool wiphy_ext_feature_isset(struct wiphy *w,unsigned f){(void)w;(void)f;return false;}
static u64 wdev_id(struct wireless_dev *w){return w->id;}
static u32 cfg80211_calculate_bitrate(struct rate_info *r)
{
    const u32 values[]={0,1,65535,65536,120000};
    assert(r->legacy<sizeof values/sizeof values[0]);
    return values[r->legacy];
}
#include "rate.inc"
#include "station.inc"

static struct rate_info fixture_rate(unsigned f)
{
    struct rate_info r={.legacy=f%5,.nss=2};
    switch(f%6) {
    case 0: r.bw=RATE_INFO_BW_20; break;
    case 1: r.bw=RATE_INFO_BW_40; r.flags=RATE_INFO_FLAGS_MCS|RATE_INFO_FLAGS_SHORT_GI; r.mcs=7; break;
    case 2: r.bw=RATE_INFO_BW_80; r.flags=RATE_INFO_FLAGS_VHT_MCS; r.mcs=9; break;
    case 3: r.bw=RATE_INFO_BW_HE_RU; r.flags=RATE_INFO_FLAGS_HE_MCS; r.mcs=7; r.he_gi=1; r.he_ru_alloc=3; break;
    case 4: r.bw=RATE_INFO_BW_320; r.flags=RATE_INFO_FLAGS_EHT_MCS; r.mcs=13; r.eht_gi=2; break;
    case 5: r.bw=RATE_INFO_BW_EHT_RU; r.flags=RATE_INFO_FLAGS_EHT_MCS; r.mcs=9; r.eht_ru_alloc=5; break;
    }
    return r;
}
static struct station_info fixture(unsigned f,unsigned rx,unsigned tx)
{
    u32 mask=f==0?0:f==1?0xffff:(f*UINT32_C(0x9e3779b9))>>16;
    struct station_info s={.generation=37};
#define VALUE(bit,attr,member,value) do { if(mask&BIT(bit)){s.filled|=BIT_ULL(NL80211_STA_INFO_##attr);s.member=(value);} } while(0)
    VALUE(0,CONNECTED_TIME,connected_time,17);
    VALUE(1,INACTIVE_TIME,inactive_time,42);
    VALUE(2,ASSOC_AT_BOOTTIME,assoc_at,UINT64_C(0x1122334455667788));
    VALUE(3,RX_DURATION,rx_duration,0x123456789ULL);
    VALUE(4,TX_DURATION,tx_duration,0xabcdef012ULL);
    VALUE(5,SIGNAL,signal,(u8)-42);
    VALUE(6,SIGNAL_AVG,signal_avg,(u8)-51);
    VALUE(7,TX_BITRATE,txrate,fixture_rate(f));
    VALUE(8,RX_BITRATE,rxrate,fixture_rate(f+2));
    VALUE(9,RX_PACKETS,rx_packets,123);
    VALUE(10,TX_PACKETS,tx_packets,456);
    VALUE(11,TX_RETRIES,tx_retries,7);
    VALUE(12,TX_FAILED,tx_failed,2);
    VALUE(13,EXPECTED_THROUGHPUT,expected_throughput,1234567);
    if(mask&BIT(14)) {s.filled|=BIT_ULL(NL80211_STA_INFO_STA_FLAGS);s.sta_flags.mask=0x5a;s.sta_flags.set=0x12;}
    VALUE(15,RX_DROP_MISC,rx_dropped_misc,0x123456789ULL);
#undef VALUE
    s.rx_bytes=UINT64_C(0x12345678abcdef01);
    s.tx_bytes=UINT64_C(0xabcdef0123456789);
    if(rx) s.filled|=BIT_ULL(rx==1?NL80211_STA_INFO_RX_BYTES:NL80211_STA_INFO_RX_BYTES64);
    if(tx) s.filled|=BIT_ULL(tx==1?NL80211_STA_INFO_TX_BYTES:NL80211_STA_INFO_TX_BYTES64);
    return s;
}
int main(void)
{
    struct sk_buff m;
    struct cfg80211_registered_device rdev={.wiphy={.signal_type=CFG80211_SIGNAL_TYPE_MBM}};
    struct net_device netdev={.ifindex=7};
    const u8 mac[6]={2,0,0,0,0,21};
    for(unsigned f=0;f<128;f++)
    for(unsigned rx=0;rx<3;rx++)
    for(unsigned tx=0;tx<3;tx++)
    for(unsigned nan=0;nan<2;nan++)
    for(unsigned offset=0;offset<2;offset++)
    for(unsigned align=0;align<2;align++)
    for(unsigned deleted=0;deleted<2;deleted++) {
        struct station_info s=fixture(f,rx,tx);
        struct wireless_dev wdev={.netdev=nan?NULL:&netdev,.id=nan?2:1};
        m.base=offset*4; m.align64=align;
        assert(nl80211_send_station(&m,deleted?NL80211_CMD_DEL_STATION:NL80211_CMD_NEW_STATION,0,0,0,&rdev,&wdev,mac,&s)==0);
        for(size_t i=0;i<m.len;i++) printf("%02x",m.bytes[i]);
        putchar('\n');
    }
}
