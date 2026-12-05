// SPDX-License-Identifier: GPL-2.0-only
/* Extracted original notification functions make every wire decision.
 * The shim models netlink storage, multicast/unicast and value-only inputs. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "uapi.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef unsigned gfp_t;
enum { ETH_ALEN = 6, WLAN_PMKID_LEN = 16, WLAN_STATUS_SUCCESS = 0,
       WLAN_STATUS_UNSPECIFIED_FAILURE = 1, NLMSG_DEFAULT_SIZE = 4096,
       NLA_HDRLEN = 4, NLA_F_NESTED = 1 << 15, WLAN_AKM_SUITE_SAE = 0x000fac08,
       NL80211_MCGRP_MLME = 3, GFP_ATOMIC = 0, GFP_KERNEL = 0, LINK_COUNT = 15 };
struct nlattr { u16 len, type; };
struct sk_buff {
    _Alignas(8) unsigned char bytes[4096];
    size_t len;
};
struct wiphy { unsigned namespace; };
struct cfg80211_registered_device { struct wiphy wiphy; unsigned wiphy_idx; };
struct wireless_dev {
    struct wiphy *wiphy;
    unsigned conn_owner_nlportid;
    uint64_t unprot_beacon_reported;
};
struct net_device { unsigned ifindex; struct wireless_dev *ieee80211_ptr; };
struct ieee80211_mgmt { u16 frame_control; };
struct cfg80211_rx_assoc_resp_data {
    const u8 *buf, *req_ies;
    size_t len, req_ies_len;
    int uapsd_queues;
};
struct bss { u8 bssid[ETH_ALEN]; };
struct link_result {
    const u8 *addr, *bssid;
    struct bss *bss;
    u16 status;
};
struct fils {
    bool update_erp_next_seq_num;
    u16 erp_next_seq_num;
    const u8 *kek, *pmk, *pmkid;
    size_t kek_len, pmk_len;
};
struct cfg80211_connect_resp_params {
    const u8 *ap_mld_addr, *req_ie, *resp_ie;
    size_t req_ie_len, resp_ie_len;
    u16 valid_links;
    int status;
    u32 timeout_reason;
    bool assoc_encrypted;
    struct fils fils;
    struct link_result links[LINK_COUNT];
};
struct cfg80211_roam_info {
    const u8 *ap_mld_addr, *req_ie, *resp_ie;
    size_t req_ie_len, resp_ie_len;
    u16 valid_links;
    struct fils fils;
    struct link_result links[LINK_COUNT];
};
struct cfg80211_external_auth_params {
    u32 key_mgmt_suite, action;
    u8 bssid[ETH_ALEN], mld_addr[ETH_ALEN];
    struct { u8 ssid[32]; size_t ssid_len; } ssid;
};
static struct sk_buff buffer;
static struct cfg80211_registered_device device = { .wiphy = {1}, .wiphy_idx = 0 };
static struct wireless_dev wdev = { .wiphy = &device.wiphy, .conn_owner_nlportid = 7 };
static struct net_device dev = { .ifindex = 1, .ieee80211_ptr = &wdev };
static unsigned nl80211_fam;
static uint64_t jiffies;
#define WARN_ON(x) (x)
#define trace_cfg80211_rx_unprot_mlme_mgmt(...) ((void)0)
#define for_each_valid_link(p, link) for ((link)=0; (link)<LINK_COUNT; (link)++) if ((p)->valid_links & (1u << (link)))
static unsigned wiphy_net(const struct wiphy *w) { return w->namespace; }
static struct cfg80211_registered_device *wiphy_to_rdev(struct wiphy *w) {
    assert(w == &device.wiphy); return &device;
}
static uint64_t elapsed_jiffies_msecs(uint64_t then) { return jiffies - then; }
static bool ieee80211_is_deauth(u16 fc) { return (fc & 0x00fc) == 0x00c0; }
static bool ieee80211_is_disassoc(u16 fc) { return (fc & 0x00fc) == 0x00a0; }
static bool ieee80211_is_beacon(u16 fc) { return (fc & 0x00fc) == 0x0080; }
static bool is_zero_ether_addr(const u8 *a) {
    static const u8 zero[ETH_ALEN] = {0}; return !memcmp(a,zero,ETH_ALEN);
}
static size_t nla_total_size(size_t len) { return (len + NLA_HDRLEN + 3) & ~(size_t)3; }
static struct sk_buff *nlmsg_new(size_t size, gfp_t flags) {
    (void)size; (void)flags; buffer.len = 0; return &buffer;
}
static void nlmsg_free(struct sk_buff *msg) { msg->len = 0; }
static void *nl80211hdr_put(struct sk_buff *msg, u32 port, u32 seq, int flags, unsigned cmd) {
    assert(!port && !seq && !flags && !msg->len);
    msg->bytes[0]=cmd; msg->bytes[1]=1; msg->bytes[2]=msg->bytes[3]=0; msg->len=4; return msg->bytes;
}
static struct nlattr *nla_add(struct sk_buff *msg,unsigned kind,const void *data,size_t n) {
    size_t len = NLA_HDRLEN+n, padded = nla_total_size(n);
    if (msg->len+padded>sizeof msg->bytes || len>UINT16_MAX) return NULL;
    struct nlattr *a=(void *)(msg->bytes+msg->len);
    struct nlattr header={len,kind};
    memcpy(a,&header,sizeof header);
    if(n) memcpy((u8 *)a+NLA_HDRLEN,data,n);
    memset((u8 *)a+len,0,padded-len); msg->len+=padded; return a;
}
static int nla_put(struct sk_buff *m,unsigned k,size_t n,const void *p) { return !nla_add(m,k,p,n); }
static int nla_put_u32(struct sk_buff *m,unsigned k,u32 v) { return nla_put(m,k,sizeof v,&v); }
static int nla_put_u16(struct sk_buff *m,unsigned k,u16 v) { return nla_put(m,k,sizeof v,&v); }
static int nla_put_u8(struct sk_buff *m,unsigned k,u8 v) { return nla_put(m,k,sizeof v,&v); }
static int nla_put_flag(struct sk_buff *m,unsigned k) { return nla_put(m,k,0,NULL); }
static u32 cpu_to_be32(u32 v) {
    u8 bytes[4]={v>>24,v>>16,v>>8,v}; u32 out; memcpy(&out,bytes,4); return out;
}
static int nla_put_be32(struct sk_buff *m,unsigned k,u32 v) { return nla_put_u32(m,k,v); }
static struct nlattr *nla_nest_start_noflag(struct sk_buff *m,unsigned k) { return nla_add(m,k,NULL,0); }
static struct nlattr *nla_nest_start(struct sk_buff *m,unsigned k) { return nla_nest_start_noflag(m,k|NLA_F_NESTED); }
static void nla_nest_end(struct sk_buff *m,struct nlattr *a) {
    u16 len=(u16)(m->bytes+m->len-(u8 *)a); memcpy(a,&len,sizeof len);
}
static void genlmsg_end(struct sk_buff *m,void *h) { assert(h==m->bytes); }
static void emit(char route,const struct sk_buff *m) {
    printf("%c ",route);
    for(size_t i=0;i<m->len;i++) printf("%02x",m->bytes[i]);
    putchar('\n');
}
static int genlmsg_multicast_netns(unsigned *fam,unsigned ns,struct sk_buff *m,unsigned port,unsigned group,gfp_t flags) {
    (void)flags; assert(fam==&nl80211_fam && ns==1 && !port && group==NL80211_MCGRP_MLME);
    emit('M',m); return 0;
}
static int genlmsg_unicast(unsigned ns,struct sk_buff *m,unsigned port) {
    assert(ns==1 && port==7); emit('U',m); return 0;
}

#include "functions.inc"

static const u8 peer[6]={2,1,2,3,4,5}, address[6]={2,6,7,8,9,10};
static const u8 data[]={1,1,42}, response[]={2,1,99};
static const u8 kek[]={0x51,0x52,0x53}, pmk[]={0xa1,0xa2,0xa3,0xa4};
static const u8 pmkid[16]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
static struct bss bss = { .bssid = {2,11,12,13,14,15} };

static void frame_tests(void) {
    u8 frame[36]={0xb0};
    nl80211_send_rx_auth(&device,&dev,frame,30,GFP_KERNEL);
    frame[0]=0x10;
    for(unsigned ie=0;ie<3;ie++)
    for(int queues=-1;queues<16;queues++) {
        struct cfg80211_rx_assoc_resp_data a = {.buf=frame,.len=30,
            .req_ies=ie?data:NULL,.req_ies_len=ie==2?sizeof data:0,.uapsd_queues=queues};
        nl80211_send_rx_assoc(&device,&dev,&a);
    }
    for(unsigned reconnect=0;reconnect<2;reconnect++) {
        frame[0]=0xc0; nl80211_send_deauth(&device,&dev,frame,26,reconnect,GFP_KERNEL);
        frame[0]=0xa0; nl80211_send_disassoc(&device,&dev,frame,26,reconnect,GFP_KERNEL);
    }
    nl80211_send_auth_timeout(&device,&dev,peer,GFP_KERNEL);
    nl80211_send_assoc_timeout(&device,&dev,peer,GFP_KERNEL);
    for(unsigned subtype=0;subtype<2;subtype++) {
        frame[0]=subtype?0xa0:0xc0;
        cfg80211_rx_unprot_mlme_mgmt(&dev,frame,26);
        cfg80211_rx_unprot_mlme_mgmt(&dev,frame,26);
    }
    frame[0]=0x80;
    memset(frame+4,255,6);
    const uint64_t times[]={1,2,10000,10001,10002,20001};
    for(size_t i=0;i<sizeof times/sizeof times[0];i++) {
        jiffies=times[i]; cfg80211_rx_unprot_mlme_mgmt(&dev,frame,36);
    }
    wdev.unprot_beacon_reported=0;
    cfg80211_rx_unprot_mlme_mgmt(&dev,frame,36);
    for(unsigned reason=0;reason<2;reason++)
    for(unsigned from_ap=0;from_ap<2;from_ap++)
    for(unsigned ie=0;ie<3;ie++)
        nl80211_send_disconnected(&device,&dev,reason?3:0,ie?data:NULL,ie==2?sizeof data:0,from_ap);
    for(unsigned bitmap=0;bitmap<3;bitmap++)
        nl80211_send_port_authorized(&device,&dev,peer,bitmap?data:NULL,bitmap==2?sizeof data:0);
}
static void connection_tests(void) {
    const u16 masks[]={0,1,0x4011};
    for(unsigned kind=0;kind<4;kind++)
    for(unsigned mode=0;mode<3;mode++)
    for(unsigned opts=0;opts<128;opts++) {
        struct fils f={.update_erp_next_seq_num=!!(opts&4),.erp_next_seq_num=0xabcd,
            .kek=opts&8?kek:NULL,.kek_len=sizeof kek,.pmk=opts&16?pmk:NULL,.pmk_len=sizeof pmk,
            .pmkid=opts&32?pmkid:NULL};
        struct cfg80211_connect_resp_params c={.ap_mld_addr=peer,.valid_links=masks[mode],
            .status=kind==1?17:kind==2?-1:0,.timeout_reason=2,.assoc_encrypted=!!(opts&64),
            .req_ie=opts&1?data:NULL,.req_ie_len=sizeof data,
            .resp_ie=opts&2?response:NULL,.resp_ie_len=sizeof response,.fils=f};
        c.links[0].bssid=peer;
        if(!mode && kind==2 && !(opts&1)) c.links[0].bssid=NULL;
        if(mode) {
            c.links[0]=(struct link_result){.addr=address,.bssid=peer,.status=0};
            c.links[4]=(struct link_result){.addr=opts&1?address:NULL,.bssid=opts&2?peer:NULL,.status=17};
            c.links[14]=(struct link_result){.addr=address,.bssid=peer,.bss=&bss,.status=0};
        }
        if(kind<3) nl80211_send_connect_result(&device,&dev,&c,GFP_KERNEL);
        else {
            struct cfg80211_roam_info r={.ap_mld_addr=mode?peer:NULL,.valid_links=c.valid_links,
                .req_ie=c.req_ie,.req_ie_len=c.req_ie_len,.resp_ie=c.resp_ie,.resp_ie_len=c.resp_ie_len,.fils=f};
            memcpy(r.links,c.links,sizeof r.links);
            nl80211_send_roamed(&device,&dev,&r,GFP_KERNEL);
        }
    }
}
static void external_tests(void) {
    for(unsigned akm=0;akm<3;akm++)
    for(unsigned action=0;action<2;action++)
    for(unsigned mld=0;mld<2;mld++) {
        struct cfg80211_external_auth_params p={.key_mgmt_suite=akm==0?WLAN_AKM_SUITE_SAE:akm==1?0x000fac02:0x000fac09,
            .action=action,.ssid={.ssid={'n','e','t'},.ssid_len=3}};
        memcpy(p.bssid,peer,6);
        if(mld) memcpy(p.mld_addr,address,6);
        assert(!cfg80211_external_auth_request(&dev,&p,GFP_KERNEL));
    }
}
int main(void) {
    frame_tests(); connection_tests(); external_tests();
}
