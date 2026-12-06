// SPDX-License-Identifier: GPL-2.0-only
/* Original cfg80211 dump callbacks with a prevalidated attribute-table
 * boundary and deterministic namespace-local netdev/inventory stubs.
 * Raw attribute parsing is independently covered by the nl80211 oracle. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include "nl80211.h"

typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
struct nlattr { u64 value; };
struct net { int id; };
struct sock { struct net *net; };
struct wireless_dev;
struct cfg80211_registered_device;
struct wiphy {
    struct net *net;
    struct wireless_dev *wdev_list;
    struct cfg80211_registered_device *owner;
};
struct wireless_dev { struct wiphy *wiphy; struct wireless_dev *next; int index; };
struct cfg80211_registered_device { struct wiphy wiphy; int wiphy_idx; };
struct net_device { struct net *net; int index; struct wireless_dev *ieee80211_ptr; };
struct nlmsghdr {
    int error;
    u32 nlmsg_seq;
    struct nlattr *table[NUM_NL80211_ATTR];
};
struct sk_buff {
    struct sock *sk;
    unsigned len, capacity, portid;
    int records[32];
};
struct netlink_callback {
    long args[6];
    struct nlmsghdr *nlh;
    struct sk_buff *skb;
    unsigned min_dump_alloc;
};
static struct net nets[2] = {{0},{1}};
static struct cfg80211_registered_device phys[5];
static struct wireless_dev interfaces[5][3];
static struct net_device devs[9];
static const struct { unsigned hdrsize, maxattr; } nl80211_fam = {0,NL80211_ATTR_MAX};
static const void *nl80211_policy;
#define GENL_HDRLEN 4
#define NLM_F_MULTI 2
#define NETLINK_CB(skb) (*(skb))
#define kzalloc_objs(obj,n) calloc((n), sizeof(obj))
#define kzalloc_obj(obj) calloc(1,sizeof(obj))
#define kfree free
#define rtnl_lock() ((void)0)
#define rtnl_unlock() ((void)0)
#define wiphy_lock(w) ((void)(w))
#define wiphy_unlock(w) ((void)(w))
#define guard(w) (void)
#define for_each_rdev(rdev) for ((rdev)=phys; (rdev)<phys+5; ++(rdev))
#define list_for_each_entry(dev,head,member) for ((dev)=*(head); (dev); (dev)=(dev)->next)
static struct net *sock_net(struct sock *sk) { return sk->net; }
static struct net *wiphy_net(struct wiphy *wiphy) { return wiphy->net; }
static bool net_eq(struct net *a, struct net *b) { return a==b; }
static struct cfg80211_registered_device *wiphy_to_rdev(struct wiphy *w) { return w->owner; }
static u32 nla_get_u32(const struct nlattr *a) { return (u32)a->value; }
static u64 nla_get_u64(const struct nlattr *a) { return a->value; }
static struct net_device *__dev_get_by_index(struct net *net,int index)
{
    for (size_t i=0;i<sizeof(devs)/sizeof(devs[0]);++i)
        if (devs[i].net==net && devs[i].index==index) return &devs[i];
    return NULL;
}
static int nlmsg_parse_deprecated(struct nlmsghdr *h,unsigned len,
    struct nlattr **tb,unsigned max,const void *policy,void *ack)
{
    (void)len; (void)max; (void)policy; (void)ack;
    memcpy(tb,h->table,sizeof(h->table));
    return h->error;
}
#include "dump-state.inc"
static int append(struct sk_buff *skb,int record)
{
    if (skb->len>=skb->capacity) return -EMSGSIZE;
    skb->records[skb->len++]=record;
    return 0;
}
static int nl80211_send_wiphy(struct cfg80211_registered_device *rdev,
    enum nl80211_commands cmd,struct sk_buff *skb,u32 port,u32 seq,
    int flags,struct nl80211_dump_wiphy_state *state)
{
    (void)cmd;(void)port;(void)seq;(void)flags;
    /* One deterministic record per PHY. Split is tested as selector state,
     * not emulation of the unrelated nl80211_send_wiphy encoder. */
    state->split_start=0;
    return append(skb,rdev->wiphy_idx);
}
static int nl80211_send_iface(struct sk_buff *skb,u32 port,u32 seq,int flags,
    struct cfg80211_registered_device *rdev,struct wireless_dev *wdev,
    enum nl80211_commands cmd)
{
    (void)port;(void)seq;(void)flags;(void)rdev;(void)cmd;
    return append(skb,wdev->index);
}
#include "dump-functions.inc"

static void init(void)
{
    const int indices[]={0,1,2,3,4};
    for (size_t i=0;i<5;++i) {
        phys[i].wiphy_idx=indices[i];
        phys[i].wiphy=(struct wiphy){.net=&nets[i==1],.owner=&phys[i],
            .wdev_list=&interfaces[i][0]};
        for (size_t j=0;j<3;++j) {
            interfaces[i][j]=(struct wireless_dev){
                .wiphy=&phys[i].wiphy,
                .next=j<2?&interfaces[i][j+1]:NULL,
                .index=(int)(i*3+j+1)};
        }
    }
    devs[0]=(struct net_device){&nets[0],1,NULL};
    devs[1]=(struct net_device){&nets[0],10,&interfaces[0][0]};
    devs[2]=(struct net_device){&nets[0],11,&interfaces[2][0]};
    devs[3]=(struct net_device){&nets[0],12,&interfaces[3][0]};
    devs[4]=(struct net_device){&nets[1],1,NULL};
    devs[5]=(struct net_device){&nets[1],10,&interfaces[1][0]};
    devs[6]=(struct net_device){&nets[1],13,&interfaces[1][1]};
    devs[7]=(struct net_device){&nets[0],14,&interfaces[4][0]};
    devs[8]=(struct net_device){&nets[1],15,NULL};
}

static void dump(struct netlink_callback *cb,struct sock *sk,bool iface,unsigned cap)
{
    int ret=0;
    unsigned pages=0,total=0;
    int result[32]={0};
    do {
        struct sk_buff out={.sk=sk,.capacity=cap};
        ret=iface?nl80211_dump_interface(&out,cb):nl80211_dump_wiphy(&out,cb);
        if (total+out.len>32 || ++pages>40) abort();
        memcpy(result+total,out.records,out.len*sizeof(int));
        total+=out.len;
    } while (ret>0);
    printf(" %d:%u:",ret,total);
    for (unsigned i=0;i<total;++i) printf("%s%d",i?",":"",result[i]);
    if (!iface) nl80211_dump_wiphy_done(cb);
}

int main(void)
{
    init();
    /* Presence is separate from zero; low WDEV bits are intentionally varied.
     * Inputs include high unsigned values, absent/missing/foreign/nonwireless
     * IFINDEX and failed liberal validation with partial table contents. */
    const u32 phy[]={0,1,2,3,4,7,42,INT32_MAX-1,INT32_MAX,UINT32_C(0x80000000),UINT32_MAX};
    const u32 ifindex[]={0,1,10,11,12,13,14,15,99,UINT32_MAX};
    const u32 low[]={0,1,UINT32_MAX};
    for (unsigned ns=0;ns<2;++ns)
    for (unsigned p=0;p<=sizeof(phy)/sizeof(phy[0]);++p)
    for (unsigned w=0;w<=sizeof(phy)/sizeof(phy[0]);++w)
    for (unsigned l=0;l<(w?3U:1U);++l)
    for (unsigned i=0;i<=sizeof(ifindex)/sizeof(ifindex[0]);++i)
    for (unsigned split=0;split<2;++split)
    for (unsigned bad=0;bad<2;++bad) {
        struct nlmsghdr h={.error=bad?-EINVAL:0};
        struct nlattr a={.value=p?phy[p-1]:0};
        struct nlattr b={.value=w?((u64)phy[w-1]<<32)|low[l]:0};
        struct nlattr c={.value=i?ifindex[i-1]:0};
        struct nlattr d={0};
        if(p) h.table[NL80211_ATTR_WIPHY]=&a;
        if(w) h.table[NL80211_ATTR_WDEV]=&b;
        if(i) h.table[NL80211_ATTR_IFINDEX]=&c;
        if(split) h.table[NL80211_ATTR_SPLIT_WIPHY_DUMP]=&d;
        struct sock sk={.net=&nets[ns]};
        struct sk_buff in={.sk=&sk};
        struct netlink_callback cb={.nlh=&h,.skb=&in};
        struct nl80211_dump_wiphy_state state={.filter_wiphy=-1};
        int ret=nl80211_dump_wiphy_parse(&in,&cb,&state);
        printf("%u %u %u %u %u %u %u %d %u",
            ns,p,w,l,i,split,bad,ret,ret==0 && state.split);
        dump(&cb,&sk,false,1);
        for(unsigned cap=1;cap<=3;++cap) {
            memset(cb.args,0,sizeof(cb.args));
            dump(&cb,&sk,true,cap);
        }
        putchar('\n');
    }
    return ferror(stdout)?1:0;
}
