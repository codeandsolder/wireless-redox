// SPDX-License-Identifier: GPL-2.0-only
/* Model only the netlink buffer and device lookups; all message decisions
 * are made by the extracted, unmodified backports functions. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "uapi.h"

typedef uint32_t u32;
struct nlattr { uint16_t len, type; };
struct sk_buff {
    _Alignas(8) unsigned char bytes[4096];
    size_t len;
    u32 portid;
};
static struct sk_buff buffer;
struct ieee80211_freq_range { u32 start_freq_khz, end_freq_khz, max_bandwidth_khz; };
struct ieee80211_power_rule { u32 max_antenna_gain, max_eirp; };
struct ieee80211_reg_rule {
    struct ieee80211_freq_range freq_range;
    struct ieee80211_power_rule power_rule;
    u32 flags, dfs_cac_ms;
    int8_t psd;
};
struct ieee80211_regdomain {
    char alpha2[3];
    unsigned dfs_region, n_reg_rules;
    struct ieee80211_reg_rule reg_rules[2];
};
struct wiphy {
    unsigned regulatory_flags, idx;
    const struct ieee80211_regdomain *domain;
};
struct cfg80211_registered_device { struct wiphy wiphy; };
struct genl_info { u32 snd_portid, snd_seq; bool attrs[NL80211_ATTR_MAX+1]; };
struct netlink_callback { struct sk_buff *skb; };
struct regulatory_request { char alpha2[3]; bool intersect; unsigned initiator, wiphy_idx; };
static struct cfg80211_registered_device device;
static const struct ieee80211_regdomain *cfg80211_regdomain;
static bool cell_base;
static unsigned nl80211_fam;
#define NLMSG_DEFAULT_SIZE 4096
#define GFP_KERNEL 0
#define REGULATORY_WIPHY_SELF_MANAGED 1
#define WIPHY_IDX_INVALID UINT32_MAX
#define NL80211_MCGRP_REGULATORY 2
#define NETLINK_CB(skb) (*(skb))
#define MHZ_TO_KHZ(x) ((x)*1000)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define rcu_dereference(x) (x)
#define WARN_ON(x) (x)
#define IS_ERR(x) ((x)==NULL)
#define PTR_ERR(x) (-ENODEV)
#define genl_info_net(x) ((void)(x),0)
#define rtnl_lock() ((void)0)
#define rtnl_unlock() ((void)0)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)

static struct sk_buff *nlmsg_new(unsigned size, unsigned flags) {
    (void)size; (void)flags; buffer.len=0; return &buffer;
}
static void nlmsg_free(struct sk_buff *msg) { msg->len=0; }
static void *nl80211hdr_put(struct sk_buff *msg,u32 port,u32 seq,int flags,unsigned cmd) {
    (void)port; (void)seq; (void)flags;
    if (msg->len+4>sizeof msg->bytes) return NULL;
    unsigned char *p=msg->bytes+msg->len;
    p[0]=cmd; p[1]=1; p[2]=p[3]=0; msg->len+=4; return p;
}
static struct nlattr *nla_add(struct sk_buff *msg,unsigned kind,const void *data,size_t n) {
    size_t len=sizeof(struct nlattr)+n, padded=(len+3)&~(size_t)3;
    if (msg->len+padded>sizeof msg->bytes || len>UINT16_MAX) return NULL;
    struct nlattr *a=(void *)(msg->bytes+msg->len);
    struct nlattr header={len,kind};
    memcpy(a,&header,sizeof header);
    if(n) memcpy((unsigned char *)a+sizeof header,data,n);
    memset((unsigned char *)a+len,0,padded-len); msg->len+=padded; return a;
}
static int nla_put_u32(struct sk_buff *m,unsigned k,u32 v) { return !nla_add(m,k,&v,sizeof v); }
static int nla_put_u8(struct sk_buff *m,unsigned k,uint8_t v) { return !nla_add(m,k,&v,sizeof v); }
static int nla_put_s8(struct sk_buff *m,unsigned k,int8_t v) { return !nla_add(m,k,&v,sizeof v); }
static int nla_put_string(struct sk_buff *m,unsigned k,const char *v) { return !nla_add(m,k,v,strlen(v)+1); }
static int nla_put_flag(struct sk_buff *m,unsigned k) { return !nla_add(m,k,NULL,0); }
static struct nlattr *nla_nest_start_noflag(struct sk_buff *m,unsigned k) { return nla_add(m,k,NULL,0); }
static void nla_nest_end(struct sk_buff *m,struct nlattr *a) {
    uint16_t len=(uint16_t)(m->bytes+m->len-(unsigned char *)a); memcpy(a,&len,sizeof len);
}
static void genlmsg_end(struct sk_buff *m,void *h) { (void)m; (void)h; }
static void genlmsg_cancel(struct sk_buff *m,void *h) { m->len=(unsigned char *)h-m->bytes; }
static void genl_dump_check_consistent(struct netlink_callback *cb,void *h) { (void)cb; (void)h; }
static void emit(const struct sk_buff *m) {
    for(size_t i=0;i<m->len;i++) printf("%02x",m->bytes[i]);
    putchar('\n');
}
static int genlmsg_reply(struct sk_buff *m,struct genl_info *info) { (void)info; emit(m); return 0; }
static void genlmsg_multicast_allns(unsigned *fam,struct sk_buff *m,unsigned port,unsigned group) {
    assert(fam==&nl80211_fam && port==0 && group==NL80211_MCGRP_REGULATORY); emit(m);
}
static struct cfg80211_registered_device *cfg80211_get_dev_from_info(int net,struct genl_info *i) {
    (void)net; (void)i; return &device;
}
static const struct ieee80211_regdomain *get_wiphy_regdom(struct wiphy *w) { return w->domain; }
static unsigned get_wiphy_idx(struct wiphy *w) { return w->idx; }
static bool reg_last_request_cell_base(void) { return cell_base; }
static struct wiphy *wiphy_idx_to_wiphy(unsigned idx) { return idx==device.wiphy.idx?&device.wiphy:NULL; }

#include "bandwidth.inc"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "functions.inc"
#pragma GCC diagnostic pop

int main(void) {
    const char *countries[]={"00","99","98","PL"};
    struct genl_info info={0};
    struct netlink_callback cb={.skb=&buffer};
    device.wiphy.idx=0;
    for(unsigned alpha=0;alpha<4;alpha++)
    for(unsigned intersect=0;intersect<2;intersect++)
    for(unsigned initiator=0;initiator<4;initiator++)
    for(unsigned dev=0;dev<4;dev++)
    for(unsigned cmd=0;cmd<2;cmd++) {
        struct regulatory_request req={.intersect=intersect,.initiator=initiator,
            .wiphy_idx=dev==0?WIPHY_IDX_INVALID:dev==1?1:0};
        memcpy(req.alpha2,countries[alpha],3);
        device.wiphy.regulatory_flags=dev==3;
        nl80211_common_reg_change_event(cmd?NL80211_CMD_WIPHY_REG_CHANGE:NL80211_CMD_REG_CHANGE,&req);
    }
    for(unsigned alpha=0;alpha<4;alpha++)
    for(unsigned dfs=0;dfs<4;dfs++)
    for(unsigned flags=0;flags<32;flags++)
    for(unsigned scope=0;scope<5;scope++)
    for(unsigned mode=0;mode<2;mode++) {
        if(scope==2 && mode==1) continue;
        static struct ieee80211_regdomain domain;
        domain=(struct ieee80211_regdomain){.dfs_region=dfs,.n_reg_rules=2};
        memcpy(domain.alpha2,countries[alpha],3);
        for(unsigned i=0;i<2;i++) {
            struct ieee80211_reg_rule *r=&domain.reg_rules[i];
            r->freq_range=(struct ieee80211_freq_range){5000000+i*80000,5080000+i*80000,
                (flags&(1u<<i))?40000:0};
            r->flags=NL80211_RRF_AUTO_BW;
            if(flags&4) r->flags|=NL80211_RRF_NO_160MHZ;
            if(flags&8) r->flags|=NL80211_RRF_NO_80MHZ;
            if(flags&16) r->flags|=NL80211_RRF_PSD;
            r->power_rule=(struct ieee80211_power_rule){600+i*100,2300+i*100};
            r->dfs_cac_ms=dfs?60000:0;
            r->psd=(int8_t)(-32+(int)alpha*16+(int)i);
        }
        cfg80211_regdomain=&domain;
        device.wiphy.domain=scope>=3?&domain:NULL;
        device.wiphy.regulatory_flags=scope==4;
        cell_base=scope==1 || scope==2;
        info.attrs[NL80211_ATTR_WIPHY]=scope>=2;
        if(!mode) assert(nl80211_get_reg_do(NULL,&info)==0);
        else {
            buffer.len=0;
            assert(nl80211_send_regdom(&buffer,&cb,0,0,scope>=3?&device.wiphy:NULL,&domain)==0);
            emit(&buffer);
        }
    }
}
