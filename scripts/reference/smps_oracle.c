// SPDX-License-Identifier: GPL-2.0-only
/* Original C functions determine the wire and state transitions.
 * The shim supplies only fixed, value-only already qualified inventory. */
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "modes.inc"
#include "wire.inc"

typedef uint8_t u8;
typedef uint32_t u32;
static bool warn_on(bool x) { return x; }
#define WARN_ON(x) warn_on(x)
#define WARN_ONCE(...) ((void)0)
#define fallthrough __attribute__((fallthrough))
#define max(a,b) ((a) > (b) ? (a) : (b))
#define sdata_dereference(p, ...) (p)
#define wiphy_dereference(l,p) (p)
#define rcu_access_pointer(p) (p)
#define container_of(p,t,m) ((t *)((char *)(p)-offsetof(t,m)))
#define sdata_dbg(...) ((void)0)
#define lockdep_assert_wiphy(...) ((void)0)
#define trace_api_prepare_rx_omi_bw(...) ((void)0)
#define trace_api_finalize_rx_omi_bw(...) ((void)0)
#define trace_api_return_bool(...) ((void)0)
#define trace_api_return_void(...) ((void)0)
#define ieee80211_hw_check(hw, flag) (true)

enum nl80211_band { NL80211_BAND_5GHZ };
enum { IEEE80211_RC_NSS_CHANGED=1, IEEE80211_RC_BW_CHANGED=2,
       STA_OPMODE_N_SS_CHANGED=1, STA_OPMODE_MAX_BW_CHANGED=2,
       IEEE80211_STA_BW_TX_TO_STA=0, GFP_KERNEL=0, IEEE80211_CHANCTX_CHANGE_RX_CHAINS=0 };
enum { NL80211_IFTYPE_STATION=1, NL80211_IFTYPE_MONITOR, NL80211_IFTYPE_AP,
       NL80211_IFTYPE_ADHOC, NL80211_IFTYPE_MESH_POINT, NL80211_IFTYPE_OCB, NL80211_IFTYPE_NAN };
struct ieee80211_chanctx_conf { u8 rx_chains_static, rx_chains_dynamic; };
struct ieee80211_chanctx { struct ieee80211_chanctx_conf conf; };
struct ieee80211_bss_conf {
    struct { unsigned oper; } chanreq;
    struct ieee80211_chanctx_conf *chanctx_conf;
};
struct ieee80211_link_data {
    struct ieee80211_bss_conf *conf;
    enum ieee80211_smps_mode smps_mode;
    u8 needed_rx_chains;
};
struct ieee80211_sub_if_data {
    struct { struct { bool associated, powersave; } mgd; } u;
    struct { struct ieee80211_bss_conf bss_conf; } vif;
    struct ieee80211_link_data *link[15];
    struct ieee80211_local *local;
    void *dev;
};
struct ieee80211_chanctx_user_iter {
    unsigned iftype;
    struct ieee80211_sub_if_data *sdata;
    struct ieee80211_link_data *link;
    struct { u8 needed_rx_chains; } *nan_channel;
};
struct ieee80211_local {
    struct { void *wiphy; } hw;
    u8 rx_chains;
    struct ieee80211_sub_if_data *monitor_sdata;
    struct ieee80211_chanctx_user_iter users[2];
};
#define for_each_chanctx_user_assigned(local,ctx,iter) \
    for (unsigned index=0; index<2 && ((*(iter)=(local)->users[index]),true); index++)
struct ieee80211_link_sta {
    void *sta;
    u8 link_id, rx_nss, addr[6];
    enum ieee80211_sta_rx_bandwidth bandwidth;
};
struct sta_info {
    int sta;
    struct ieee80211_sub_if_data *sdata;
    struct link_sta_info *link[15];
};
struct link_sta_info {
    struct ieee80211_link_sta *pub;
    u8 capa_nss, op_mode_nss, link_id, addr[6];
    enum ieee80211_sta_rx_bandwidth op_mode_bw, rx_omi_bw_staging, rx_omi_bw_tx, rx_omi_bw_rx;
};
struct sta_opmode_info { unsigned changed, rx_nss, bw; };
/* No channel or capability clipping in the VHT fixtures: compare exact
 * original op_mode_bw, with a fully capable 320 MHz context. */
static enum ieee80211_sta_rx_bandwidth ieee80211_sta_current_bw(
    struct link_sta_info *sta, unsigned *oper, unsigned direction)
{ (void)oper; (void)direction; return sta->op_mode_bw; }
static unsigned ieee80211_sta_rx_bw_to_chan_width(enum ieee80211_sta_rx_bandwidth bw) { return bw; }
static void cfg80211_sta_opmode_change_notify(void *dev, const u8 *addr, struct sta_opmode_info *info, unsigned flags)
{ (void)dev; (void)addr; (void)info; (void)flags; }
static void drv_change_chanctx(struct ieee80211_local *l, struct ieee80211_chanctx *c, unsigned flags)
{ (void)l; (void)c; (void)flags; }
static void ieee80211_link_sta_update_rc_bw(struct ieee80211_link_data *link, struct link_sta_info *sta)
{ (void)link; (void)sta; }
static void ieee80211_recalc_chanctx_min_def(struct ieee80211_local *l, struct ieee80211_chanctx *c)
{ (void)l; (void)c; }

#include "smps-uapi.inc"
#include "vht.inc"
#include "chan.inc"
#include "he.inc"

struct action { struct { struct { struct { u8 smps_control; } ht_smps; } action; } u; };
static int smps_rx(u8 value)
{
    struct action m={0}, *mgmt=&m;
    enum ieee80211_smps_mode smps_mode;
    mgmt->u.action.ht_smps.smps_control=value;
#include "smps-rx.inc"
    return ieee80211_smps_mode_to_smps_mode(smps_mode);
invalid:
    return -1;
}
static u8 smps_tx(enum ieee80211_smps_mode smps)
{
    struct action a={0}, *action_frame=&a;
#include "smps-tx.inc"
    return action_frame->u.action.ht_smps.smps_control;
}
static unsigned automatic(bool ps, bool tdls_peer_found)
{
    struct ieee80211_sub_if_data s={0}, *sdata=&s;
    sdata->u.mgd.powersave=ps;
    enum ieee80211_smps_mode smps_mode=IEEE80211_SMPS_AUTOMATIC;
#include "smps-auto.inc"
    return ieee80211_smps_mode_to_smps_mode(smps_mode);
}
static struct ieee80211_local local;
static struct ieee80211_chanctx chanctx;
static struct ieee80211_bss_conf conf={.chanctx_conf=&chanctx.conf};
static struct ieee80211_link_data link={.conf=&conf};
static struct ieee80211_sub_if_data sdata={.link={&link},.local=&local};
static struct sta_info sta={.sdata=&sdata};
static struct ieee80211_link_sta pub={.sta=&sta.sta};
static struct link_sta_info info={.pub=&pub};

int main(void)
{
    for(unsigned value=0;value<256;value++) printf("S %u %d\n",value,smps_rx(value));
    for(unsigned mode=IEEE80211_SMPS_OFF;mode<=IEEE80211_SMPS_DYNAMIC;mode++)
        printf("T %u %u\n",ieee80211_smps_mode_to_smps_mode(mode),smps_tx(mode));
    for(unsigned ps=0;ps<2;ps++)
    for(unsigned tdls=0;tdls<2;tdls++) printf("A %u %u %u\n",ps,tdls,automatic(ps,tdls));
    for(unsigned capa=1;capa<=8;capa++)
    for(unsigned old=1;old<=capa;old++)
    for(unsigned bw=0;bw<5;bw++)
    for(unsigned value=0;value<256;value++) {
        info.capa_nss=capa; info.op_mode_nss=pub.rx_nss=old;
        info.op_mode_bw=pub.bandwidth=bw;
        u32 changed=__ieee80211_vht_handle_opmode(&sdata,&info,value,NL80211_BAND_5GHZ);
        printf("V %u %u %u %u %u %u %u\n",capa,old,bw,value,info.op_mode_nss,info.op_mode_bw,!!changed);
    }
    static struct ieee80211_link_data links[2];
    static struct ieee80211_sub_if_data users[2];
    for(unsigned i=0;i<2;i++) {
        users[i].u.mgd.associated=true;
        local.users[i]=(struct ieee80211_chanctx_user_iter){.iftype=NL80211_IFTYPE_STATION,.sdata=&users[i],.link=&links[i]};
    }
    for(unsigned m=IEEE80211_SMPS_OFF;m<=IEEE80211_SMPS_DYNAMIC;m++)
    for(unsigned n=IEEE80211_SMPS_OFF;n<=IEEE80211_SMPS_DYNAMIC;n++)
    for(unsigned a=1;a<=8;a++)
    for(unsigned b=1;b<=8;b++) {
        links[0].smps_mode=m; links[0].needed_rx_chains=a;
        links[1].smps_mode=n; links[1].needed_rx_chains=b;
        ieee80211_recalc_smps_chanctx(&local,&chanctx);
        printf("C %u %u %u %u %u %u\n",ieee80211_smps_mode_to_smps_mode(m),ieee80211_smps_mode_to_smps_mode(n),a,b,chanctx.conf.rx_chains_static,chanctx.conf.rx_chains_dynamic);
    }
    sta.link[0]=&info;
    for(unsigned old=0;old<4;old++)
    for(unsigned new=0;new<4;new++) {
        info.rx_omi_bw_staging=info.rx_omi_bw_rx=info.rx_omi_bw_tx=old;
        bool changed=ieee80211_prepare_rx_omi_bw(&pub,new);
        printf("H %u %u %u %u %u",old,new,changed,info.rx_omi_bw_tx,info.rx_omi_bw_rx);
        ieee80211_finalize_rx_omi_bw(&pub);
        printf(" %u %u\n",info.rx_omi_bw_tx,info.rx_omi_bw_rx);
    }
}
