/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile unmodified selected functions from the pinned mac80211 sources.
 * Kernel scheduling, notification, packet ownership and crypto are fixtures.
 */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef u16 __le16;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#define HZ 1000UL
#define cpu_to_le16 htole16
#define le16_to_cpu le16toh
#include "definitions.inc"
#define IEEE80211_WEP_IV_LEN 4
#define IEEE80211_WEP_ICV_LEN 4
#define IEEE80211_DEAUTH_FRAME_LEN 26
#define IEEE80211_TX_INTFL_DONT_ENCRYPT 1
#define IEEE80211_TX_CTL_REQ_TX_STATUS 2
#define IEEE80211_TX_INTFL_MLME_CONN_TX 4
#define IEEE80211_STA_MFP_ENABLED 1
#define NL80211_IFTYPE_STATION 2
#define MLME_EVENT 1
#define AUTH_EVENT 1
#define MLME_DENIED 1
#define MLME_SUCCESS 2
#define WARN_ON(x) (x)
#define WARN_ON_ONCE(x) (x)
#define WARN_ONCE(...) ((void)0)
#define lockdep_assert_wiphy(...) ((void)0)
#define sdata_info(...) ((void)0)
#define fallthrough __attribute__((fallthrough))
#define ieee80211_hw_check(hw,flag) ((hw)->reports_ack)
/* Measure nominal timeout budget, not the Linux power-saving jiffy rounding. */
#define round_jiffies_up(x) (x)
#define jiffies_to_msecs(x) (x)
static unsigned long jiffies = 10000;
struct ieee80211_mgmt {
    __le16 frame_control,duration;
    u8 da[6],sa[6],bssid[6];
    __le16 seq_ctrl;
    union {
        struct { __le16 auth_alg,auth_transaction,status_code; u8 variable[512]; } __packed auth;
        struct { __le16 reason_code; } __packed deauth;
    } u;
} __packed;
struct ieee80211_vif { bool mld; int type; u8 addr[6]; };
struct ieee80211_local { struct { unsigned extra_tx_headroom; bool reports_ack; void *wiphy; } hw; };
struct ieee80211_mgd_auth_data {
    int tries,link_id; u16 algorithm,trans,status,expected_transaction;
    u8 ap_addr[6]; const u8 *data; size_t data_len;
    unsigned long timeout;
    bool timeout_started,done,waiting,peer_confirmed;
    void *bss;
};
struct ieee80211_mgd_assoc_data {
    int tries,assoc_link_id; bool comeback,timeout_started;
    unsigned long timeout; u8 ap_addr[6];
    struct {void *bss;} link[15];
};
struct ieee80211_if_managed {
    unsigned flags;
    struct ieee80211_mgd_auth_data *auth_data;
    struct ieee80211_mgd_assoc_data *assoc_data;
    bool status_received,status_acked;
    __le16 status_fc;
};
struct ieee80211_sub_if_data { struct ieee80211_local *local; struct ieee80211_vif vif; struct { struct ieee80211_if_managed mgd; } u; void *dev; };
struct ieee80211_event { int type; struct { struct {int data,status,reason;} mlme; } u; };
struct ieee80211_prep_tx_info { int subtype,duration,link_id,success; };
struct sk_buff { size_t len,offset,capacity; struct {u32 flags;} cb; u8 data[]; };
#define IEEE80211_SKB_CB(skb) (&(skb)->cb)
static bool ieee80211_vif_is_mld(const struct ieee80211_vif *vif){ return vif->mld; }
static bool ether_addr_equal(const u8 *a,const u8 *b){return memcmp(a,b,6)==0;}
static u16 get_unaligned_le16(const u8 *p){return (u16)(p[0] | p[1]<<8);}
static const u8 *cfg80211_find_ext_elem(int ext,const u8 *p,size_t n){
    while(n>=2 && (size_t)p[1]+2<=n){
        if(p[0]==255 && p[1] && p[2]==ext)return p;
        size_t used=(size_t)p[1]+2; p+=used;n-=used;
    }
    return NULL;
}
static struct sk_buff *dev_alloc_skb(size_t len){
    struct sk_buff *skb=calloc(1,sizeof(*skb)+len);
    if(!skb)abort();
    skb->capacity=len;
    return skb;
}
static void skb_reserve(struct sk_buff *skb,size_t len){skb->offset+=len;}
static void *skb_put_zero(struct sk_buff *skb,size_t len){
    if(skb->offset+skb->len+len>skb->capacity)abort();
    void *p=skb->data+skb->offset+skb->len;
    skb->len+=len;memset(p,0,len);return p;
}
static void skb_put_data(struct sk_buff *skb,const void *p,size_t len){memcpy(skb_put_zero(skb,len),p,len);}
static int ieee80211_wep_encrypt(struct ieee80211_local *local,struct sk_buff *skb,const u8 *key,u8 len,u8 idx){abort();}
static void kfree_skb(struct sk_buff *skb){free(skb);}
static bool output_wire;
static u16 last_transaction, last_status;
static void ieee80211_tx_skb(struct ieee80211_sub_if_data *sdata,struct sk_buff *skb){
    const u8 *frame=skb->data+skb->offset;
    if(skb->len>=30 && (get_unaligned_le16(frame)&0xfc)==IEEE80211_STYPE_AUTH){
        last_transaction=get_unaligned_le16(frame+26);
        last_status=get_unaligned_le16(frame+28);
    }
    if(output_wire && fwrite(frame,1,skb->len,stdout)!=skb->len)abort();
    free(skb);
}
static unsigned outcome;
static void cfg80211_rx_mlme_mgmt(void *dev,u8 *frame,size_t len){if(!outcome)outcome=1;}
static void run_again(struct ieee80211_sub_if_data *sdata,unsigned long t){}
static void ieee80211_destroy_auth_data(struct ieee80211_sub_if_data *sdata,bool assoc){sdata->u.mgd.auth_data=NULL;}
static void drv_event_callback(struct ieee80211_local *local,struct ieee80211_sub_if_data *sdata,struct ieee80211_event *event){
    if(event->u.mlme.status==MLME_DENIED)outcome=2;
}
static void drv_mgd_complete_tx(struct ieee80211_local *local,struct ieee80211_sub_if_data *sdata,struct ieee80211_prep_tx_info *info){}
static void drv_mgd_prepare_tx(struct ieee80211_local *local,struct ieee80211_sub_if_data *sdata,struct ieee80211_prep_tx_info *info){}
static void ieee80211_auth_challenge(struct ieee80211_sub_if_data *sdata,struct ieee80211_mgmt *mgmt,size_t len){outcome=1;}
static bool ieee80211_mark_sta_auth(struct ieee80211_sub_if_data *sdata){outcome=3;return true;}
static void cfg80211_unlink_bss(void *wiphy,void *bss){}
static int ieee80211_send_assoc(struct ieee80211_sub_if_data *sdata){return 0;}
static bool ieee80211_is_auth(__le16 fc){return le16_to_cpu(fc)==IEEE80211_STYPE_AUTH;}
static bool ieee80211_is_assoc_req(__le16 fc){return le16_to_cpu(fc)==IEEE80211_STYPE_ASSOC_REQ;}
static bool ieee80211_is_reassoc_req(__le16 fc){return le16_to_cpu(fc)==IEEE80211_STYPE_REASSOC_REQ;}
#include "wire.inc"
#include "mlme.inc"
static void status(struct ieee80211_sub_if_data *sdata){
    struct ieee80211_if_managed *ifmgd=&sdata->u.mgd;
#include "status.inc"
}
static void byte(unsigned v){if(putchar((int)(v&255))==EOF)abort();}
static void word(unsigned v){byte(v);byte(v>>8);}
static const u16 algs[]={0,1,2,3,4,5,6,8,9,128};
static void wire_cases(struct ieee80211_sub_if_data *sdata){
    const u8 peer[]={2,0,0,0,0,11};
    const u8 existing[]={255,10,107,0,0,7,2,0,0,0,0,10};
    const u8 ordinary[]={221,4,1,2,3,4};
    const u8 eapol[]={3,0,1,2,3};
    output_wire=true;
    for(unsigned i=0;i<4096;i++){
        sdata->vif.mld=(i&1)!=0;
        u16 alg=algs[(i>>1)%10],trans=(u16)(1+(i>>5)%4);
        if(alg==1 && trans==3)trans=4; /* No WEP crypto in this oracle. */
        const u8 *extra=NULL;size_t len=0;
        if(alg==8){extra=eapol;len=sizeof(eapol);}
        else if(i&64){extra=existing;len=sizeof(existing);}
        else if(i&128){extra=ordinary;len=sizeof(ordinary);}
        ieee80211_send_auth(sdata,trans,alg,(u16)(i*13),extra,len,peer,peer,NULL,0,0,0);
        u8 buf[26];
        ieee80211_send_deauth_disassoc(sdata,peer,peer,i&2?IEEE80211_STYPE_DEAUTH:IEEE80211_STYPE_DISASSOC,(u16)(i*19),true,buf);
    }
    output_wire=false;
}
static void classifications(struct ieee80211_sub_if_data *sdata){
    const u16 statuses[]={0,1,13,14,15,16,30,76,126,127,153,255,65535};
    for(size_t alg=0;alg<10;alg++)
    for(unsigned expected=0;expected<4;expected++)
    for(unsigned trans=0;trans<4;trans++)
    for(size_t st=0;st<13;st++)
    for(unsigned encap=0;encap<2;encap++)
    for(unsigned wrong=0;wrong<2;wrong++){
        struct ieee80211_mgd_auth_data data={.algorithm=algs[alg],.expected_transaction=(u16)(expected+1)};
        struct ieee80211_mgmt mgmt={0};
        mgmt.u.auth.auth_alg=cpu_to_le16(wrong?algs[(alg+1)%10]:algs[alg]);
        mgmt.u.auth.auth_transaction=cpu_to_le16((u16)(trans+1));
        mgmt.u.auth.status_code=cpu_to_le16(statuses[st]);
        mgmt.u.auth.variable[0]=(u8)encap;
        sdata->u.mgd.auth_data=&data;
        outcome=0;
        ieee80211_rx_mgmt_auth(sdata,&mgmt,32+encap);
        byte(outcome);
    }
}
static void retries(struct ieee80211_sub_if_data *sdata){
    /* Exact original entry functions, including exhaustion and status callback. */
    for(unsigned phase=0;phase<3;phase++)
    for(unsigned ack_cap=0;ack_cap<2;ack_cap++)
    for(unsigned ack=0;ack<3;ack++){
        sdata->local->hw.reports_ack=ack_cap!=0;
        sdata->vif.mld=false;
        struct ieee80211_mgd_auth_data auth={.algorithm=phase==1?3:0,.trans=1};
        struct ieee80211_mgd_assoc_data assoc={0};
        struct ieee80211_if_managed *mgd=&sdata->u.mgd;
        mgd->auth_data=phase==2?NULL:&auth;
        mgd->assoc_data=phase==2?&assoc:NULL;
        for(unsigned tries=0;tries<4;tries++){
            int rc=phase==2?ieee80211_do_assoc(sdata):ieee80211_auth(sdata);
            byte(rc==0);
            if(rc)continue;
            unsigned long timeout=phase==2?assoc.timeout:auth.timeout;
            word((unsigned)(timeout-jiffies));
            if(ack_cap && ack<2){
                mgd->status_received=true; mgd->status_acked=ack!=0;
                mgd->status_fc=cpu_to_le16(phase==2?IEEE80211_STYPE_ASSOC_REQ:IEEE80211_STYPE_AUTH);
                status(sdata);
                timeout=phase==2?assoc.timeout:auth.timeout;
                word(ack?(unsigned)(timeout-jiffies):0);
            }
        }
    }
}
static void transaction_fields(struct ieee80211_sub_if_data *sdata){
    const u16 values[]={0,1,2,3,4,255,65534,65535};
    const u16 statuses[]={0,1,76,126,127,153,255,65535};
    const u8 eapol[]={0,0};
    sdata->vif.mld=false;
    sdata->local->hw.reports_ack=false;
    for(size_t alg=0;alg<10;alg++)
    for(size_t i=0;i<8;i++)
    for(size_t j=0;j<8;j++){
        struct ieee80211_mgd_auth_data auth={
            .algorithm=algs[alg],.trans=values[i],.status=statuses[j],
            .data=eapol,.data_len=sizeof(eapol)
        };
        sdata->u.mgd.auth_data=&auth;
        if(ieee80211_auth(sdata))abort();
        word(last_transaction); word(last_status); word(auth.expected_transaction);
    }
}
int main(void){
    struct ieee80211_local local={0};
    struct ieee80211_sub_if_data sdata={.local=&local,.vif={.type=NL80211_IFTYPE_STATION,.addr={2,0,0,0,0,10}}};
    wire_cases(&sdata); classifications(&sdata); retries(&sdata); transaction_fields(&sdata);
    return fflush(stdout)==EOF;
}
