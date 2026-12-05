// SPDX-License-Identifier: GPL-2.0-only
/* Minimal userspace environment for the extracted original cfg80211
 * comparator, hidden beacon combination, unlink, expiry and pressure
 * functions. Only the list/RCU/allocation bookkeeping is adapted.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
struct list_head { struct list_head *next, *prev; };
static void INIT_LIST_HEAD(struct list_head *head) { head->next = head->prev = head; }
static bool list_empty(const struct list_head *head) { return head->next == head; }
static void list_add(struct list_head *node, struct list_head *head)
{
    node->prev = head;
    node->next = head->next;
    head->next->prev = node;
    head->next = node;
}
static void list_add_tail(struct list_head *node, struct list_head *head) { list_add(node,head->prev); }
static void list_del(struct list_head *node)
{
    node->next->prev = node->prev;
    node->prev->next = node->next;
}
static void list_del_init(struct list_head *node) { list_del(node); INIT_LIST_HEAD(node); }

#define container_of(ptr,type,field) ((type *)((char *)(ptr)-offsetof(type,field)))
#define list_entry(ptr,type,field) container_of(ptr,type,field)
#define list_for_each_entry(pos,head,field) \
    for (struct list_head *it_=(head)->next; it_!=(head) && ((pos)=list_entry(it_,__typeof__(*(pos)),field),true); it_=it_->next)
#define list_for_each_entry_safe(pos,tmp,head,field) \
    for (struct list_head *it_=(head)->next,*next_=it_->next; it_!=(head) && \
        ((pos)=list_entry(it_,__typeof__(*(pos)),field),(tmp)=list_entry(next_,__typeof__(*(tmp)),field),(void)(tmp),true); \
        it_=next_,next_=it_->next)

struct ieee80211_channel { int center_freq, freq_offset; };
struct cfg80211_bss_ies { size_t len; u8 data[34]; };
struct cfg80211_bss {
    struct ieee80211_channel *channel;
    const struct cfg80211_bss_ies *ies, *beacon_ies;
    struct cfg80211_bss *hidden_beacon_bss;
    struct list_head nontrans_list;
    u16 capability;
    u8 bssid[6];
};
struct cfg80211_internal_bss {
    struct cfg80211_bss pub;
    struct list_head list, hidden_list;
    int refcount, hold, rbn;
    unsigned long ts;
    unsigned tag;
};
struct cfg80211_registered_device { struct list_head bss_list; unsigned bss_entries, bss_generation; int bss_tree,bss_lock; };
#define WLAN_EID_SSID 0
#define WLAN_EID_MESH_CONFIG 113
#define WLAN_EID_MESH_ID 114
#define WLAN_CAPABILITY_IS_STA_BSS(capability) (((capability)&3)==0)
#define rcu_access_pointer(p) (p)
#define rcu_assign_pointer(p,v) ((p)=(v))
#define ether_addr_equal(a,b) (!memcmp((a),(b),6))
static bool warn_on(bool condition) { return condition; }
#define WARN_ON(c) warn_on(!!(c))
#define WARN_ON_ONCE(c) (!!(c))
#define WARN_ONCE(c,...) do { if (c) abort(); } while (0)
#define lockdep_assert_held(p) ((void)(p))
#define atomic_read(p) (*(p))
#define time_after(a,b) ((long)((b)-(a))<0)
#define time_before(a,b) time_after(b,a)
#define rb_erase(node,tree) do { (void)(node); (void)(tree); } while (0)
static void bss_ref_put(struct cfg80211_registered_device *rdev, struct cfg80211_internal_bss *entry)
{
    (void)rdev;
    /* The fixture never frees any entry; the original unlink function
     * still performs its real hidden-list and publication changes. */
    entry->refcount--;
}
static const u8 *cfg80211_find_ie(u8 id,const u8 *data,size_t len)
{
    while (len>=2 && (size_t)data[1]+2<=len) {
        size_t extent=(size_t)data[1]+2;
        if (data[0]==id) return data;
        len-=extent;
        data+=extent;
    }
    return NULL;
}
#include "functions.inc"

static struct ieee80211_channel channels[]={{2412,0},{2437,0}};
static void reset(struct cfg80211_registered_device *rdev)
{
    memset(rdev,0,sizeof(*rdev));
    INIT_LIST_HEAD(&rdev->bss_list);
}
static void init_entry(struct cfg80211_internal_bss *e,struct cfg80211_bss_ies *ies,
                       unsigned code,bool beacon,unsigned address,unsigned frequency,
                       unsigned long ts,unsigned tag)
{
    memset(e,0,sizeof(*e));
    memset(ies,0,sizeof(*ies));
    if (code) {
        unsigned length=code<=33?code-1:code-33;
        ies->data[1]=(u8)length;
        if (code>33) memset(ies->data+2,'a',length);
        ies->len=length+2;
    }
    e->pub.channel=&channels[frequency];
    e->pub.ies=ies;
    e->pub.beacon_ies=beacon?ies:NULL;
    e->pub.capability=1;
    e->pub.bssid[0]=2;
    e->pub.bssid[5]=(u8)(1+address);
    e->refcount=1;
    e->ts=ts;
    e->tag=tag;
    INIT_LIST_HEAD(&e->list);
    INIT_LIST_HEAD(&e->hidden_list);
    INIT_LIST_HEAD(&e->pub.nontrans_list);
}
static void append(struct cfg80211_registered_device *rdev,struct cfg80211_internal_bss *e)
{
    list_add_tail(&e->list,&rdev->bss_list);
    rdev->bss_entries++;
}
static void attach(struct cfg80211_internal_bss *root,struct cfg80211_internal_bss *child)
{
    child->pub.hidden_beacon_bss=&root->pub;
    child->pub.beacon_ies=root->pub.beacon_ies;
    list_add(&child->hidden_list,&root->hidden_list);
}
static void name_cases(void)
{
    for (unsigned root=0;root<66;root++)
    for (unsigned probe=0;probe<66;probe++)
    for (unsigned address=0;address<2;address++)
    for (unsigned frequency=0;frequency<2;frequency++)
    for (unsigned reverse=0;reverse<2;reverse++) {
        struct cfg80211_registered_device rdev;
        struct cfg80211_internal_bss a,b;
        struct cfg80211_bss_ies aies,bies;
        reset(&rdev);
        init_entry(&a,&aies,root,true,0,0,1,1);
        init_entry(&b,&bies,probe,false,address,frequency,2,2);
        if (!cmp_bss(&b.pub,&a.pub,BSS_CMP_REGULAR)) {
            puts("1");
            continue;
        }
        if (reverse) {
            append(&rdev,&b);
            if (!cfg80211_combine_bsses(&rdev,&a)) abort();
        } else if (!cmp_bss(&b.pub,&a.pub,BSS_CMP_HIDE_ZLEN) ||
                   !cmp_bss(&b.pub,&a.pub,BSS_CMP_HIDE_NUL)) {
            attach(&a,&b);
        }
        printf("%d\n",b.pub.hidden_beacon_bss?2:0);
    }
}
static const unsigned orders[][3]={{0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
static void owner_cases(void)
{
    for (unsigned order=0;order<6;order++)
    for (unsigned t0=0;t0<3;t0++)
    for (unsigned t1=0;t1<3;t1++)
    for (unsigned t2=0;t2<3;t2++)
    for (unsigned holds=0;holds<8;holds++)
    for (unsigned mode=0;mode<4;mode++) {
        struct cfg80211_registered_device rdev;
        struct cfg80211_internal_bss entries[3],*e;
        struct cfg80211_bss_ies ies[3];
        unsigned times[]={t0,t1,t2};
        unsigned long base=mode==3?~0UL-1:10;
        reset(&rdev);
        for (unsigned i=0;i<3;i++) {
            init_entry(&entries[i],&ies[i],i==0?1:34,i!=1,i==2,0,base+times[i],1U<<i);
            entries[i].hold=(holds>>i)&1U;
        }
        for(unsigned i=0;i<3;i++) append(&rdev,&entries[orders[order][i]]);
        attach(&entries[0],&entries[1]);
        if (mode==0) {
            (void)cfg80211_bss_expire_oldest(&rdev);
        } else {
            unsigned long cutoff=base+(mode==1?1:3);
            /* Rust retires one allocation at a time; compare after draining
             * the original expiry function to its fixed point. */
            unsigned old;
            do {
                old=rdev.bss_entries;
                __cfg80211_bss_expire(&rdev,cutoff);
            } while (old!=rdev.bss_entries);
        }
        unsigned remaining=0;
        list_for_each_entry(e,&rdev.bss_list,list) remaining|=e->tag;
        printf("%u\n",remaining);
    }
}
int main(void)
{
    name_cases();
    owner_cases();
    return 0;
}
