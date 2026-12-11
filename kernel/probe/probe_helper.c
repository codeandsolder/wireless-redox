// SPDX-License-Identifier: GPL-2.0-only
/* Shared native datapath ABI. No legacy wireless subsystem dependency. */
#include <linux/skbuff.h>
#include <linux/if_vlan.h>
#include <linux/if_arp.h>
#include <linux/rtnetlink.h>
#include <linux/etherdevice.h>
#include <linux/slab.h>
#include <linux/netdevice.h>
#include <linux/dma-mapping.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <net/page_pool/helpers.h>

/*
 * SPTs are immutable device-read-only RAM pages. Never export coherent DMA
 * allocations via dma_get_sgtable() into streaming mappings (alias/cache
 * hazards). Allocate ordinary RAM and acquire a real mapping on each device.
 */

struct page *wireless_redox_spt_alloc(void);
void wireless_redox_spt_free(struct page *page);
int wireless_redox_spt_write(struct page *page, u32 offset, const u8 *data,
			     u32 bytes);
int wireless_redox_spt_map(struct device *device, struct page *page, u32 bytes,
			   u64 *address);
void wireless_redox_spt_unmap(struct device *device, u64 address, u32 bytes);

struct page *wireless_redox_spt_alloc(void)
{
	return alloc_page(GFP_KERNEL | __GFP_ZERO);
}

void wireless_redox_spt_free(struct page *page)
{
	__free_page(page);
}

int wireless_redox_spt_write(struct page *page, u32 offset, const u8 *data,
			     u32 bytes)
{
	void *vaddr;

	if (offset > PAGE_SIZE || bytes > PAGE_SIZE - offset)
		return -EINVAL;
	vaddr = kmap_local_page(page);
	memcpy((u8 *)vaddr + offset, data, bytes);
	kunmap_local(vaddr);
	return 0;
}

int wireless_redox_spt_map(struct device *device, struct page *page, u32 bytes,
			   u64 *address)
{
	dma_addr_t mapped;

	if (!bytes || bytes > PAGE_SIZE)
		return -EINVAL;
	mapped = dma_map_page(device, page, 0, bytes, DMA_TO_DEVICE);
	if (dma_mapping_error(device, mapped))
		return -EIO;
	*address = mapped;
	return 0;
}

void wireless_redox_spt_unmap(struct device *device, u64 address, u32 bytes)
{
	dma_unmap_page(device, (dma_addr_t)address, bytes, DMA_TO_DEVICE);
}

/* RXDMA uses the original page-pool mapping, excluding skb headroom. */

#define REDOX_RX_BYTES 2048U
#define REDOX_RX_HEADROOM ALIGN(NET_SKB_PAD, 128)

struct page_pool *wireless_redox_rx_pool_create(struct device *dev, u32 count,
                                               bool shared);
void wireless_redox_rx_pool_destroy(struct page_pool *pool);
int wireless_redox_rx_page_alloc(struct page_pool *pool, struct page **out,
                                 u8 **data, u64 *address);
void wireless_redox_rx_page_sync(struct page_pool *pool, struct page *page);
void wireless_redox_rx_page_put(struct page_pool *pool, struct page *page);
int wireless_redox_rx_page_map_shared(struct device *wlan, struct device *edma,
                                      struct page *page, u64 *address);
void wireless_redox_rx_page_unmap_shared(struct device *wlan, struct device *edma,
                                        u64 address);

struct page_pool *wireless_redox_rx_pool_create(struct device *dev, u32 count,
                                               bool shared)
{
	struct page_pool_params params = {
		.order = 0,
		.pool_size = count,
		.nid = NUMA_NO_NODE,
		.dev = dev,
		.dma_dir = DMA_FROM_DEVICE,
		.max_len = REDOX_RX_BYTES,
		.offset = REDOX_RX_HEADROOM,
		.flags = shared ? 0 : PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV,
	};

	BUILD_BUG_ON(REDOX_RX_HEADROOM + REDOX_RX_BYTES > PAGE_SIZE);
	/* RX skbs may outlive the driver. This kernel must track outstanding
	 * page-pool DMA maps so destruction unmaps them before device teardown.
	 */
	if (!shared && !PP_DMA_INDEX_BITS)
		return ERR_PTR(-EOPNOTSUPP);
	return page_pool_create(&params);
}

void wireless_redox_rx_pool_destroy(struct page_pool *pool)
{
	page_pool_destroy(pool);
}

int wireless_redox_rx_page_alloc(struct page_pool *pool, struct page **out,
				 u8 **data, u64 *address)
{
	struct page *page;
	u64 dma;

	/* All bytes Rust can later read must have been initialized. Fresh
	 * pages are zeroed; recycled pages were initialized at allocation.
	 */
	page = page_pool_alloc_pages(pool, GFP_ATOMIC | __GFP_ZERO | __GFP_NOWARN |
				    (pool->dma_map ? 0 : GFP_DMA32));
	if (!page)
		return -ENOMEM;
	dma = 0;
	if (!page_address(page) || (pool->dma_map &&
	    check_add_overflow((u64)page_pool_get_dma_addr(page),
			       (u64)REDOX_RX_HEADROOM, &dma))) {
		page_pool_put_full_page(pool, page, false);
		return -EINVAL;
	}
	*out = page;
	*data = (u8 *)page_address(page) + REDOX_RX_HEADROOM;
	*address = dma;
	return 0;
}

void wireless_redox_rx_page_sync(struct page_pool *pool, struct page *page)
{
	page_pool_dma_sync_for_cpu(pool, page, 0, REDOX_RX_BYTES);
}

void wireless_redox_rx_page_put(struct page_pool *pool, struct page *page)
{
	/* Returns can run on any CPU, not just the allocation worker. */
	page_pool_put_full_page(pool, page, false);
}

/*
 * A PPE-capable pool recycles ordinary RAM without a persistent DMA map.
 * Acquire both streaming views of the exact data window transactionally.
 * Unlike the ordinary page-pool map, each view is bidirectional and must
 * never substitute backing. No CPU access is permitted until both maps
 * have been retired after the terminal completion or the group fence.
 */
int wireless_redox_rx_page_map_shared(struct device *wlan, struct device *edma,
                                      struct page *page, u64 *address)
{
	dma_addr_t first, second;
	int ret;

	if (!wlan || !edma || wlan == edma || !page || !address)
		return -EINVAL;
	first = dma_map_page_no_bounce(wlan, page, REDOX_RX_HEADROOM,
				       REDOX_RX_BYTES, DMA_BIDIRECTIONAL);
	if (dma_mapping_error(wlan, first))
		return -EIO;
	if (!IS_ALIGNED(first, 128) || (u64)first > (1ULL << 32) - REDOX_RX_BYTES) {
		ret = -ERANGE;
		goto unmap_first;
	}
	second = dma_map_page_no_bounce(edma, page, REDOX_RX_HEADROOM,
					REDOX_RX_BYTES, DMA_BIDIRECTIONAL);
	if (dma_mapping_error(edma, second)) {
		ret = -EIO;
		goto unmap_first;
	}
	if (first != second) {
		ret = -EXDEV;
		goto unmap_second;
	}
	*address = first;
	return 0;

unmap_second:
	dma_unmap_page(edma, second, REDOX_RX_BYTES, DMA_BIDIRECTIONAL);
unmap_first:
	dma_unmap_page(wlan, first, REDOX_RX_BYTES, DMA_BIDIRECTIONAL);
	return ret;
}

void wireless_redox_rx_page_unmap_shared(struct device *wlan, struct device *edma,
                                        u64 address)
{
	/* Both original views have the same bus address, but each map owns
	 * its own lifetime and synchronization. The caller has stopped all
	 * hardware access to this page before either unmap.
	 */
	dma_unmap_page(edma, (dma_addr_t)address, REDOX_RX_BYTES, DMA_BIDIRECTIONAL);
	dma_unmap_page(wlan, (dma_addr_t)address, REDOX_RX_BYTES, DMA_BIDIRECTIONAL);
}

/* RX delivery uses an aligned linear header and referenced page fragments. */
int wireless_redox_rx_skb_fragment(struct sk_buff *skb, struct page *page,
                                  u32 offset, u32 bytes);
int wireless_redox_rx_skb_deliver(struct sk_buff *skb, struct net_device *dev,
                                 bool checksum_verified);

int wireless_redox_rx_skb_fragment(struct sk_buff *skb, struct page *page,
                                  u32 offset, u32 bytes)
{
	unsigned int index = skb_shinfo(skb)->nr_frags;

	if (!bytes || offset > REDOX_RX_BYTES ||
	    bytes > REDOX_RX_BYTES - offset || index >= MAX_SKB_FRAGS)
		return -EINVAL;
	/* The Rust CPU owner remains live through staging. Each skb owns a
	 * separate page-pool reference, including sibling A-MSDU subframes.
	 */
	page_pool_ref_page(page);
	skb_mark_for_recycle(skb);
	skb_add_rx_frag(skb, index, page, REDOX_RX_HEADROOM + offset,
	                bytes, PAGE_SIZE);
	skb_shinfo(skb)->flags |= SKBFL_SHARED_FRAG;
	return 0;
}

int wireless_redox_rx_skb_deliver(struct sk_buff *skb, struct net_device *dev,
                                 bool checksum_verified)
{
	skb->protocol = eth_type_trans(skb, dev);
	skb->ip_summed = checksum_verified ? CHECKSUM_UNNECESSARY : CHECKSUM_NONE;
	return netif_receive_skb(skb);
}

/* A native monitor netdev is not an Ethernet receive target. Registration
 * and unregister are serialized by the caller's RTNL/host admission barrier.
 * A separate reference keeps the object alive through admitted NAPI callbacks.
 */
int wireless_redox_monitor_dev_hold(struct net_device *dev);
void wireless_redox_monitor_dev_put(struct net_device *dev);
u32 wireless_redox_monitor_frag_limit(void);
int wireless_redox_monitor_skb_chain(struct sk_buff *head, struct sk_buff *part);
int wireless_redox_monitor_skb_deliver(struct sk_buff *skb, struct net_device *dev);

int wireless_redox_monitor_dev_hold(struct net_device *dev)
{
	/* A retained reference is not permission to unregister concurrently. */
	ASSERT_RTNL();
	if (dev->reg_state != NETREG_REGISTERED ||
	    dev->type != ARPHRD_IEEE80211_RADIOTAP || !netif_running(dev))
		return -EINVAL;
	dev_hold(dev);
	return 0;
}

void wireless_redox_monitor_dev_put(struct net_device *dev)
{
	dev_put(dev);
}

u32 wireless_redox_monitor_frag_limit(void)
{
	return MAX_SKB_FRAGS;
}

/* Private page-backed skb children, with no nested frag_list. Head may
 * already own direct page fragments. On failure neither owner changes.
 */
int wireless_redox_monitor_skb_chain(struct sk_buff *head, struct sk_buff *part)
{
	struct sk_buff **tail;
	u32 length, data_len, truesize;

	if (skb_shared(head) || skb_cloned(head) || skb_shared(part) ||
	    skb_cloned(part) || !part->len || part->next ||
	    skb_shinfo(part)->frag_list ||
	    check_add_overflow(head->len, part->len, &length) ||
	    check_add_overflow(head->data_len, part->len, &data_len) ||
	    check_add_overflow(head->truesize, part->truesize, &truesize))
		return -EINVAL;
	tail = &skb_shinfo(head)->frag_list;
	while (*tail)
		tail = &(*tail)->next;
	*tail = part;
	head->len = length;
	head->data_len = data_len;
	head->truesize = truesize;
	skb_shinfo(head)->flags |= SKBFL_SHARED_FRAG;
	return 0;
}

int wireless_redox_monitor_skb_deliver(struct sk_buff *skb, struct net_device *dev)
{
	/* Match the native mac80211 monitor receive convention, not
	 * eth_type_trans(): the data starts at the radiotap header. */
	if (!netif_running(dev)) {
		kfree_skb(skb);
		return NET_RX_DROP;
	}
	skb->dev = dev;
	skb_reset_mac_header(skb);
	skb->ip_summed = CHECKSUM_UNNECESSARY;
	skb->pkt_type = PACKET_OTHERHOST;
	skb->protocol = htons(ETH_P_802_2);
	if (dev->pcpu_stat_type == NETDEV_PCPU_STAT_TSTATS && dev->tstats)
		dev_sw_netstats_rx_add(dev, skb->len);
	return netif_receive_skb(skb);
}

/*
 * Private dummy netdev/NAPI pair. No busy poll, netpoll, or GRO submission
 * is exposed through this interface. The callback cookie is retained by
 * the Rust registration until deletion and synchronization.
 */
struct wireless_redox_napi {
	struct napi_struct napi;
	struct net_device *dev;
	void *cookie;
	int (*poll)(void *, int);
};

struct wireless_redox_napi *wireless_redox_napi_create(
	void *cookie, int (*poll)(void *, int), int weight);
void wireless_redox_napi_enable(struct wireless_redox_napi *owner);
void wireless_redox_napi_disable(struct wireless_redox_napi *owner);
void wireless_redox_napi_schedule(struct wireless_redox_napi *owner);
bool wireless_redox_napi_complete(struct wireless_redox_napi *owner, int done);
void wireless_redox_napi_destroy(struct wireless_redox_napi *owner);

static int wireless_redox_napi_poll(struct napi_struct *napi, int budget)
{
	struct wireless_redox_napi *owner =
		container_of(napi, struct wireless_redox_napi, napi);

	return owner->poll(owner->cookie, budget);
}

struct wireless_redox_napi *wireless_redox_napi_create(
	void *cookie, int (*poll)(void *, int), int weight)
{
	struct wireless_redox_napi *owner;

	if (weight <= 0 || weight > NAPI_POLL_WEIGHT)
		return NULL;
	owner = kzalloc(sizeof(*owner), GFP_KERNEL);
	if (!owner)
		return NULL;
	owner->dev = alloc_netdev_dummy(0);
	if (!owner->dev) {
		kfree(owner);
		return NULL;
	}
	owner->cookie = cookie;
	owner->poll = poll;
	set_bit(NAPI_STATE_NO_BUSY_POLL, &owner->napi.state);
	netif_napi_add_weight(owner->dev, &owner->napi,
			     wireless_redox_napi_poll, weight);
	return owner;
}

void wireless_redox_napi_enable(struct wireless_redox_napi *owner)
{
	napi_enable(&owner->napi);
}

void wireless_redox_napi_disable(struct wireless_redox_napi *owner)
{
	napi_disable(&owner->napi);
}

void wireless_redox_napi_schedule(struct wireless_redox_napi *owner)
{
	napi_schedule(&owner->napi);
}

bool wireless_redox_napi_complete(struct wireless_redox_napi *owner, int done)
{
	return napi_complete_done(&owner->napi, done);
}

void wireless_redox_napi_destroy(struct wireless_redox_napi *owner)
{
	netif_napi_del(&owner->napi);
	free_netdev(owner->dev);
	kfree(owner);
}

/* The skb owner is retained by Rust across all streaming DMA mappings. */
int wireless_redox_tx_shape(const struct sk_buff *skb, u32 *head, u32 *total,
			   u32 *fragments, bool *partial, bool *gso);
int wireless_redox_tx_fragment(const struct sk_buff *skb, u32 index, u32 *bytes);
int wireless_redox_tx_map(struct device *dev, struct sk_buff *skb, u32 piece,
			 u32 bytes, u64 *address);
void wireless_redox_tx_unmap(struct device *dev, u64 address, u32 bytes,
			     bool fragment);

int wireless_redox_tx_shape(const struct sk_buff *skb, u32 *head, u32 *total,
			   u32 *fragments, bool *partial, bool *gso)
{
	if (skb_shared(skb) || skb_has_frag_list(skb))
		return -EOPNOTSUPP;
	*head = skb_headlen(skb);
	*total = skb->len;
	*fragments = skb_shinfo(skb)->nr_frags;
	*partial = skb->ip_summed == CHECKSUM_PARTIAL;
	*gso = skb_is_gso(skb);
	return 0;
}

int wireless_redox_tx_fragment(const struct sk_buff *skb, u32 index, u32 *bytes)
{
	const skb_frag_t *frag;

	if (index >= skb_shinfo(skb)->nr_frags)
		return -EINVAL;
	frag = &skb_shinfo(skb)->frags[index];
	/* Provider-owned net_iov DMA mappings have a different lifetime and
	 * must not be released with dma_unmap_page. Do not advertise them.
	 */
	if (skb_frag_is_net_iov(frag))
		return -EOPNOTSUPP;
	*bytes = skb_frag_size(frag);
	return 0;
}

int wireless_redox_tx_map(struct device *dev, struct sk_buff *skb, u32 piece,
			 u32 bytes, u64 *address)
{
	dma_addr_t mapped;
	u32 length;
	int ret;

	if (!bytes)
		return -EINVAL;
	if (!piece) {
		if (bytes != skb_headlen(skb))
			return -EINVAL;
		mapped = dma_map_single(dev, skb->data, bytes, DMA_TO_DEVICE);
	} else {
		ret = wireless_redox_tx_fragment(skb, piece - 1, &length);
		if (ret)
			return ret;
		if (bytes != length)
			return -EINVAL;
		mapped = skb_frag_dma_map(dev, &skb_shinfo(skb)->frags[piece - 1],
					  0, bytes, DMA_TO_DEVICE);
	}
	if (dma_mapping_error(dev, mapped))
		return -EIO;
	*address = mapped;
	return 0;
}

void wireless_redox_tx_unmap(struct device *dev, u64 address, u32 bytes,
			     bool fragment)
{
	if (fragment)
		dma_unmap_page(dev, (dma_addr_t)address, bytes, DMA_TO_DEVICE);
	else
		dma_unmap_single(dev, (dma_addr_t)address, bytes, DMA_TO_DEVICE);
}

/* Only extract Linux skb metadata. TCP validation and admission stay in Rust. */
struct wireless_redox_gso_metadata {
	u32 flags;
	s32 network;
	s32 transport;
	s32 checksum_start;
	u16 checksum_offset;
	u16 mss;
	u16 segments;
	u8 encapsulated;
	u8 vlan;
};

void wireless_redox_gso_metadata(const struct sk_buff *skb,
			       struct wireless_redox_gso_metadata *out);

void wireless_redox_gso_metadata(const struct sk_buff *skb,
			       struct wireless_redox_gso_metadata *out)
{
	out->flags = skb_shinfo(skb)->gso_type;
	out->network = skb_network_offset(skb);
	out->transport = skb_transport_header_was_set(skb) ?
		skb_transport_offset(skb) : -1;
	out->checksum_start = skb_checksum_start_offset(skb);
	out->checksum_offset = skb->csum_offset;
	out->mss = skb_shinfo(skb)->gso_size;
	out->segments = skb_shinfo(skb)->gso_segs;
	out->encapsulated = skb->encapsulation;
	out->vlan = skb_vlan_tag_present(skb);
}
