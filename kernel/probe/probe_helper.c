// SPDX-License-Identifier: GPL-2.0-only
#include <linux/skbuff.h>
#include <linux/if_vlan.h>
#include <linux/etherdevice.h>
#include <linux/slab.h>
#include <linux/netdevice.h>
#include <linux/dma-mapping.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/delay.h>
#include <linux/spinlock.h>
#include <asm/barrier.h>
#include <net/mac80211.h>

/*
 * Compile in the actual kernel/backports header context. No raw sk_buff
 * or ieee80211_tx_info pointer crosses this diagnostic boundary.
 */
u64 wireless_redox_probe_layout(void);

u64 wireless_redox_probe_layout(void)
{
	return (u64)sizeof(struct ieee80211_tx_info) << 32 |
	       sizeof_field(struct sk_buff, cb);
}


// Expose the architecture DMA barrier to the Rust kernel adapter.
void wireless_redox_dma_wmb(void);

void wireless_redox_dma_wmb(void)
{
	dma_wmb();
}

u32 wireless_redox_dma_read_once(const u32 *address);
void wireless_redox_dma_rmb(void);
void wireless_redox_mmio_mb(void);

u32 wireless_redox_dma_read_once(const u32 *address)
{
	return READ_ONCE(*address);
}

void wireless_redox_dma_rmb(void)
{
	dma_rmb();
}

void wireless_redox_mmio_mb(void)
{
	mb();
}


void wireless_redox_dma_publish_head(u32 *address, u32 words);
void wireless_redox_dma_publish_tail(u32 *address, u32 words);

void wireless_redox_dma_publish_head(u32 *address, u32 words)
{
	dma_wmb();
	WRITE_ONCE(*address, words);
}

void wireless_redox_dma_publish_tail(u32 *address, u32 words)
{
	dma_mb();
	WRITE_ONCE(*address, words);
}

/* Hybrid CMEM selector readback uses the reference non-sleeping delay. */
void wireless_redox_delay_ms(void);

void wireless_redox_delay_ms(void)
{
	mdelay(1);
}

/* Narrow kernel operations: ownership and transfer policy stay in Rust. */
struct sk_buff *wireless_redox_skb_alloc(u32 bytes);
void wireless_redox_skb_free(struct sk_buff *packet);
u8 *wireless_redox_skb_data(struct sk_buff *packet);
u32 wireless_redox_skb_tailroom(const struct sk_buff *packet);
void wireless_redox_skb_put(struct sk_buff *packet, u32 bytes);
int wireless_redox_dma_map_single(struct device *device, u8 *data,
				 u32 bytes, u32 direction, u64 *address);
void wireless_redox_dma_unmap_single(struct device *device, u64 address,
				     u32 bytes, u32 direction);

struct sk_buff *wireless_redox_skb_alloc(u32 bytes)
{
	return dev_alloc_skb(bytes);
}

void wireless_redox_skb_free(struct sk_buff *packet)
{
	dev_kfree_skb_any(packet);
}

u8 *wireless_redox_skb_data(struct sk_buff *packet)
{
	return packet->data;
}

u32 wireless_redox_skb_tailroom(const struct sk_buff *packet)
{
	return skb_tailroom(packet);
}

void wireless_redox_skb_put(struct sk_buff *packet, u32 bytes)
{
	skb_put(packet, bytes);
}

int wireless_redox_dma_map_single(struct device *device, u8 *data,
				 u32 bytes, u32 direction, u64 *address)
{
	dma_addr_t mapped;

	mapped = dma_map_single(device, data, bytes, (enum dma_data_direction)direction);
	if (dma_mapping_error(device, mapped))
		return -EIO;
	*address = mapped;
	return 0;
}

void wireless_redox_dma_unmap_single(struct device *device, u64 address,
				     u32 bytes, u32 direction)
{
	dma_unmap_single(device, (dma_addr_t)address, bytes,
			 (enum dma_data_direction)direction);
}

int wireless_redox_dma_mask_32(struct device *device);

int wireless_redox_dma_mask_32(struct device *device)
{
	return dma_set_mask_and_coherent(device, DMA_BIT_MASK(32));
}

/* Architecture IRQ-save lock operations for the Rust generic Lock backend. */
void wireless_redox_raw_lock_init(raw_spinlock_t *lock, const char *name,
				 struct lock_class_key *key);
unsigned long wireless_redox_raw_lock_irqsave(raw_spinlock_t *lock);
bool wireless_redox_raw_trylock_irqsave(raw_spinlock_t *lock, unsigned long *flags);
void wireless_redox_raw_unlock_irqrestore(raw_spinlock_t *lock, unsigned long flags);
void wireless_redox_raw_lock_assert_held(raw_spinlock_t *lock);

void wireless_redox_raw_lock_init(raw_spinlock_t *lock, const char *name,
				 struct lock_class_key *key)
{
#ifdef CONFIG_DEBUG_SPINLOCK
	__raw_spin_lock_init(lock, name, key, LD_WAIT_SPIN);
#else
	(void)name;
	(void)key;
	raw_spin_lock_init(lock);
#endif
}

unsigned long wireless_redox_raw_lock_irqsave(raw_spinlock_t *lock)
{
	unsigned long flags;

	raw_spin_lock_irqsave(lock, flags);
	return flags;
}

bool wireless_redox_raw_trylock_irqsave(raw_spinlock_t *lock, unsigned long *flags)
{
	unsigned long saved;

	if (!raw_spin_trylock_irqsave(lock, saved))
		return false;
	*flags = saved;
	return true;
}

void wireless_redox_raw_unlock_irqrestore(raw_spinlock_t *lock, unsigned long flags)
{
	raw_spin_unlock_irqrestore(lock, flags);
}

void wireless_redox_raw_lock_assert_held(raw_spinlock_t *lock)
{
	lockdep_assert_held(lock);
}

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
#include <net/page_pool/helpers.h>

#define REDOX_RX_BYTES 2048U
#define REDOX_RX_HEADROOM ALIGN(NET_SKB_PAD, 128)

struct page_pool *wireless_redox_rx_pool_create(struct device *dev, u32 count);
void wireless_redox_rx_pool_destroy(struct page_pool *pool);
int wireless_redox_rx_page_alloc(struct page_pool *pool, struct page **out,
                                 u8 **data, u64 *address);
void wireless_redox_rx_page_sync(struct page_pool *pool, struct page *page);
void wireless_redox_rx_page_put(struct page_pool *pool, struct page *page);

struct page_pool *wireless_redox_rx_pool_create(struct device *dev, u32 count)
{
	struct page_pool_params params = {
		.order = 0,
		.pool_size = count,
		.nid = NUMA_NO_NODE,
		.dev = dev,
		.dma_dir = DMA_FROM_DEVICE,
		.max_len = REDOX_RX_BYTES,
		.offset = REDOX_RX_HEADROOM,
		.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV,
	};

	BUILD_BUG_ON(REDOX_RX_HEADROOM + REDOX_RX_BYTES > PAGE_SIZE);
	/* RX skbs may outlive the driver. This kernel must track outstanding
	 * page-pool DMA maps so destruction unmaps them before device teardown.
	 */
	if (!PP_DMA_INDEX_BITS)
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
	page = page_pool_alloc_pages(pool, GFP_ATOMIC | __GFP_ZERO | __GFP_NOWARN);
	if (!page)
		return -ENOMEM;
	if (!page_address(page) ||
	    check_add_overflow((u64)page_pool_get_dma_addr(page),
			       (u64)REDOX_RX_HEADROOM, &dma)) {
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

/* RX delivery uses an aligned linear header and referenced page fragments. */
struct sk_buff *wireless_redox_rx_skb_alloc(u32 bytes);
int wireless_redox_rx_skb_append(struct sk_buff *skb, const u8 *data, u32 bytes);
int wireless_redox_rx_skb_fragment(struct sk_buff *skb, struct page *page,
                                  u32 offset, u32 bytes);
int wireless_redox_rx_skb_deliver(struct sk_buff *skb, struct net_device *dev,
                                 bool checksum_verified);

struct sk_buff *wireless_redox_rx_skb_alloc(u32 bytes)
{
	return netdev_alloc_skb_ip_align(NULL, bytes);
}

int wireless_redox_rx_skb_append(struct sk_buff *skb, const u8 *data, u32 bytes)
{
	if (skb_is_nonlinear(skb) || bytes > skb_tailroom(skb))
		return -EINVAL;
	skb_put_data(skb, data, bytes);
	return 0;
}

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
