// SPDX-License-Identifier: GPL-2.0-only
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/dma-mapping.h>
#include <linux/delay.h>
#include <asm/barrier.h>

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
int wireless_redox_skb_expose(struct sk_buff *packet, u32 offset, u32 bytes);
void wireless_redox_skb_put(struct sk_buff *packet, u32 bytes);
int wireless_redox_dma_map_single(void *device, u8 *data,
				 u32 bytes, u32 direction, u64 *address);
void wireless_redox_dma_unmap_single(void *device, u64 address,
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

/* Publish a checked subrange of a uniquely owned, unmapped, empty skb. */
int wireless_redox_skb_expose(struct sk_buff *packet, u32 offset, u32 bytes)
{
	u32 capacity = skb_tailroom(packet);

	if (packet->len || skb_is_nonlinear(packet) || skb_shared(packet) ||
	    skb_cloned(packet) || offset > capacity || bytes > capacity - offset)
		return -EINVAL;
	skb_reserve(packet, offset);
	skb_put(packet, bytes);
	return 0;
}

void wireless_redox_skb_put(struct sk_buff *packet, u32 bytes)
{
	skb_put(packet, bytes);
}

int wireless_redox_dma_map_single(void *device, u8 *data,
				 u32 bytes, u32 direction, u64 *address)
{
	dma_addr_t mapped;

	mapped = dma_map_single(device, data, bytes, (enum dma_data_direction)direction);
	if (dma_mapping_error(device, mapped))
		return -EIO;
	*address = mapped;
	return 0;
}

void wireless_redox_dma_unmap_single(void *device, u64 address,
				     u32 bytes, u32 direction)
{
	dma_unmap_single(device, (dma_addr_t)address, bytes,
			 (enum dma_data_direction)direction);
}

int wireless_redox_dma_mask_32(void *device);

int wireless_redox_dma_mask_32(void *device)
{
	return dma_set_mask_and_coherent(device, DMA_BIT_MASK(32));
}

