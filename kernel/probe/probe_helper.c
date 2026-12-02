// SPDX-License-Identifier: GPL-2.0-only
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/dma-mapping.h>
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
