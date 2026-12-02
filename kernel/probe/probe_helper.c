// SPDX-License-Identifier: GPL-2.0-only
#include <linux/skbuff.h>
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
