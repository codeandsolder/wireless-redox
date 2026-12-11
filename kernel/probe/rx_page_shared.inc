/* SPDX-License-Identifier: GPL-2.0-only */
/* Shared by the kernel helper and the userspace DMA contract fixture. */
#define REDOX_RX_BYTES 2048U
#define REDOX_RX_HEADROOM ALIGN(NET_SKB_PAD, 128)

int wireless_redox_rx_page_map_shared(struct device *wlan, struct device *edma,
                                      struct page *page, u64 *address);
void wireless_redox_rx_page_unmap_shared(struct device *wlan, struct device *edma,
                                        u64 address);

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
