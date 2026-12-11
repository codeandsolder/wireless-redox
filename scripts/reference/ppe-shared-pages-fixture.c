/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdbool.h>

typedef uint64_t dma_addr_t;
typedef uint64_t u64;
#define NET_SKB_PAD 64
#define ALIGN(x, a) (((x) + (a) - 1) & ~((a) - 1))
#define IS_ALIGNED(x, a) (!((x) & ((a) - 1)))
#define DMA_BIDIRECTIONAL 0
#define DMA_MAPPING_ERROR UINT64_MAX

struct page { unsigned number; };
struct device {
	dma_addr_t requested;
	bool mapped;
};
static struct page page = { 17 };
static struct device wlan, edma;
static unsigned maps, unmaps;
static struct { struct device *device; dma_addr_t address; } order[2];
static dma_addr_t dma_map_page_no_bounce(struct device *device, struct page *p,
                                       size_t offset, size_t size, int direction)
{
	assert(p == &page && offset == 128 && size == 2048);
	assert(direction == DMA_BIDIRECTIONAL && !device->mapped);
	assert(device == (maps ? &edma : &wlan));
	maps++;
	if (device->requested == DMA_MAPPING_ERROR)
		return DMA_MAPPING_ERROR;
	device->mapped = true;
	return device->requested;
}
static int dma_mapping_error(struct device *device, dma_addr_t address)
{
	assert(device == &wlan || device == &edma);
	return address == DMA_MAPPING_ERROR;
}
static void dma_unmap_page(struct device *device, dma_addr_t address,
                           size_t size, int direction)
{
	assert(device->mapped && address == device->requested && size == 2048);
	assert(direction == DMA_BIDIRECTIONAL && unmaps < 2);
	if (device == &wlan)
		assert(!edma.mapped);
	order[unmaps++] = (typeof(order[0])) { device, address };
	device->mapped = false;
}
#include "../../kernel/probe/rx_page_shared.inc"
static void reset(dma_addr_t first, dma_addr_t second)
{
	assert(!wlan.mapped && !edma.mapped);
	wlan = (struct device) { .requested = first };
	edma = (struct device) { .requested = second };
	maps = unmaps = 0;
}
static void failure(dma_addr_t first, dma_addr_t second, int expected,
                    unsigned map_count, unsigned unmap_count)
{
	reset(first, second);
	u64 output = 0x123456789ULL;
	assert(wireless_redox_rx_page_map_shared(&wlan, &edma, &page, &output) == expected);
	assert(output == 0x123456789ULL && maps == map_count && unmaps == unmap_count);
	assert(!wlan.mapped && !edma.mapped);
}
int main(void)
{
	reset(0x100000, 0x100000);
	u64 output = 0x123456789ULL;
	assert(wireless_redox_rx_page_map_shared(&wlan, &wlan, &page, &output) == -EINVAL);
	assert(wireless_redox_rx_page_map_shared(NULL, &edma, &page, &output) == -EINVAL);
	assert(wireless_redox_rx_page_map_shared(&wlan, NULL, &page, &output) == -EINVAL);
	assert(wireless_redox_rx_page_map_shared(&wlan, &edma, NULL, &output) == -EINVAL);
	assert(wireless_redox_rx_page_map_shared(&wlan, &edma, &page, NULL) == -EINVAL);
	assert(output == 0x123456789ULL && !maps && !unmaps);
	failure(DMA_MAPPING_ERROR, 0, -EIO, 1, 0);
	failure(0x100000, DMA_MAPPING_ERROR, -EIO, 2, 1);
	assert(order[0].device == &wlan);
	failure(0x100000, 0x200000, -EXDEV, 2, 2);
	assert(order[0].device == &edma && order[1].device == &wlan);
	failure(0x100001, 0x100001, -ERANGE, 1, 1);
	failure(0xfffff880, 0xfffff880, -ERANGE, 1, 1);
	failure(0x100000000ULL, 0x100000000ULL, -ERANGE, 1, 1);
	failure(0x100000, 0x100000000ULL, -EXDEV, 2, 2);
	for (unsigned i = 0; i < 3; i++) {
		const dma_addr_t addresses[] = {0, 0x100000, 0xfffff800};
		reset(addresses[i], addresses[i]);
		assert(!wireless_redox_rx_page_map_shared(&wlan, &edma, &page, &output));
		assert(output == addresses[i] && wlan.mapped && edma.mapped && maps == 2 && !unmaps);
		wireless_redox_rx_page_unmap_shared(&wlan, &edma, output);
		assert(!wlan.mapped && !edma.mapped && unmaps == 2);
		assert(order[0].device == &edma && order[1].device == &wlan);
		assert(order[0].address == output && order[1].address == output);
	}
	puts("shared packet DMA: exact common window, all rollback paths, reverse retirement passed");
}
