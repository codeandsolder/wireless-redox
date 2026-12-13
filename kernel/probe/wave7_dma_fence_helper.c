// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/ioport.h>
#include <linux/io.h>
#include <linux/of_reserved_mem.h>
#include <linux/ktime.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>

#include "wave7_dma_fence.h"

/* Reject absent-bus responses without hiding provider errors. */
static int wave7_read_control(struct regmap *map, unsigned int offset, u32 *word)
{
	int ret = regmap_read(map, offset, word);

	if (ret)
		return ret;
	return *word == U32_MAX ? -EIO : 0;
}

/*
 * Observe the existing GCC provider, not a second mapping of registers
 * that are already owned by another driver. The caller serializes the
 * wireless recovery group; no remoteproc or clock state is changed here.
 * These are sequential observations, not an atomic snapshot or DMA fence.
 */

int wireless_redox_wave7_gcc_snapshot(struct wireless_redox_wave7_gcc *out)
{
	struct wireless_redox_wave7_gcc observed;
	struct platform_device *pdev;
	struct device_node *node;
	struct resource *res;
	struct regmap *map;
	int ret;

	if (!of_machine_is_compatible("acer,wave7"))
		return -ENODEV;

	node = of_find_compatible_node(NULL, NULL, "qcom,ipq5332-gcc");
	if (!node)
		return -ENODEV;
	pdev = of_find_device_by_node(node);
	of_node_put(node);
	if (!pdev)
		return -ENODEV;

	device_lock(&pdev->dev);
	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res || res->start != 0x01800000 ||
	    resource_size(res) < 0x2e0b8 || !pdev->dev.driver) {
		ret = -ENODEV;
		goto unlock;
	}

	map = dev_get_regmap(&pdev->dev, NULL);
	if (!map) {
		ret = -ENODEV;
		goto unlock;
	}

#define OBSERVE(member, offset) do { \
	ret = wave7_read_control(map, offset, &observed.member); \
	if (ret) \
		goto unlock; \
} while (0)
	OBSERVE(q6_bcr, 0x18000);
	OBSERVE(wcss_bcr, 0x18004);
	OBSERVE(ce_bcr, 0x18008);
	OBSERVE(wcss_axim, 0x2505c);
	OBSERVE(wcss_axis, 0x25060);
	OBSERVE(ce_axi, 0x25068);
	OBSERVE(ce_ahb, 0x25074);
	OBSERVE(wcss_axi, 0x25098);
	OBSERVE(wcssaon, 0x2509c);
	OBSERVE(master_bridge, 0x2e0b0);
	OBSERVE(slave_bridge, 0x2e0b4);
	OBSERVE(pcie_bcr, 0x28000);
	OBSERVE(pcie_ahb, 0x28030);
	OBSERVE(pcie_aux, 0x28070);
	OBSERVE(pcie_axi_m, 0x28038);
	OBSERVE(pcie_axi_s, 0x28040);
	OBSERVE(pcie_axi_s_bridge, 0x28048);
	OBSERVE(pcie_link_down, 0x28054);
	OBSERVE(pcie_sticky, 0x28058);
	/* Actual TME Q6 shutdown clock-control words and adjacent branches. */
	OBSERVE(q6_axim, 0x2500c);
	OBSERVE(q6_axis, 0x25010);
	OBSERVE(q6_ahb, 0x25014);
	OBSERVE(q6_ahb_s, 0x25018);
	OBSERVE(q6ss_atbm, 0x2501c);
	OBSERVE(q6_tsctr, 0x25020);
	OBSERVE(q6ss_pclkdbg, 0x25024);
	OBSERVE(wcss_ecahb, 0x25058);
	OBSERVE(q6ss_trig, 0x250a0);
#undef OBSERVE

	*out = observed;
	ret = 0;
unlock:
	device_unlock(&pdev->dev);
	put_device(&pdev->dev);
	return ret;
}

#ifdef WIRELESS_REDOX_POWERED_IDLE_TRIAL
/* Read-only WBE 1.4-01734 reproduction instrumentation. Same mapping
 * attributes as q6_alloc_memory_region(). These observations are not a
 * fence and do not imply DSP cache writeback or an atomic snapshot. */
int wireless_redox_wave7_off_counters(unsigned int phase, unsigned int member)
{
	static const u32 signature[][2] = {
		{0x4b2384a0, 0x5a027312}, {0x4b2384a4, 0xa09dc009},
		{0x4b2384a8, 0xf5014010}, {0x4b2384ac, 0x0b05511d},
		{0x4b85d758, 0x5a026ef6}, {0x4b85d75c, 0xa09dc009},
		{0x4b85d760, 0xf5014010}, {0x4b85d764, 0x0d056c41},
	};
	static const u32 counters[] = {
		0x4b41631c, /* PD1 fast ISR */
		0x4ba7f5c4, /* PD2 fast ISR */
		0x4ba90ae0, /* PD2 partner recovery entries */
		0x4ba90ae8, 0x4ba90aec, /* entry and progress timestamps */
		0x4b9cdc4c, 0x4b9cdc50, 0x4b9cdc54, 0x4b9cdc5c, 0x4b9cdc64,
		0x4b44594c, /* PD1 deinit breadcrumb */
		0x4bab222c, /* PD2 deinit breadcrumb */
		0x4ba7f360, 0x4ba7f364, /* PD2 gate shadow and recipe context pointers */
	};
	struct device_node *node;
	struct reserved_mem *rmem;
	void __iomem *base;
	u32 values[ARRAY_SIZE(counters)];
	u64 t0, t1;
	unsigned int i;
	int ret = 0;

	if (!of_machine_is_compatible("acer,wave7") || phase > 2 || member > 1)
		return -EINVAL;
	node = of_find_node_by_path("/reserved-memory/wcss@4a900000");
	if (!node)
		return -ENODEV;
	rmem = of_reserved_mem_lookup(node);
	if (!rmem || !of_property_read_bool(node, "no-map") ||
	    rmem->base != 0x4a900000 || rmem->size < 0x2100000) {
		of_node_put(node);
		return -ENODEV;
	}
	of_node_put(node);
	base = ioremap_wc(rmem->base, 0x2100000);
	if (!base)
		return -ENOMEM;
	for (i = 0; i < ARRAY_SIZE(signature); i++) {
		u32 actual = readl(base + signature[i][0] - 0x4a900000);

		if (actual != signature[i][1]) {
			pr_warn("wave7-off-counters: fingerprint pa=%08x actual=%08x expected=%08x\n",
				signature[i][0], actual, signature[i][1]);
			ret = -EINVAL;
			goto unmap;
		}
	}
	t0 = ktime_get_ns();
	for (i = 0; i < ARRAY_SIZE(counters); i++)
		values[i] = readl(base + counters[i] - 0x4a900000);
	t1 = ktime_get_ns();
	pr_info("wave7-off-counters: phase=%u member=%u t0=%llu t1=%llu fast1=%u fast2=%u recovery=%u entry=%08x progress=%08x no_setup=%u alternate=%u configured=%u dispatch_b5=%u dispatch_b6=%u deinit1=%x deinit2=%x shadow2=%08x recipe2=%08x\n",
		phase, member, t0, t1, values[0], values[1], values[2], values[3], values[4],
		values[5], values[6], values[7], values[8], values[9], values[10], values[11], values[12], values[13]);
unmap:
	iounmap(base);
	return ret;
}
#endif
