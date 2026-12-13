// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/ioport.h>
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
