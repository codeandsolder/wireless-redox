// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/mfd/syscon.h>
#include <linux/of_address.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>

/*
 * Observe the existing GCC provider, not a second mapping of registers
 * that are already owned by another driver. The caller serializes the
 * wireless recovery group; no remoteproc or clock state is changed here.
 * These are sequential observations, not an atomic snapshot or DMA fence.
 */
struct wireless_redox_wave7_gcc {
	u32 q6_bcr;
	u32 wcss_bcr;
	u32 ce_bcr;
	u32 wcss_axim;
	u32 wcss_axis;
	u32 ce_axi;
	u32 ce_ahb;
	u32 wcss_axi;
	u32 wcssaon;
	u32 master_bridge;
	u32 slave_bridge;
	u32 pcie_bcr;
	u32 pcie_axi_m;
	u32 pcie_axi_s;
	u32 pcie_axi_s_bridge;
	u32 pcie_link_down;
	u32 pcie_sticky;
};

int wireless_redox_wave7_gcc_snapshot(struct wireless_redox_wave7_gcc *out);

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
	ret = regmap_read(map, offset, &observed.member); \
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
	OBSERVE(pcie_axi_m, 0x28038);
	OBSERVE(pcie_axi_s, 0x28040);
	OBSERVE(pcie_axi_s_bridge, 0x28048);
	OBSERVE(pcie_link_down, 0x28054);
	OBSERVE(pcie_sticky, 0x28058);
#undef OBSERVE

	*out = observed;
	ret = 0;
unlock:
	device_unlock(&pdev->dev);
	put_device(&pdev->dev);
	return ret;
}

/* These four words are inside the actual IPQ5332 TCSR syscon range,
 * confirmed by the root firmware mapping and live DT. Call only in a
 * qualification phase with verified AP access to the WCSS bridge block.
 * Reset acknowledgements are not AXI outstanding-transaction counters.
 */
struct wireless_redox_wave7_bridge {
	u32 master_request;
	u32 master_ack;
	u32 slave_request;
	u32 slave_ack;
};

int wireless_redox_wave7_bridge_snapshot(struct wireless_redox_wave7_bridge *out);

int wireless_redox_wave7_bridge_snapshot(struct wireless_redox_wave7_bridge *out)
{
	struct wireless_redox_wave7_bridge observed;
	struct device_node *node;
	struct resource res;
	struct regmap *map;
	int ret;

	if (!of_machine_is_compatible("acer,wave7"))
		return -ENODEV;

	node = of_find_compatible_node(NULL, NULL, "qcom,tcsr-ipq5332");
	if (!node)
		return -ENODEV;
	ret = of_address_to_resource(node, 0, &res);
	if (ret)
		goto put_node;
	if (res.start != 0x01937000 || resource_size(&res) < 0xe028 ||
	    !of_device_is_compatible(node, "syscon")) {
		ret = -ENODEV;
		goto put_node;
	}
	map = syscon_node_to_regmap(node);
	if (IS_ERR(map)) {
		ret = PTR_ERR(map);
		goto put_node;
	}
	ret = regmap_read(map, 0xe018, &observed.master_request);
	if (ret)
		goto put_node;
	ret = regmap_read(map, 0xe01c, &observed.master_ack);
	if (ret)
		goto put_node;
	ret = regmap_read(map, 0xe020, &observed.slave_request);
	if (ret)
		goto put_node;
	ret = regmap_read(map, 0xe024, &observed.slave_ack);
	if (!ret)
		*out = observed;
put_node:
	of_node_put(node);
	return ret;
}
