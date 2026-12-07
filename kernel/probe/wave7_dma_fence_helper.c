// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/pci.h>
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
	u32 pcie_ahb;
	u32 pcie_aux;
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
	OBSERVE(pcie_ahb, 0x28030);
	OBSERVE(pcie_aux, 0x28070);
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

/*
 * The x2 root port is firmware-owned and disabled in Linux DT. Observe
 * only the exact resource names/ranges, with a temporary Linux region
 * reservation. Neither a reservation nor GCC branch state coordinates
 * with the firmware. The caller must establish stable AP MMIO access
 * to both blocks throughout this call, including against firmware reset.
 */
struct wireless_redox_wave7_parf {
	u32 sys_ctrl;
	u32 pm_status;
	u32 wr_addr_halt;
	u32 ltssm;
	u32 int_status;
	u32 status;
	u32 link_status;
};

int wireless_redox_wave7_parf_snapshot(struct wireless_redox_wave7_parf *out);

static bool wave7_pcie_branch_accessible(u32 word)
{
	/* Branch enable, asynchronous reset, CLK_OFF. This deliberately does
	 * not enable or take over a firmware-owned clock.
	 */
	return (word & (BIT(0) | BIT(2) | BIT(31))) == BIT(0);
}

static bool wave7_pcie_mmio_observed(const struct wireless_redox_wave7_gcc *gcc)
{
	return !(gcc->pcie_bcr & BIT(0)) &&
	       !(gcc->pcie_link_down & BIT(0)) &&
	       !(gcc->pcie_sticky & GENMASK(3, 0)) &&
	       wave7_pcie_branch_accessible(gcc->pcie_ahb) &&
	       wave7_pcie_branch_accessible(gcc->pcie_aux) &&
	       wave7_pcie_branch_accessible(gcc->pcie_axi_m) &&
	       wave7_pcie_branch_accessible(gcc->pcie_axi_s) &&
	       wave7_pcie_branch_accessible(gcc->pcie_axi_s_bridge);
}

static int wave7_pcie_resource(struct device_node *node, const char *name,
			      resource_size_t start, resource_size_t bytes,
			      struct resource *out)
{
	int index, ret;

	index = of_property_match_string(node, "reg-names", name);
	if (index < 0)
		return index;
	ret = of_address_to_resource(node, index, out);
	if (ret)
		return ret;
	if (out->start != start || resource_size(out) != bytes)
		return -ENODEV;
	return 0;
}

int wireless_redox_wave7_parf_snapshot(struct wireless_redox_wave7_parf *out)
{
	struct wireless_redox_wave7_gcc gcc;
	struct wireless_redox_wave7_parf observed;
	struct resource parf_res, dbi_res;
	struct device_node *node;
	void __iomem *parf, *dbi;
	u32 vendor, pm_again, ltssm_again, status_again, link_again;
	int ret;

	if (!of_machine_is_compatible("acer,wave7"))
		return -ENODEV;
	node = of_find_node_by_path("/soc@0/pcie@18000000");
	if (!node)
		return -ENODEV;
	if (!of_device_is_compatible(node, "qcom,pcie-ipq5332") ||
	    of_device_is_available(node)) {
		ret = -ENODEV;
		goto put_node;
	}
	ret = wave7_pcie_resource(node, "parf", 0x88000, 0x3000, &parf_res);
	if (ret)
		goto put_node;
	ret = wave7_pcie_resource(node, "dbi", 0x18000000, 0xf1c, &dbi_res);
	if (ret)
		goto put_node;
	ret = wireless_redox_wave7_gcc_snapshot(&gcc);
	if (ret)
		goto put_node;
	if (!wave7_pcie_mmio_observed(&gcc)) {
		ret = -EAGAIN;
		goto put_node;
	}
	ret = -EBUSY;
	if (!request_mem_region(parf_res.start, resource_size(&parf_res),
				"wireless-redox-wave7-parf"))
		goto put_node;
	if (!request_mem_region(dbi_res.start, resource_size(&dbi_res),
				"wireless-redox-wave7-dbi"))
		goto release_parf;

	ret = -ENOMEM;
	parf = ioremap(parf_res.start, resource_size(&parf_res));
	if (!parf)
		goto release_dbi;
	dbi = ioremap(dbi_res.start, resource_size(&dbi_res));
	if (!dbi)
		goto unmap_parf;

	/* Stock root firmware and QSDK use the PCIe capability at 0x70.
	 * Require a real configuration-space response and capability ID.
	 */
	vendor = readw(dbi + PCI_VENDOR_ID);
	if (!vendor || vendor == 0xffff ||
	    readb(dbi + 0x70) != PCI_CAP_ID_EXP) {
		ret = -EIO;
		goto unmap_dbi;
	}
	observed.sys_ctrl = readl(parf + 0x00);
	observed.pm_status = readl(parf + 0x24);
	observed.wr_addr_halt = readl(parf + 0x1a8);
	observed.ltssm = readl(parf + 0x1b0);
	observed.int_status = readl(parf + 0x224);
	observed.status = readl(parf + 0x230);
	observed.link_status = readw(dbi + 0x70 + PCI_EXP_LNKSTA);

	/* Detect a transition during the sequential read. Never interpret
	 * the all-ones absent-device response as flush completion.
	 */
	pm_again = readl(parf + 0x24);
	ltssm_again = readl(parf + 0x1b0);
	status_again = readl(parf + 0x230);
	link_again = readw(dbi + 0x70 + PCI_EXP_LNKSTA);
	if (observed.sys_ctrl == U32_MAX || observed.pm_status == U32_MAX ||
	    observed.wr_addr_halt == U32_MAX || observed.ltssm == U32_MAX ||
	    observed.int_status == U32_MAX || observed.status == U32_MAX ||
	    observed.link_status == 0xffff || pm_again == U32_MAX ||
	    ltssm_again == U32_MAX || status_again == U32_MAX ||
	    link_again == 0xffff) {
		ret = -EIO;
		goto unmap_dbi;
	}
	if ((observed.pm_status ^ pm_again) & BIT(30) ||
	    (observed.ltssm ^ ltssm_again) & (GENMASK(5, 0) | BIT(8) | BIT(11)) ||
	    (observed.status ^ status_again) & BIT(8) ||
	    (observed.link_status ^ link_again) &
		(PCI_EXP_LNKSTA_DLLLA | PCI_EXP_LNKSTA_LT)) {
		ret = -EAGAIN;
		goto unmap_dbi;
	}
	ret = wireless_redox_wave7_gcc_snapshot(&gcc);
	if (ret)
		goto unmap_dbi;
	if (!wave7_pcie_mmio_observed(&gcc)) {
		ret = -EAGAIN;
		goto unmap_dbi;
	}
	*out = observed;

unmap_dbi:
	iounmap(dbi);
unmap_parf:
	iounmap(parf);
release_dbi:
	release_mem_region(dbi_res.start, resource_size(&dbi_res));
release_parf:
	release_mem_region(parf_res.start, resource_size(&parf_res));
put_node:
	of_node_put(node);
	return ret;
}
