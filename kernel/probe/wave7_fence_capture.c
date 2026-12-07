// SPDX-License-Identifier: GPL-2.0-only
/*
 * Independent read-only qualification module. Never binds a radio, changes
 * clocks, or issues a reset. Raw controller access requires separate physical
 * qualification and explicit load-time opt-in. The operator must establish
 * safe AP access throughout each raw read.
 */
#include <linux/debugfs.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/seq_file.h>

#include "wave7_dma_fence.h"

static struct dentry *capture_dir;
static bool qualify_raw;
module_param(qualify_raw, bool, 0400);
MODULE_PARM_DESC(qualify_raw, "Expose raw bridge/PCIe reads after AP access qualification");

#define FIELD(s, obj, member) seq_printf(s, #member "=%08x\n", (obj).member)

static void capture_header(struct seq_file *s, u64 start, u64 end)
{
	seq_printf(s, "begin_boottime_ns=%llu\nend_boottime_ns=%llu\n",
		   start, end);
}

static int gcc_show(struct seq_file *s, void *unused)
{
	struct wireless_redox_wave7_gcc g;
	u64 start = ktime_get_boottime_ns();
	int ret = wireless_redox_wave7_gcc_snapshot(&g);

	if (ret)
		return ret;
	capture_header(s, start, ktime_get_boottime_ns());
	FIELD(s, g, q6_bcr);
	FIELD(s, g, wcss_bcr);
	FIELD(s, g, ce_bcr);
	FIELD(s, g, wcss_axim);
	FIELD(s, g, wcss_axis);
	FIELD(s, g, ce_axi);
	FIELD(s, g, ce_ahb);
	FIELD(s, g, wcss_axi);
	FIELD(s, g, wcssaon);
	FIELD(s, g, master_bridge);
	FIELD(s, g, slave_bridge);
	FIELD(s, g, pcie_bcr);
	FIELD(s, g, pcie_ahb);
	FIELD(s, g, pcie_aux);
	FIELD(s, g, pcie_axi_m);
	FIELD(s, g, pcie_axi_s);
	FIELD(s, g, pcie_axi_s_bridge);
	FIELD(s, g, pcie_link_down);
	FIELD(s, g, pcie_sticky);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(gcc);

static int bridge_show(struct seq_file *s, void *unused)
{
	struct wireless_redox_wave7_bridge b;
	u64 start = ktime_get_boottime_ns();
	int ret = wireless_redox_wave7_bridge_snapshot(&b);

	if (ret)
		return ret;
	capture_header(s, start, ktime_get_boottime_ns());
	FIELD(s, b, master_request);
	FIELD(s, b, master_ack);
	FIELD(s, b, slave_request);
	FIELD(s, b, slave_ack);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(bridge);

static int pcie_show(struct seq_file *s, void *unused)
{
	struct wireless_redox_wave7_parf p;
	u64 start = ktime_get_boottime_ns();
	int ret = wireless_redox_wave7_parf_snapshot(&p);

	if (ret)
		return ret;
	capture_header(s, start, ktime_get_boottime_ns());
	FIELD(s, p, sys_ctrl);
	FIELD(s, p, pm_status);
	FIELD(s, p, wr_addr_halt);
	FIELD(s, p, ltssm);
	FIELD(s, p, int_status);
	FIELD(s, p, status);
	FIELD(s, p, link_status);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(pcie);
#undef FIELD

static int capture_file(const char *name, const struct file_operations *ops)
{
	struct dentry *file = debugfs_create_file(name, 0400, capture_dir,
						 NULL, ops);
	return IS_ERR(file) ? PTR_ERR(file) : file ? 0 : -ENOMEM;
}

static int __init capture_init(void)
{
	int ret;

	if (!of_machine_is_compatible("acer,wave7"))
		return -ENODEV;

	capture_dir = debugfs_create_dir("wireless_wave7_fence", NULL);
	if (IS_ERR_OR_NULL(capture_dir))
		return capture_dir ? PTR_ERR(capture_dir) : -ENOMEM;

	ret = capture_file("gcc", &gcc_fops);
	if (!ret && qualify_raw)
		ret = capture_file("bridge", &bridge_fops);
	if (!ret && qualify_raw)
		ret = capture_file("pcie", &pcie_fops);
	if (ret)
		debugfs_remove_recursive(capture_dir);
	return ret;
}

static void __exit capture_exit(void)
{
	debugfs_remove_recursive(capture_dir);
}

module_init(capture_init);
module_exit(capture_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Wave7 read-only DMA fence qualification observations");
