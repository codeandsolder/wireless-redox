// SPDX-License-Identifier: GPL-2.0-only
/* Independent read-only GCC qualification; no raw WCSS or PCIe MMIO. */
#include <linux/debugfs.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/seq_file.h>

#include "wave7_dma_fence.h"

static struct dentry *capture_dir;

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
	FIELD(s, g, q6_axim);
	FIELD(s, g, q6_axis);
	FIELD(s, g, q6_ahb);
	FIELD(s, g, q6_ahb_s);
	FIELD(s, g, q6ss_atbm);
	FIELD(s, g, q6_tsctr);
	FIELD(s, g, q6ss_pclkdbg);
	FIELD(s, g, wcss_ecahb);
	FIELD(s, g, q6ss_trig);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(gcc);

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
