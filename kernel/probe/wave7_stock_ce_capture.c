// SPDX-License-Identifier: GPL-2.0-only
/*
 * Stock-only qualification observer, NOT a production driver interface.
 * Exact ath12k.ko SHA256:
 * 0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30
 *
 * The userspace admission verifies the live image/module/boot. These
 * offsets are independently checked against the stock ELF relocations
 * and runtime symbols. No arbitrary address or register input.
 */
#include <linux/atomic.h>
#include <linux/debugfs.h>
#include <linux/device.h>
#include <linux/ftrace.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>

enum {
	CE_COUNT = 12,
	CE_STRIDE = 0x2000,
	CE_SOURCE_HALT = 0x58,
	CE_DEST_HALT = 0x10b8,
	CE_HYBRID_BASE = 0x01b80000,
	ABI_PROBE = 0x4b0d8,
	ABI_REMOVE = 0x4be08,
	ABI_QMI_STOP = 0x32168,
	ABI_AHB_STOP = 0x4c308,
	ABI_HYBRID_STOP = 0x45430,
	ABI_AHB_READ = 0x4bff8,
	ABI_HYBRID_READ = 0x454b8,
	ABI_HIF_OPS = 0x1560,
	ABI_HW_REV = 0,
	ABI_PDEV = 8,
	ABI_READ_OP = 0,
	ABI_MEM = 0x1530,
	ABI_MEM_LEN = 0x1538,
	ABI_MEM_CE = 0x1540,
	ABI_CE_REMAP_BASE = 0x1548,
	ABI_CMEM_OFFSET = 0x154c,
	ABI_CE_REMAP = 0x1550,
	ABI_CORE_STOP_QMI_RETURN = 0x208,
	ABI_CORE_STOP_HIF_RETURN = 0x1e0,
	HYBRID_SELECTOR = 0x310c,
	HYBRID_STATIC_SELECTOR = 0x40014dc0,
	CE_STATE_DONE = 2,
	CE_STATE_REJECTED = 3,
	TRACE_INSN = 4,
	BEFORE_OFF = 0,
	AFTER_OFF = 1,
};

struct ath12k_base;
typedef u32 (*stock_read32)(struct ath12k_base *, u32);

/*
 * The three SRNG bases are the actual stock HAL source/destination/status
 * ring bases. MISC bit 6 is SRNG_ENABLE. Retain the raw geometry and
 * control words: an enabled ring is not necessarily a pending transfer.
 */
enum ce_word {
	SRC_HALT, DST_HALT, SRC_MISC, DST_MISC, STATUS_MISC,
	SRC_SIZE, DST_SIZE, STATUS_SIZE, CE_WORDS,
};

static const struct {
	const char *name;
	u32 offset;
} ce_registers[CE_WORDS] = {
	[SRC_HALT] = { "source", CE_SOURCE_HALT },
	[DST_HALT] = { "destination", CE_DEST_HALT },
	[SRC_MISC] = { "source_misc", 0x10 },
	[DST_MISC] = { "destination_misc", 0x1010 },
	[STATUS_MISC] = { "status_misc", 0x1068 },
	[SRC_SIZE] = { "source_size", 0x4 },
	[DST_SIZE] = { "destination_size", 0x1004 },
	[STATUS_SIZE] = { "status_size", 0x105c },
};

/*
 * Exact common UMAC SRNG register pairs from ipq5332_regs/qcn6432_regs
 * and the stock HAL SRNG configuration. These are ordinary driver-owned
 * ring registers, not the inaccessible TCSR or root-port apertures.
 * Include the WBM idle link ring, which may use scattered storage.
 */
static const struct {
	const char *name;
	u32 base, head;
} umac_rings[] = {
	{ "reo-destination-0", 0xa38500, 0xa3b048 },
	{ "reo-destination-1", 0xa38578, 0xa3b050 },
	{ "reo-destination-2", 0xa385f0, 0xa3b058 },
	{ "reo-destination-3", 0xa38668, 0xa3b060 },
	{ "link-release",      0xa3437c, 0xa37010 },
	{ "tcl-0",             0xa44910, 0xa46000 },
	{ "tx-completion-0",   0xa34e08, 0xa370c8 },
	{ "tcl-1",             0xa44988, 0xa46008 },
	{ "tx-completion-1",   0xa34e80, 0xa370d0 },
	{ "tcl-2",             0xa44a00, 0xa46010 },
	{ "tx-completion-2",   0xa34ef8, 0xa370d8 },
	{ "tcl-3",             0xa44a78, 0xa46018 },
	{ "tx-completion-3",   0xa34f70, 0xa370e0 },
	{ "reinject",          0xa38320, 0xa3b028 },
	{ "rx-release",        0xa35060, 0xa370f0 },
	{ "exception",         0xa388c0, 0xa3b088 },
	{ "reo-command",       0xa382a8, 0xa3b020 },
	{ "reo-status",        0xa38aa0, 0xa3b0a8 },
	{ "idle-link",         0xa34d3c, 0xa370b8 },
};

struct umac_sample {
	u32 base_msb, misc, head, tail;
};

/*
 * QCN9224 v2 public WBM HWIO headers match the Wave7 WBM ring
 * geometry. Observe the candidate status words through the existing
 * HIF mapping; do not treat cross-chip definitions as a fence.
 * No request, flush, reset or debug-selector writes.
 */
static const struct {
	const char *name;
	u32 offset;
} wbm_status[] = {
	{ "enable", 0x0000 },
	{ "posted_write", 0x000c },
	{ "release_enable", 0x0014 },
	{ "release_enable2", 0x0018 },
	{ "msdu_enable", 0x001c },
	{ "link_enable", 0x0020 },
	{ "chip_id", 0x0024 },
	{ "out1_cfg", 0x0028 },
	{ "out2_cfg", 0x002c },
	{ "misc_enable", 0x0030 },
	{ "release", 0x0034 },
	{ "release2", 0x0038 },
	{ "msdu_ring", 0x004c },
	{ "link_ring", 0x0050 },
	{ "misc_ring", 0x0054 },
	{ "release_flush", 0x0058 },
	{ "idle", 0x005c },
	{ "idle_sequence", 0x0070 },
	{ "parser", 0x0078 },
	{ "sm0", 0x2010 },
	{ "sm1", 0x2014 },
	{ "sm2", 0x2018 },
};

/* Both archived Wave7 PD images also use these four MLO ring bases. */
static const struct {
	const char *name;
	u32 base, head, writeback;
} mlo_rings[] = {
	{ "in1",  0x11c8, 0x3108, 0x11e4 },
	{ "in2",  0x1258, 0x3110, 0x1274 },
	{ "out1", 0x12e8, 0x3118, 0x12fc },
	{ "out2", 0x1378, 0x3120, 0x138c },
};

struct mlo_sample {
	u32 base_lsb, base_msb, misc, head, tail, writeback_lsb, writeback_msb;
};

struct ce_sample {
	int state; /* 0 unobserved, 1 filling, 2 complete, 3 rejected */
	u64 begin_ns, end_ns;
	u32 selector, count;
	u32 words[CE_COUNT][CE_WORDS];
	struct umac_sample umac[ARRAY_SIZE(umac_rings)];
	unsigned int umac_count;
	u32 reo_enable, idle_control, idle_size;
	u32 wbm[ARRAY_SIZE(wbm_status)];
	unsigned int wbm_count;
	struct mlo_sample mlo[ARRAY_SIZE(mlo_rings)];
	unsigned int mlo_count;
};

struct member {
	const char *name;
	u32 hw_rev;
	unsigned long read_offset;
	unsigned long stop_offset;
	u32 ce_base;
	struct device *dev;
	struct ath12k_base *ab;
	stock_read32 read;
	struct ce_sample sample[2];
};

static struct member members[] = {
	{
		.name = "c000000.wifi",
		.hw_rev = 3,
		.read_offset = ABI_AHB_READ,
		.stop_offset = ABI_AHB_STOP,
	},
	{
		.name = "soc@0:wifi",
		.hw_rev = 6,
		.read_offset = ABI_HYBRID_READ,
		.stop_offset = ABI_HYBRID_STOP,
		.ce_base = CE_HYBRID_BASE,
	},
};

static struct module *stock_owner;
static unsigned long text_base;
static struct dentry *capture_dir;
static struct ftrace_ops trace_ops;
static bool registered;

static int validate_member(struct member *m)
{
	struct platform_driver *driver;
	struct platform_device *pdev, *actual_pdev;
	const void *hif_ops;
	unsigned long base;
	u32 rev;
	int ret = -ENODEV;

	m->dev = bus_find_device_by_name(&platform_bus_type, NULL, m->name);
	if (!m->dev)
		return ret;

	device_lock(m->dev);
	if (!m->dev->driver ||
	    strcmp(m->dev->driver->name, "ath12k_wifi7_ahb"))
		goto unlock;

	driver = to_platform_driver(m->dev->driver);
	pdev = to_platform_device(m->dev);
	if (!driver->remove || !driver->probe)
		goto unlock;
	base = (unsigned long)driver->remove - ABI_REMOVE;
	if ((unsigned long)driver->probe != base + ABI_PROBE ||
	    (text_base && text_base != base))
		goto unlock;

	if (!stock_owner) {
		if (!driver->driver.owner ||
		    strcmp(module_name(driver->driver.owner), "ath12k") ||
		    !try_module_get(driver->driver.owner))
			goto unlock;
		stock_owner = driver->driver.owner;
	}
	if (driver->driver.owner != stock_owner)
		goto unlock;
	text_base = base;

	m->ab = dev_get_drvdata(m->dev);
	if (!m->ab ||
	    copy_from_kernel_nofault(&rev, (u8 *)m->ab + ABI_HW_REV, sizeof(rev)) ||
	    rev != m->hw_rev ||
	    copy_from_kernel_nofault(&actual_pdev, (u8 *)m->ab + ABI_PDEV,
				    sizeof(actual_pdev)) ||
	    actual_pdev != pdev ||
	    copy_from_kernel_nofault(&hif_ops, (u8 *)m->ab + ABI_HIF_OPS,
				    sizeof(hif_ops)) ||
	    !hif_ops ||
	    copy_from_kernel_nofault(&m->read, (const u8 *)hif_ops + ABI_READ_OP,
				    sizeof(m->read)) ||
	    (unsigned long)m->read != base + m->read_offset)
		goto unlock;

	ret = 0;
unlock:
	device_unlock(m->dev);
	return ret;
}

/*
 * Check the actual mapped aperture again at each observation. The hybrid
 * path must still select the CE window; no selector write is permitted.
 */
static bool powered_mapping(struct member *m, struct ce_sample *sample)
{
	void __iomem *mem;
	unsigned long len;
	u32 base, cmem;
	u8 remap;
	u8 *ab = (void *)m->ab;

	if (m->ce_base) {
		if (copy_from_kernel_nofault(&mem, ab + ABI_MEM, sizeof(mem)) ||
		    IS_ERR_OR_NULL(mem) ||
		    copy_from_kernel_nofault(&len, ab + ABI_MEM_LEN, sizeof(len)) ||
		    len < 0x200000)
			return false;
		sample->selector = m->read(m->ab, HYBRID_SELECTOR);
		return (sample->selector & ~0x3fU) == HYBRID_STATIC_SELECTOR;
	}

	return !copy_from_kernel_nofault(&mem, ab + ABI_MEM, sizeof(mem)) &&
	       !IS_ERR_OR_NULL(mem) &&
	       !copy_from_kernel_nofault(&len, ab + ABI_MEM_LEN, sizeof(len)) &&
	       len >= 0xa46020 &&
	       !copy_from_kernel_nofault(&mem, ab + ABI_MEM_CE, sizeof(mem)) &&
	       !IS_ERR_OR_NULL(mem) &&
	       !copy_from_kernel_nofault(&base, ab + ABI_CE_REMAP_BASE, sizeof(base)) &&
	       base == 0x740000 &&
	       !copy_from_kernel_nofault(&cmem, ab + ABI_CMEM_OFFSET, sizeof(cmem)) &&
	       cmem == 0x100000 &&
	       !copy_from_kernel_nofault(&remap, ab + ABI_CE_REMAP, sizeof(remap)) &&
	       remap == 1;
}

/*
 * The exact stock group cleanup holds both its group and member core
 * serialization across QMI OFF and HIF stop. No callback takes a lock,
 * sleeps, writes hardware or uses a separate mapping. Only the original
 * two device arguments and exact callsites are accepted.
 */
static void notrace observe_ce(unsigned long ip, unsigned long parent_ip,
			      struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
	struct ath12k_base *ab;
	unsigned int i, ce, word;
	int phase;

	if (!fregs)
		return;
	ab = (void *)ftrace_regs_get_argument(fregs, 0);
	for (i = 0; i < ARRAY_SIZE(members); i++) {
		struct member *m = &members[i];
		struct ce_sample *sample;

		if (ab != m->ab)
			continue;
		if (ip == text_base + ABI_QMI_STOP + TRACE_INSN &&
		    parent_ip == text_base + ABI_CORE_STOP_QMI_RETURN) {
			phase = BEFORE_OFF;
		} else if (ip == text_base + m->stop_offset + TRACE_INSN &&
			   parent_ip == text_base + ABI_CORE_STOP_HIF_RETURN &&
			   smp_load_acquire(&m->sample[BEFORE_OFF].state) == CE_STATE_DONE) {
			phase = AFTER_OFF;
		} else {
			return;
		}

		/* Do not sample a new or re-probed binding. */
		if (READ_ONCE(m->dev->driver_data) != ab)
			return;
		sample = &m->sample[phase];
		if (cmpxchg(&sample->state, 0, 1) != 0)
			return;

		sample->begin_ns = ktime_get_boottime_ns();
		if (!powered_mapping(m, sample))
			goto rejected;
		for (ce = 0; ce < CE_COUNT; ce++) {
			u32 base = m->ce_base + ce * CE_STRIDE;

			for (word = 0; word < CE_WORDS; word++) {
				u32 value = m->read(ab, base + ce_registers[word].offset);

				if (value == U32_MAX)
					goto rejected;
				sample->words[ce][word] = value;
			}
			sample->count++;
		}
		/* The normal HIF read path covers the fixed UMAC aperture. */
		for (word = 0; word < ARRAY_SIZE(umac_rings); word++) {
			const u32 base = umac_rings[word].base;
			const u32 head = umac_rings[word].head;
			struct umac_sample *ring = &sample->umac[word];

			ring->base_msb = m->read(ab, base + 4);
			ring->misc = m->read(ab, base + 0x10);
			ring->head = m->read(ab, head);
			ring->tail = m->read(ab, head + 4);
			if (ring->base_msb == U32_MAX || ring->misc == U32_MAX ||
			    ring->head == U32_MAX || ring->tail == U32_MAX)
				goto rejected;
			sample->umac_count++;
		}
		sample->reo_enable = m->read(ab, 0xa38000);
		sample->idle_control = m->read(ab, 0xa34240);
		sample->idle_size = m->read(ab, 0xa34244);
		if (sample->reo_enable == U32_MAX ||
		    sample->idle_control == U32_MAX ||
		    sample->idle_size == U32_MAX || !powered_mapping(m, sample))
			goto rejected;
		for (word = 0; word < ARRAY_SIZE(wbm_status); word++) {
			u32 value = m->read(ab, 0xa34000 + wbm_status[word].offset);

			if (value == U32_MAX)
				goto rejected;
			sample->wbm[word] = value;
			sample->wbm_count++;
		}
		for (word = 0; word < ARRAY_SIZE(mlo_rings); word++) {
			const u32 base = 0xa34000 + mlo_rings[word].base;
			const u32 head = 0xa34000 + mlo_rings[word].head;
			const u32 wb = 0xa34000 + mlo_rings[word].writeback;
			struct mlo_sample *ring = &sample->mlo[word];

			ring->base_lsb = m->read(ab, base);
			ring->base_msb = m->read(ab, base + 4);
			ring->misc = m->read(ab, base + 0x10);
			ring->head = m->read(ab, head);
			ring->tail = m->read(ab, head + 4);
			ring->writeback_lsb = m->read(ab, wb);
			ring->writeback_msb = m->read(ab, wb + 4);
			if (ring->base_lsb == U32_MAX || ring->base_msb == U32_MAX ||
			    ring->misc == U32_MAX || ring->head == U32_MAX ||
			    ring->tail == U32_MAX || ring->writeback_lsb == U32_MAX ||
			    ring->writeback_msb == U32_MAX)
				goto rejected;
			sample->mlo_count++;
		}
		if (!powered_mapping(m, sample))
			goto rejected;
		sample->end_ns = ktime_get_boottime_ns();
		smp_store_release(&sample->state, CE_STATE_DONE);
		return;
rejected:
		sample->end_ns = ktime_get_boottime_ns();
		smp_store_release(&sample->state, CE_STATE_REJECTED);
		return;
	}
}

static int ce_show(struct seq_file *s, void *unused)
{
	unsigned int i, phase, ce, word;

	for (i = 0; i < ARRAY_SIZE(members); i++) {
		struct member *m = &members[i];

		for (phase = 0; phase < ARRAY_SIZE(m->sample); phase++) {
			const struct ce_sample *sample = &m->sample[phase];
			int state = smp_load_acquire(&sample->state);

			seq_printf(s, "member=%s phase=%s state=%d\n", m->name,
				   phase == BEFORE_OFF ? "before-off" : "after-off",
				   state);
			if (state != CE_STATE_DONE && state != CE_STATE_REJECTED)
				continue;
			seq_printf(s, "begin_boottime_ns=%llu end_boottime_ns=%llu\n",
				   sample->begin_ns, sample->end_ns);
			seq_printf(s, "selector=%08x count=%u\n",
				   sample->selector, sample->count);
			for (ce = 0; ce < sample->count; ce++) {
				seq_printf(s, "ce=%u", ce);
				for (word = 0; word < CE_WORDS; word++)
					seq_printf(s, " %s=%08x",
						   ce_registers[word].name,
						   sample->words[ce][word]);
				seq_putc(s, '\n');
			}
			for (word = 0; word < sample->umac_count; word++) {
				const struct umac_sample *ring = &sample->umac[word];

				seq_printf(s, "umac=%s base_msb=%08x misc=%08x head=%08x tail=%08x\n",
					   umac_rings[word].name, ring->base_msb,
					   ring->misc, ring->head, ring->tail);
			}
			seq_printf(s, "reo_enable=%08x idle_control=%08x idle_size=%08x\n",
				   sample->reo_enable, sample->idle_control, sample->idle_size);
			for (word = 0; word < sample->wbm_count; word++)
				seq_printf(s, "wbm=%s value=%08x\n",
					   wbm_status[word].name, sample->wbm[word]);
			for (word = 0; word < sample->mlo_count; word++) {
				const struct mlo_sample *ring = &sample->mlo[word];

				seq_printf(s, "wbm_mlo=%s base_lsb=%08x base_msb=%08x misc=%08x head=%08x tail=%08x wb_lsb=%08x wb_msb=%08x\n",
					   mlo_rings[word].name, ring->base_lsb,
					   ring->base_msb, ring->misc, ring->head, ring->tail,
					   ring->writeback_lsb, ring->writeback_msb);
			}
		}
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(ce);

static void release_capture(void)
{
	unsigned int i;

	if (registered)
		unregister_ftrace_function(&trace_ops);
	ftrace_free_filter(&trace_ops);
	debugfs_remove_recursive(capture_dir);
	for (i = 0; i < ARRAY_SIZE(members); i++)
		if (members[i].dev)
			put_device(members[i].dev);
	if (stock_owner)
		module_put(stock_owner);
}

static int __init capture_init(void)
{
	unsigned long ips[3];
	unsigned int i;
	struct dentry *file;
	int ret;

	if (!of_machine_is_compatible("acer,wave7"))
		return -ENODEV;
	trace_ops.func = observe_ce;
	trace_ops.flags = FTRACE_OPS_FL_SAVE_ARGS | FTRACE_OPS_FL_RECURSION;
	for (i = 0; i < ARRAY_SIZE(members); i++) {
		ret = validate_member(&members[i]);
		if (ret)
			goto fail;
	}
	ips[0] = text_base + ABI_QMI_STOP + TRACE_INSN;
	ips[1] = text_base + ABI_AHB_STOP + TRACE_INSN;
	ips[2] = text_base + ABI_HYBRID_STOP + TRACE_INSN;
	ret = ftrace_set_filter_ips(&trace_ops, ips, ARRAY_SIZE(ips), 0, 1);
	if (ret)
		goto fail;
	capture_dir = debugfs_create_dir("wireless_wave7_stock_ce", NULL);
	if (IS_ERR_OR_NULL(capture_dir)) {
		ret = capture_dir ? PTR_ERR(capture_dir) : -ENOMEM;
		capture_dir = NULL;
		goto fail;
	}
	file = debugfs_create_file("samples", 0400, capture_dir, NULL, &ce_fops);
	if (IS_ERR_OR_NULL(file)) {
		ret = file ? PTR_ERR(file) : -ENOMEM;
		goto fail;
	}
	ret = register_ftrace_function(&trace_ops);
	if (ret)
		goto fail;
	registered = true;
	return 0;
fail:
	release_capture();
	return ret;
}

static void __exit capture_exit(void)
{
	release_capture();
}

module_init(capture_init);
module_exit(capture_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Wave7 exact-stock read-only CE shutdown observation");
