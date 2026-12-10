// SPDX-License-Identifier: GPL-2.0-only
/*
 * Stock-only original HTT PPDU observer. No firmware command, MMIO write,
 * skb ownership transfer or change to the original completion path.
 * Admission requires the archived stock FIT/module ABI and a Wave7 lease.
 */
#include <linux/debugfs.h>
#include <linux/device.h>
#include <linux/ftrace.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/overflow.h>
#include <linux/platform_device.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>

enum {
	CAPTURE_BYTES = 4 * 1024 * 1024,
	MAX_MESSAGE_BYTES = 16 + 65535,
	PPDU_MESSAGE = 0x1d,
	/* Exact deployed ath12k.ko, SHA256 recorded in qualification. */
	ABI_PROBE = 0x4b0d8,
	ABI_REMOVE = 0x4be08,
	ABI_HTT_ENTRY = 0x3c890,
	ABI_FTRACE_INSN = 4,
	ABI_DST_NEXT = 0x3e28,
	/* The exact Wi-Fi7 completion handler calls the core getter
	 * from text+0x93c8; its original return PC is +0x93cc. */
	WBM_MEMBER_BIT = 0x80000000U,
	SRNG_PREFIX = 0x84,
	WBM_WORDS = 8,
	WBM_STATUS_BYTES = 24,
};

struct ath12k_base;

struct member {
	const char *name;
	struct device *dev;
	struct device_driver *driver;
	struct ath12k_base *ab;
};

static struct member members[] = {
	{ .name = "c000000.wifi" },
	{ .name = "soc@0:wifi" },
};

/* All fields are little endian. No addresses or uninitialized padding. */
struct capture_header {
	u8 magic[8];
	__le64 count;
	__le64 unknown_source;
	__le64 rejected;
	__le64 capacity_dropped;
	__le64 binding_changed;
};

struct record_header {
	__le64 boottime_ns;
	__le32 member;
	__le32 bytes;
};

/* The deployed handler loads skb->data at +0xc8 and the linear
 * length from len/data_len at +0x70/+0x74. Match the exact kernel.
 */
static_assert(offsetof(struct sk_buff, data) == 0xc8);
static_assert(offsetof(struct sk_buff, len) == 0x70);
static_assert(offsetof(struct sk_buff, data_len) == 0x74);
static_assert(sizeof(struct capture_header) == 48);
static_assert(sizeof(struct record_header) == 16);

static DEFINE_RAW_SPINLOCK(capture_lock);
static DEFINE_MUTEX(freeze_lock);
static struct ftrace_ops trace_ops;
static struct dentry *capture_dir;
static unsigned long stock_text;
static struct module *stock_owner;
static u8 *capture;
static size_t used = sizeof(struct capture_header);
static u64 count, unknown_source, rejected, capacity_dropped;
static bool registered, frozen;
/* Supplied only by exact-image preflight, including the live plugin base.
 * Zero selects the original PPDU-only capture. Never dereferenced. */
static unsigned long wbm_parent;
module_param(wbm_parent, ulong, 0400);
MODULE_PARM_DESC(wbm_parent, "Qualified stock Wi-Fi7 completion getter return PC");

struct wbm_payload {
	__le32 ring;
	u8 status[WBM_STATUS_BYTES];
};
static_assert(sizeof(struct wbm_payload) == 28);

static bool original_binding(const struct member *m)
{
	return READ_ONCE(m->dev->driver_data) == m->ab &&
	       READ_ONCE(m->dev->driver) == m->driver;
}

static int bind_member(struct member *m)
{
	struct platform_driver *driver;
	unsigned long base;
	int ret = -ENODEV;

	m->dev = bus_find_device_by_name(&platform_bus_type, NULL, m->name);
	if (!m->dev)
		return ret;

	device_lock(m->dev);
	if (!m->dev->driver ||
	    strcmp(m->dev->driver->name, "ath12k_wifi7_ahb") ||
	    !m->dev->driver->owner ||
	    strcmp(module_name(m->dev->driver->owner), "ath12k"))
		goto unlock;
	driver = to_platform_driver(m->dev->driver);
	if (!driver->probe || !driver->remove)
		goto unlock;
	base = (unsigned long)driver->probe - ABI_PROBE;
	if ((unsigned long)driver->remove != base + ABI_REMOVE ||
	    (stock_text && stock_text != base))
		goto unlock;
	if (!stock_owner) {
		if (!try_module_get(m->dev->driver->owner))
			goto unlock;
		stock_owner = m->dev->driver->owner;
	}
	if (m->dev->driver->owner != stock_owner)
		goto unlock;
	stock_text = base;
	m->driver = m->dev->driver;
	m->ab = dev_get_drvdata(m->dev);
	if (m->ab)
		ret = 0;
unlock:
	device_unlock(m->dev);
	return ret;
}

/* The original caller holds the destination-ring lock and has already
 * executed access_begin. This is the exact current descriptor the stock
 * getter is about to return, not a second consumer or a fresh MMIO read.
 * Preserve only status words 2..7, not either DMA/converted address.
 */
static void notrace observe_wbm(unsigned long parent_ip,
				 struct ftrace_regs *regs)
{
	struct record_header header;
	struct wbm_payload payload;
	u8 prefix[SRNG_PREFIX];
	struct ath12k_base *ab;
	unsigned long flags, base, address;
	u32 size, stride, tail, head;
	void *ring;
	unsigned int i;

	if (parent_ip != wbm_parent)
		return;
	raw_spin_lock_irqsave(&capture_lock, flags);
	if (!regs)
		goto invalid;
	ab = (void *)ftrace_regs_get_argument(regs, 0);
	ring = (void *)ftrace_regs_get_argument(regs, 1);
	for (i = 0; i < ARRAY_SIZE(members); i++)
		if (ab == members[i].ab && original_binding(&members[i]))
			break;
	if (i == ARRAY_SIZE(members)) {
		unknown_source++;
		goto unlock;
	}
	if (!ring || copy_from_kernel_nofault(prefix, ring, sizeof(prefix)))
		goto invalid;
	/* These are independently matched against the exact getter ELF. */
	base = get_unaligned_le64(prefix + 0x10);
	size = get_unaligned_le32(prefix + 0x1c);
	stride = get_unaligned_le32(prefix + 0x24);
	tail = get_unaligned_le32(prefix + 0x70);
	head = get_unaligned_le32(prefix + 0x80);
	if (prefix[0] < 128 || prefix[0] > 135 ||
	    stride != WBM_WORDS || !base || !size ||
	    size % WBM_WORDS || tail >= size || head >= size ||
	    tail % WBM_WORDS || head % WBM_WORDS)
		goto invalid;
	if (tail == head)
		goto unlock;
	if (CAPTURE_BYTES - used < sizeof(header) + sizeof(payload)) {
		capacity_dropped++;
		goto unlock;
	}
	if (check_add_overflow(base, (unsigned long)tail * 4 + 8, &address) ||
	    copy_from_kernel_nofault(payload.status, (void *)address,
				     sizeof(payload.status)))
		goto invalid;
	payload.ring = cpu_to_le32(prefix[0]);
	header.boottime_ns = cpu_to_le64(ktime_get_boottime_ns());
	header.member = cpu_to_le32(i | WBM_MEMBER_BIT);
	header.bytes = cpu_to_le32(sizeof(payload));
	memcpy(capture + used, &header, sizeof(header));
	memcpy(capture + used + sizeof(header), &payload, sizeof(payload));
	used += sizeof(header) + sizeof(payload);
	count++;
	goto unlock;
invalid:
	rejected++;
unlock:
	raw_spin_unlock_irqrestore(&capture_lock, flags);
}

static void notrace observe(unsigned long ip, unsigned long parent_ip,
			    struct ftrace_ops *ops, struct ftrace_regs *regs)
{
	struct record_header header;
	struct ath12k_base *ab;
	struct sk_buff *skb;
	unsigned long flags;
	unsigned int i, len;
	u8 message;

	if (wbm_parent && ip == stock_text + ABI_DST_NEXT + ABI_FTRACE_INSN) {
		observe_wbm(parent_ip, regs);
		return;
	}
	if (!regs || ip != stock_text + ABI_HTT_ENTRY + ABI_FTRACE_INSN)
		goto unclassifiable;
	ab = (void *)ftrace_regs_get_argument(regs, 0);
	skb = (void *)ftrace_regs_get_argument(regs, 1);
	/* This callback borrows the skb at the original function entry.
	 * skb_copy_bits also handles non-linear storage without modifying it.
	 */
	if (!skb || skb_copy_bits(skb, 0, &message, 1))
		goto unclassifiable;
	if (message != PPDU_MESSAGE)
		return;

	raw_spin_lock_irqsave(&capture_lock, flags);
	for (i = 0; i < ARRAY_SIZE(members); i++)
		if (ab == members[i].ab && original_binding(&members[i]))
			break;
	if (i == ARRAY_SIZE(members)) {
		unknown_source++;
		goto unlock;
	}
	len = skb->len;
	if (len < 16 || len > MAX_MESSAGE_BYTES) {
		rejected++;
		goto unlock;
	}
	if (CAPTURE_BYTES - used < sizeof(header) + len) {
		capacity_dropped++;
		goto unlock;
	}
	header.boottime_ns = cpu_to_le64(ktime_get_boottime_ns());
	header.member = cpu_to_le32(i);
	header.bytes = cpu_to_le32(len);
	if (skb_copy_bits(skb, 0, capture + used + sizeof(header), len)) {
		rejected++;
		goto unlock;
	}
	memcpy(capture + used, &header, sizeof(header));
	used += sizeof(header) + len;
	count++;
	goto unlock;
unclassifiable:
	raw_spin_lock_irqsave(&capture_lock, flags);
	rejected++;
unlock:
	raw_spin_unlock_irqrestore(&capture_lock, flags);
}

/* Opening the capture is the one-way terminal boundary. Join the original
 * ftrace callback before publishing any bytes. Subsequent reads see exactly
 * the same immutable record stream, including explicit losses.
 */
static int capture_open(struct inode *inode, struct file *file)
{
	struct capture_header header = { .magic = "WRPPDU1" };
	unsigned int i;
	u64 changed = 0;
	int ret = 0;

	mutex_lock(&freeze_lock);
	if (!frozen) {
		ret = unregister_ftrace_function(&trace_ops);
		if (ret)
			goto unlock;
		registered = false;
		for (i = 0; i < ARRAY_SIZE(members); i++) {
			device_lock(members[i].dev);
			if (!original_binding(&members[i]) ||
			    members[i].dev->driver->owner != stock_owner)
				changed++;
			device_unlock(members[i].dev);
		}
		if (wbm_parent)
			memcpy(header.magic, "WRPPDU2", sizeof(header.magic));
		header.count = cpu_to_le64(count);
		header.unknown_source = cpu_to_le64(unknown_source);
		header.rejected = cpu_to_le64(rejected);
		header.capacity_dropped = cpu_to_le64(capacity_dropped);
		header.binding_changed = cpu_to_le64(changed);
		memcpy(capture, &header, sizeof(header));
		frozen = true;
	}
	ret = nonseekable_open(inode, file);
unlock:
	mutex_unlock(&freeze_lock);
	return ret;
}

static ssize_t capture_read(struct file *file, char __user *buffer,
			    size_t len, loff_t *offset)
{
	return simple_read_from_buffer(buffer, len, offset, capture, used);
}

static const struct file_operations capture_fops = {
	.owner = THIS_MODULE,
	.open = capture_open,
	.read = capture_read,
};

static void release_capture(void)
{
	unsigned int i;

	debugfs_remove_recursive(capture_dir);
	if (registered)
		unregister_ftrace_function(&trace_ops);
	ftrace_free_filter(&trace_ops);
	if (stock_owner)
		module_put(stock_owner);
	for (i = 0; i < ARRAY_SIZE(members); i++)
		if (members[i].dev)
			put_device(members[i].dev);
	kvfree(capture);
}

static int __init capture_init(void)
{
	struct dentry *file;
	unsigned long ips[2];
	unsigned int i;
	int ret;

	if (!of_machine_is_compatible("acer,wave7"))
		return -ENODEV;
	for (i = 0; i < ARRAY_SIZE(members); i++) {
		ret = bind_member(&members[i]);
		if (ret)
			goto fail;
	}
	if (members[0].ab == members[1].ab) {
		ret = -EINVAL;
		goto fail;
	}
	capture = kvzalloc(CAPTURE_BYTES, GFP_KERNEL);
	if (!capture) {
		ret = -ENOMEM;
		goto fail;
	}
	trace_ops.func = observe;
	trace_ops.flags = FTRACE_OPS_FL_SAVE_ARGS | FTRACE_OPS_FL_RECURSION;
	/* Actual stock ELF has two entry NOPs and the live ftrace address
	 * is the second instruction. Both driver callbacks and the loaded
	 * stock module digest must match the independent admission receipt.
	 */
	ips[0] = stock_text + ABI_HTT_ENTRY + ABI_FTRACE_INSN;
	ips[1] = stock_text + ABI_DST_NEXT + ABI_FTRACE_INSN;
	ret = ftrace_set_filter_ips(&trace_ops, ips, wbm_parent ? 2 : 1, 0, 1);
	if (ret)
		goto fail;
	ret = register_ftrace_function(&trace_ops);
	if (ret)
		goto fail;
	registered = true;

	capture_dir = debugfs_create_dir("wireless_wave7_ppdu_capture", NULL);
	if (IS_ERR_OR_NULL(capture_dir)) {
		ret = capture_dir ? PTR_ERR(capture_dir) : -ENOMEM;
		capture_dir = NULL;
		goto fail;
	}
	file = debugfs_create_file("reports", 0400, capture_dir, NULL, &capture_fops);
	if (IS_ERR_OR_NULL(file)) {
		ret = file ? PTR_ERR(file) : -ENOMEM;
		goto fail;
	}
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
MODULE_DESCRIPTION("Wave7 stock HTT original PPDU report capture");
