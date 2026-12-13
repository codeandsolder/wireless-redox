// SPDX-License-Identifier: GPL-2.0-only
/* Stock driver qualification: native Rust route, raw RX admission and
 * estimator. Isolated responder, exact firmware/board.
 * The external persistent recovery hold must outlive this module on error.
 */
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/stop_machine.h>
#include <linux/debugfs.h>
#include <linux/pm_runtime.h>
#include <linux/delay.h>
#include <linux/kprobes.h>
#include <linux/vmalloc.h>
#include <linux/unaligned.h>
#include "mt792x.h"

#define L1 0x155024
#define L2 0x120
#define WINDOW 0x130000
#define L2_BASE 0x18500000
#define RMAC0 0x21460
#define DMA0 0x21e1c
#define TRACE_CAP 65536
#define REPORTS 8
#define RX_CAP (256 * 1024)

struct output {
    u64 device, route_start, frame_ns, service_start, ack_cutoff;
    u64 feedback_ns, first, second, tod, toa, report_serial;
    u32 phy[8], ancillary[3], residual;
    s32 bias, estimate;
    u32 passes, stages, image, selector, vector, sequence, dialog;
    u32 feedback_dialog, feedback_token, retired, joined, restored;
};
struct outcome {
    s32 status;
    u32 batches, trace_count, rx_count;
    u64 ack_before, end_ns, max_batch_ns;
};
static_assert(sizeof(struct output) == 192);
static_assert(sizeof(struct outcome) == 40);
struct trace_entry { u32 address, value, operation, batch; };
struct preload_receipt {
    s32 status;
    u32 batches, trace_count, reserved;
    u64 start_ns, end_ns, max_batch_ns;
};
static_assert(sizeof(struct preload_receipt) == 40);
enum trace_mode { NO_TRACE, PRELOAD_TRACE, REPORT_TRACE };
static bool preinitialize, early;
module_param(early, bool, 0400);
module_param(preinitialize, bool, 0400);
static struct preload_receipt preload;
struct context {
    void __iomem *bar;
    struct mt76_dev *mdev;
    struct mt792x_dev *dev;
    void *state, *slots;
    bool active, reserved;
    enum trace_mode tracing;
    u32 l1, l2;
};
static struct context ctx;
struct boundary {
    u64 ack_before, end_ns;
    u32 trace_begin, trace_count;
};
static_assert(sizeof(struct boundary) == 24);
static struct output out[REPORTS];
static struct boundary boundaries[REPORTS];
static u32 completed;
static struct outcome outcome;
static struct trace_entry trace[TRACE_CAP];
static u8 rx_copy[4096], rx_log[RX_CAP];
static size_t rx_len;
static DEFINE_RAW_SPINLOCK(rx_lock);
static struct dentry *root;

extern size_t ftm_host_state_size(void);
extern size_t ftm_host_slot_size(void);
extern size_t ftm_host_slots(void);
extern int ftm_host_init(void *, void *, void *, u64);
extern int ftm_host_reserve(void *);
extern int ftm_host_preload(void *);
extern int ftm_host_begin(void *, struct output *);
extern int ftm_host_step(void *, struct output *, bool);
extern int ftm_host_rx(void *, const u8 *, size_t, u64);
extern void ftm_host_discontinue(void *);
extern void ftm_host_drop(void *);

int ftm_host_bar_read(void *, u32, u32 *);
int ftm_host_bar_write(void *, u32, u32);
u64 ftm_host_now(void);
void ftm_host_delay(u32);
u64 ftm_host_now(void) { return ktime_get_ns(); }
void ftm_host_delay(u32 us) { udelay(us); }

static bool awake(struct context *c)
{
    return c->dev->hw_init_done && !c->dev->fw_assert &&
        !c->dev->pm.suspended &&
        test_bit(MT76_STATE_MCU_RUNNING, &c->mdev->phy.state) &&
        !test_bit(MT76_RESET, &c->mdev->phy.state) &&
        !test_bit(MT76_MCU_RESET, &c->mdev->phy.state);
}

static bool estimator_address(u32 addr)
{
    switch (addr) {
    case 0x83080004: case 0x83080008: case 0x83090004: case 0x83090008:
    case 0x83080ca4: case 0x83090ca4:
    case 0x830a3050: case 0x830a3054: case 0x830a481c:
    case 0x830a5bc4: case 0x830a5e10: case 0x830a5e18:
    case 0x830a5e50: case 0x830a5e54: case 0x830a5e58: case 0x830a5e5c:
    case 0x830a5e60: case 0x830a5e64: case 0x830a5e68: case 0x830a5e6c:
    case 0x830a5e88: case 0x830a5e8c: case 0x830a5e90: case 0x830a5e9c:
        return true;
    default: return false;
    }
}
static bool mapped_selector(struct context *c, u32 offset)
{
    return (c->l1 & 0xffff0000) == L2_BASE &&
        offset >= WINDOW && offset < WINDOW + 0x10000 &&
        c->l2 + offset - WINDOW == 0x830a5e64;
}

static int record(struct context *c, u32 offset, u32 value, u32 op)
{
    u32 address, position, batch;
    if (c->tracing == NO_TRACE || (c->l1 & 0xffff0000) != L2_BASE ||
        offset < WINDOW || offset >= WINDOW + 0x10000)
        return 0;
    address = c->l2 + offset - WINDOW;
    if (c->tracing == PRELOAD_TRACE) {
        if (address != 0x830a5e64 && address != 0x830a5e88)
            return 0;
        position = preload.trace_count;
        batch = preload.batches;
    } else {
        if (!estimator_address(address)) return 0;
        position = preload.trace_count + outcome.trace_count;
        batch = outcome.batches;
    }
    if (position >= TRACE_CAP) return -ENOSPC;
    trace[position] = (struct trace_entry) { address, value, op, batch };
    if (c->tracing == PRELOAD_TRACE)
        preload.trace_count++;
    else
        outcome.trace_count++;
    return 0;
}
int ftm_host_bar_read(void *opaque, u32 offset, u32 *value)
{
    struct context *c = opaque;
    if (offset > 0x1ffffc || (offset & 3) || !awake(c)) return -ESTALE;
    *value = readl(c->bar + offset);
    if (*value == U32_MAX) return -EIO;
    if (offset == L1) c->l1 = *value;
    if (offset == L2) c->l2 = *value;
    return record(c, offset, *value, 0);
}
int ftm_host_bar_write(void *opaque, u32 offset, u32 value)
{
    struct context *c = opaque;
    int rc;
    if (offset > 0x1ffffc || (offset & 3) || !awake(c)) return -ESTALE;
    /* Preload is an independent indexed-port-only control. No route,
     * gate, receive-mode or ACK write is admitted in this phase. */
    if (c->tracing == PRELOAD_TRACE && offset != L1 && offset != L2 &&
        !mapped_selector(c, offset)) return -EPERM;
    rc = record(c, offset, value, 1);
    if (rc) return rc;
    if (offset == RMAC0 && (value & BIT(28))) {
        if (completed >= REPORTS || boundaries[completed].ack_before) return -ESTALE;
        boundaries[completed].ack_before = ktime_get_ns();
        if (!completed) outcome.ack_before = boundaries[completed].ack_before;
    }
    writel(value, c->bar + offset);
    if (offset == L1) c->l1 = value;
    if (offset == L2) c->l2 = value;
    return 0;
}

static int rx_probe(struct kprobe *kp, struct pt_regs *regs)
{
    const void *device = (const void *)regs_get_kernel_argument(regs, 0);
    const u8 *data = (const u8 *)regs_get_kernel_argument(regs, 1);
    int len = (int)regs_get_kernel_argument(regs, 2), rc;
    u32 word;
    unsigned long flags;
    u64 stamp;
    if (!READ_ONCE(ctx.active) || device != ctx.mdev || !data || len < 4)
        return 0;
    stamp = ktime_get_ns();
    raw_spin_lock_irqsave(&rx_lock, flags);
    if (!READ_ONCE(ctx.active)) goto unlock;
    if (copy_from_kernel_nofault(&word, data, sizeof(word))) goto lost;
    if (word >> 27 != 4 && word >> 27 != 2 && word >> 27 != 3)
        goto unlock;
    if (len > sizeof(rx_copy) || copy_from_kernel_nofault(rx_copy, data, len))
        goto lost;
    rc = ftm_host_rx(ctx.state, rx_copy, len, stamp);
    if (rc < 0) goto lost;
    if (!rc) goto unlock;
    if (rx_len + 12 + len > RX_CAP) goto lost;
    put_unaligned_le32(len + 8, rx_log + rx_len);
    put_unaligned_le64(stamp, rx_log + rx_len + 4);
    memcpy(rx_log + rx_len + 12, rx_copy, len);
    rx_len += 12 + len;
    outcome.rx_count++;
    goto unlock;
lost:
    ftm_host_discontinue(ctx.state);
unlock:
    raw_spin_unlock_irqrestore(&rx_lock, flags);
    return 0;
}
static struct kprobe kp = { .symbol_name = "mt7925_rx_check", .pre_handler = rx_probe };

static int prepare(void *opaque)
{
    struct context *c = opaque;
    u64 start = ktime_get_ns();
    int rc;
    preload.batches++;
    c->tracing = PRELOAD_TRACE;
    if (!c->reserved) {
        rc = ftm_host_reserve(c->state);
        if (!rc) c->reserved = true;
    } else {
        rc = ftm_host_preload(c->state);
    }
    c->tracing = NO_TRACE;
    preload.max_batch_ns = max(preload.max_batch_ns, ktime_get_ns() - start);
    return rc;
}
static int arm(void *opaque)
{
    struct context *c = opaque;
    int rc = ftm_host_begin(c->state, out);
    if (!rc) WRITE_ONCE(c->active, true);
    return rc;
}
static int step(void *opaque)
{
    struct context *c = opaque;
    u64 start = ktime_get_ns();
    int rc;
    outcome.batches++;
    c->tracing = REPORT_TRACE;
    rc = ftm_host_step(c->state, out, early);
    c->tracing = NO_TRACE;
    outcome.max_batch_ns = max(outcome.max_batch_ns, ktime_get_ns() - start);
    if (rc == 2) {
        struct boundary *b;
        if (completed >= REPORTS) return -EOVERFLOW;
        b = &boundaries[completed];
        b->end_ns = ktime_get_ns();
        b->trace_begin = completed ? boundaries[completed - 1].trace_begin +
                                     boundaries[completed - 1].trace_count : 0;
        b->trace_count = outcome.trace_count - b->trace_begin;
        completed++;
        return 0;
    }
    if (rc) WRITE_ONCE(c->active, false);
    return rc;
}
static int stop_rx(void *opaque)
{
    struct context *c = opaque;
    WRITE_ONCE(c->active, false);
    return 0;
}

static int run(void)
{
    u64 deadline;
    int rc;
    if (early && !preinitialize) return -EINVAL;
    ctx.state = kvzalloc(ftm_host_state_size(), GFP_KERNEL);
    ctx.slots = kvcalloc(ftm_host_slots(), ftm_host_slot_size(), GFP_KERNEL);
    if (!ctx.state || !ctx.slots) { rc = -ENOMEM; goto free; }
    rc = ftm_host_init(ctx.state, ctx.slots, &ctx, ktime_get_ns());
    if (rc) goto free;
    rc = register_kprobe(&kp);
    if (rc) goto drop;
    if (preinitialize) {
        preload.start_ns = ktime_get_ns();
        deadline = preload.start_ns + 3000000000ULL;
        do {
            rc = stop_machine(prepare, &ctx, NULL);
            cond_resched();
        } while (!rc && ktime_get_ns() < deadline);
        if (!rc) rc = -ETIMEDOUT;
        preload.status = rc;
        preload.end_ns = ktime_get_ns();
        if (rc != 1) goto unregister;
    }
    rc = stop_machine(arm, &ctx, NULL);
    if (rc) goto unregister;
    mutex_unlock(&ctx.mdev->mutex);
    pr_info("ftm_active: host_window_ns=%llu\n", ktime_get_ns());
    deadline = ktime_get_ns() + 3000000000ULL;
    do {
        usleep_range(500, 1000);
        mutex_lock(&ctx.mdev->mutex);
        rc = stop_machine(step, &ctx, NULL);
        mutex_unlock(&ctx.mdev->mutex);
    } while (!rc && ktime_get_ns() < deadline);
    mutex_lock(&ctx.mdev->mutex);
    if (!rc) rc = -ETIMEDOUT;
unregister:
    stop_machine(stop_rx, &ctx, NULL);
    unregister_kprobe(&kp);
drop:
    ftm_host_drop(ctx.state);
free:
    outcome.status = rc;
    outcome.end_ns = ktime_get_ns();
    kvfree(ctx.slots);
    kvfree(ctx.state);
    pr_info("ftm_native_host: rc=%d retired=%u joined=%u restored=%u rx=%u trace=%u\n",
            rc, completed, out[0].joined, completed ? out[completed - 1].restored : 0,
            outcome.rx_count, outcome.trace_count);
    return 0; /* keep diagnostics readable on failure */
}

static struct debugfs_blob_wrapper result_blob = { .data = out, .size = sizeof(out[0]) };
static struct debugfs_blob_wrapper burst_blob = { .data = out };
static struct debugfs_blob_wrapper boundary_blob = { .data = boundaries };
static struct debugfs_blob_wrapper outcome_blob = { .data = &outcome, .size = sizeof(outcome) };
static struct debugfs_blob_wrapper trace_blob = { .data = trace };
static struct debugfs_blob_wrapper preload_blob = { .data = &preload, .size = sizeof(preload) };
static struct debugfs_blob_wrapper preload_trace_blob = { .data = trace };
static struct debugfs_blob_wrapper rx_blob = { .data = rx_log };

static int __init init(void)
{
    struct pci_dev *pdev;
    int rc = -ENODEV;
    static_assert(sizeof(struct mt76_dev) == 27288);
    static_assert(sizeof(struct mt76_phy) == 2072);
    static_assert(sizeof(struct mt792x_dev) == 41840);
    static_assert(offsetof(struct mt76_dev, mutex) == 2224);
    static_assert(offsetof(struct mt76_dev, dev) == 2280);
    static_assert(offsetof(struct mt792x_dev, pm) == 41120);
    pdev = pci_get_domain_bus_and_slot(0, 2, PCI_DEVFN(0, 0));
    if (!pdev) return -ENODEV;
    device_lock(&pdev->dev);
    if (pdev->vendor != 0x14c3 || pdev->device != 0x7925 ||
        pdev->subsystem_vendor != 0x103c || pdev->subsystem_device != 0x8c38 ||
        pci_resource_len(pdev, 0) < 0x200000 || !pdev->dev.driver ||
        strcmp(pdev->dev.driver->name, "mt7925e")) goto unlock;
    ctx.mdev = pci_get_drvdata(pdev);
    if (!ctx.mdev || ctx.mdev->dev != &pdev->dev) goto unlock;
    ctx.dev = container_of(ctx.mdev, struct mt792x_dev, mt76);
    rc = pm_runtime_resume_and_get(&pdev->dev);
    if (rc < 0) goto unlock;
    mutex_lock(&ctx.mdev->mutex);
    if (!awake(&ctx)) { rc = -EBUSY; goto release; }
    rc = mt76_connac_pm_wake(&ctx.mdev->phy, &ctx.dev->pm);
    if (rc) goto release;
    ctx.bar = pci_iomap(pdev, 0, 0);
    if (!ctx.bar) { rc = -ENOMEM; goto release; }
    rc = run();
    pci_iounmap(pdev, ctx.bar);
release:
    mt76_connac_power_save_sched(&ctx.mdev->phy, &ctx.dev->pm);
    mutex_unlock(&ctx.mdev->mutex);
    pm_runtime_put(&pdev->dev);
unlock:
    device_unlock(&pdev->dev);
    pci_dev_put(pdev);
    if (rc) return rc;
    root = debugfs_create_dir("ftm_active_fast", NULL);
    if (IS_ERR(root)) return PTR_ERR(root);
    trace_blob.data = trace + preload.trace_count;
    trace_blob.size = outcome.trace_count * sizeof(trace[0]);
    preload_trace_blob.size = preload.trace_count * sizeof(trace[0]);
    rx_blob.size = rx_len;
    debugfs_create_blob("native-host", 0400, root, &result_blob);
    debugfs_create_blob("native-host-outcome", 0400, root, &outcome_blob);
    debugfs_create_blob("native-host-trace", 0400, root, &trace_blob);
    debugfs_create_blob("native-host-rxd", 0400, root, &rx_blob);
    if (early) {
        burst_blob.size = completed * sizeof(out[0]);
        boundary_blob.size = completed * sizeof(boundaries[0]);
        debugfs_create_blob("native-host-burst", 0400, root, &burst_blob);
        debugfs_create_blob("native-host-boundaries", 0400, root, &boundary_blob);
    }
    if (preinitialize) {
        debugfs_create_blob("native-host-preload", 0400, root, &preload_blob);
        debugfs_create_blob("native-host-preload-trace", 0400, root, &preload_trace_blob);
    }
    return 0;
}
static void __exit exit_module(void) { debugfs_remove_recursive(root); }
module_init(init);
module_exit(exit_module);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MT7925 native host FTM measurement qualification");
