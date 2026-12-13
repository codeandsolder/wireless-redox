// SPDX-License-Identifier: GPL-2.0-only
/* Single controlled FTM request to the dedicated Asus AX200 lab BSSID.
 * Snapshot reads only; host remap selectors restored. MCU remains live.
 */
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/stop_machine.h>
#include <linux/debugfs.h>
#include <linux/pm_runtime.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/unaligned.h>
#include "mt792x.h"

#define L1 0x155024
#define L2 0x120
#define WINDOW 0x130000
#define L2_BASE 0x18500000
#define STATE 0x02267e48
#define WORDS_PER_STOP 32

struct snapshot {
    __le32 magic, version;
    __le64 start_ns, end_ns;
    __le32 before[2], after[2];
    __le32 control_guard[2];
    __le32 bss_table[5];
    __le32 bss0[0x80/4];
    __le32 nan_head[3];
    __le32 diag[4];
    __le32 work[0x180/4];
    __le32 peer[0x200/4];
    __le32 control[0x478/4];
};
#define MAX_SAMPLES 1024
#define FAST_WORDS 37
#define DMA0 0x21e1c
#define RMAC0 0x21460
#define DMA1 0xa1e1c
#define RMAC1 0xa1460
struct fast_record {
    __le64 start_ns, end_ns;
    __le32 words[FAST_WORDS];
};
static struct snapshot baseline;
static struct fast_record samples[MAX_SAMPLES];
static unsigned int sample_count;
static int sample_error;
static DECLARE_COMPLETION(sample_done);
static struct dentry *root;
static struct debugfs_blob_wrapper blob = { .data = samples };
static struct debugfs_blob_wrapper baseline_blob = { .data = &baseline, .size = sizeof(baseline) };
static u8 response[336];
static struct debugfs_blob_wrapper response_blob = { .data = response };
static const u8 peer_mac[6] = {0x08,0x5b,0xd6,0x35,0x2e,0x2e};
static bool host_action;
module_param(host_action, bool, 0400);
static unsigned int frame_count = 8;
static unsigned int min_delta = 100;
module_param(frame_count, uint, 0400);
module_param(min_delta, uint, 0400);
struct chip_request {
    u8 prefix[4];
    __le16 tag, len;
    struct mt76_connac_config config;
} __packed;

struct transfer {
    void __iomem *bar;
    u32 start;
    unsigned int count;
    __le32 *out;
};

static int capture(void *opaque)
{
    struct transfer *t = opaque;
    u32 l1 = readl(t->bar + L1), l2 = readl(t->bar + L2);
    unsigned int i;
    if (l1 == U32_MAX || l2 == U32_MAX)
        return -EIO;
    writel((l1 & 0x0000ffff) | L2_BASE, t->bar + L1);
    readl(t->bar + L1);
    for (i = 0; i < t->count; ++i) {
        writel(t->start + i * 4, t->bar + L2);
        readl(t->bar + L1);
        t->out[i] = cpu_to_le32(readl(t->bar + WINDOW));
    }
    writel(l2, t->bar + L2);
    writel(l1, t->bar + L1);
    return readl(t->bar + L1) == l1 && readl(t->bar + L2) == l2 ? 0 : -EIO;
}

static int read_words(void __iomem *bar, u32 start, unsigned int count, __le32 *out)
{
    while (count) {
        struct transfer t = { .bar = bar, .start = start,
            .count = min_t(unsigned int, count, WORDS_PER_STOP), .out = out };
        int rc = stop_machine(capture, &t, NULL);
        if (rc)
            return rc;
        start += t.count * 4;
        count -= t.count;
        out += t.count;
        cond_resched();
    }
    return 0;
}

static int snapshot(void __iomem *bar, struct snapshot *out)
{
    int rc;
#define CAPTURE_FIELD(addr, field) do { \
    rc = read_words(bar, addr, ARRAY_SIZE(out->field), out->field); \
    if (rc) return rc; \
} while (0)
    CAPTURE_FIELD(0x0221a488, control_guard);
    if (le32_to_cpu(out->control_guard[0]) != 0xe00a914c ||
        le32_to_cpu(out->control_guard[1]) != 0xe00a91ca)
        return -ENODATA;
    out->magic = cpu_to_le32(0x4d544653); /* SFTM */
    out->version = cpu_to_le32(1);
    out->start_ns = cpu_to_le64(ktime_get_ns());
    CAPTURE_FIELD(STATE, before);
    CAPTURE_FIELD(0x02212904, bss_table);
    if (le32_to_cpu(out->bss_table[0]) != 0x02231008)
        return -ENODATA;
    CAPTURE_FIELD(0x02231008, bss0);
    CAPTURE_FIELD(0x02247144, nan_head);
    CAPTURE_FIELD(0x02267770, diag);
    CAPTURE_FIELD(0x0225d994, work);
    CAPTURE_FIELD(0x022677d8, peer);
    CAPTURE_FIELD(0x022679d8, control);
    CAPTURE_FIELD(STATE, after);
    out->end_ns = cpu_to_le64(ktime_get_ns());
#undef CAPTURE_FIELD
    return 0;
}

/* Read-only inventory of firmware enable/disable state. The original
 * stock MCU remains the only producer; do not intercept or ACK reports. */
static const u32 inventory[] = {
    0x02264f88, 0x02264f8c,
    STATE, STATE+4, 0x830a4448, 0x8308f114, 0x83007254,
    0x83080018, 0x820e506c, 0x820e5600, 0x820e53e4,
    0x830a5e64, 0x830a5e88, 0x0225daa0, 0x0225daa4,
    0x0225d93c, 0x0225d95c, 0x83090ca4, 0x83080ca4,
    0x83090004, 0x83090008, 0x83080004,
    0x02239d60, 0x02239d64, 0x02239d68, 0x02239d6c,
    0x02239d70, 0x02239d74, 0x02239d78,
    0x0225d93c, 0x0225d95c,
    0x02264f88, 0x02264f8c,
};
static_assert(ARRAY_SIZE(inventory) + 4 == FAST_WORDS);
struct fast_transfer { void __iomem *bar; struct fast_record *out; };
static int fast_capture(void *opaque)
{
    struct fast_transfer *t = opaque;
    u32 l1 = readl(t->bar + L1), l2 = readl(t->bar + L2);
    unsigned int i;
    if (l1 == U32_MAX || l2 == U32_MAX)
        return -EIO;
    t->out->start_ns = cpu_to_le64(ktime_get_ns());
    t->out->words[0] = cpu_to_le32(readl(t->bar + DMA0));
    t->out->words[1] = cpu_to_le32(readl(t->bar + RMAC0));
    writel((l1 & 0x0000ffff) | L2_BASE, t->bar + L1);
    readl(t->bar + L1);
    for (i = 0; i < ARRAY_SIZE(inventory); ++i) {
        writel(inventory[i], t->bar + L2);
        readl(t->bar + L1);
        t->out->words[2+i] = cpu_to_le32(readl(t->bar + WINDOW));
    }
    writel(l2, t->bar + L2);
    writel(l1, t->bar + L1);
    t->out->words[FAST_WORDS - 2] = cpu_to_le32(readl(t->bar + DMA0));
    t->out->words[FAST_WORDS - 1] = cpu_to_le32(readl(t->bar + RMAC0));
    t->out->end_ns = cpu_to_le64(ktime_get_ns());
    return readl(t->bar + L1) == l1 && readl(t->bar + L2) == l2 ? 0 : -EIO;
}

static int sampler(void *opaque)
{
    void __iomem *bar = opaque;
    unsigned int n;
    for (n = 1; n < MAX_SAMPLES && !kthread_should_stop(); ++n) {
        struct fast_transfer t = { .bar = bar, .out = &samples[n] };
        sample_error = stop_machine(fast_capture, &t, NULL);
        if (sample_error)
            break;
        WRITE_ONCE(sample_count, n+1);
        usleep_range(200, 400);
    }
    complete(&sample_done);
    while (!kthread_should_stop())
        msleep(5);
    return 0;
}

static int run_exchange(struct mt76_dev *mdev, void __iomem *bar)
{
    struct chip_request req = {
        .tag = cpu_to_le16(2),
        .len = cpu_to_le16(sizeof(struct chip_request) - 4),
        .config = {.type = 1},
    };
    struct sk_buff *skb = NULL;
    struct task_struct *task;
    int rc, length;
    char command[80];
    static_assert(sizeof(struct chip_request) == 336);
    if (!frame_count || frame_count > 31 || !min_delta || min_delta > 255)
        return -EINVAL;
    length = scnprintf(command, sizeof(command),
                       "ftm 0 08:5b:d6:35:2e:2e 2 1 9 1 %u %u", frame_count, min_delta);
    req.config.data_size = cpu_to_le16(length + 1);
    rc = snapshot(bar, &baseline);
    if (rc)
        return rc;
    sample_count = 0;
    pr_info("ftm_active: baseline state=%u selector=%u bssid=%pM\n",
            le32_to_cpu(baseline.before[0]), le32_to_cpu(baseline.before[1]),
            (u8 *)baseline.bss0+0x24);
    if (le32_to_cpu(baseline.before[0]) != 1 ||
        le32_to_cpu(baseline.before[1]) != 255 ||
        memcmp((u8 *)baseline.bss0+0x24, peer_mac, 6))
        return -ENOTCONN;
    {
        struct fast_transfer first = { .bar = bar, .out = &samples[0] };
        rc = stop_machine(fast_capture, &first, NULL);
        if (rc)
            return rc;
        sample_count = 1;
    }
    memcpy(req.config.data, command, length + 1);
    task = kthread_run(sampler, bar, "ftm_lab_capture");
    if (IS_ERR(task))
        return PTR_ERR(task);
    if (host_action) {
        /* Keep the PCI device binding and runtime PM reference while the
         * ordinary stock management TX path uses the original mutex.
         * All remap observations are stop_machine bounded and restored.
         * Do not publish any diagnostic MCU command in this mode. */
        response_blob.size = 0;
        mutex_unlock(&mdev->mutex);
        pr_info("ftm_active: host_window_ns=%llu\n", ktime_get_ns());
        wait_for_completion_timeout(&sample_done, msecs_to_jiffies(3000));
        kthread_stop(task);
        mutex_lock(&mdev->mutex);
        pr_info("ftm_active: host_samples=%u capture_error=%d\n",
                sample_count, sample_error);
        return sample_error;
    }
    pr_info("ftm_active: send_ns=%llu command=%s\n", ktime_get_ns(), command);
    rc = mt76_mcu_send_and_get_msg(mdev, MCU_UNI_CMD(CHIP_CONFIG), &req,
                                  sizeof(req), true, &skb);
    pr_info("ftm_active: reply_ns=%llu rc=%d len=%u\n",
            ktime_get_ns(), rc, skb ? skb->len : 0);
    if (skb && skb->len <= sizeof(response)) {
        response_blob.size = skb->len;
        memcpy(response, skb->data, skb->len);
    }
    dev_kfree_skb(skb);
    wait_for_completion_timeout(&sample_done, msecs_to_jiffies(3000));
    kthread_stop(task);
    pr_info("ftm_active: samples=%u capture_error=%d command_rc=%d\n",
            sample_count, sample_error, rc);
    /* Preserve capture even if the command failed. */
    return 0;
}

static int __init ftm_live_init(void)
{
    struct pci_dev *pdev;
    struct mt76_dev *mdev;
    struct mt792x_dev *dev;
    void __iomem *bar;
    int rc = -ENODEV;

    static_assert(sizeof(struct mt76_dev) == 27288);
    static_assert(sizeof(struct mt76_phy) == 2072);
    static_assert(sizeof(struct mt792x_dev) == 41840);
    static_assert(offsetof(struct mt76_dev, mutex) == 2224);
    static_assert(offsetof(struct mt76_dev, dev) == 2280);
    static_assert(offsetof(struct mt76_phy, state) == 24);
    static_assert(offsetof(struct mt792x_dev, pm) == 41120);

    pdev = pci_get_domain_bus_and_slot(0, 2, PCI_DEVFN(0, 0));
    if (!pdev)
        return -ENODEV;
    device_lock(&pdev->dev);
    if (pdev->vendor != 0x14c3 || pdev->device != 0x7925 ||
        pci_resource_len(pdev, 0) < 0x200000 ||
        !pdev->dev.driver || strcmp(pdev->dev.driver->name, "mt7925e"))
        goto unlock;
    mdev = pci_get_drvdata(pdev);
    if (!mdev || mdev->dev != &pdev->dev)
        goto unlock;
    dev = container_of(mdev, struct mt792x_dev, mt76);
    rc = pm_runtime_resume_and_get(&pdev->dev);
    if (rc < 0)
        goto unlock;
    mutex_lock(&mdev->mutex);
    if (!dev->hw_init_done || dev->fw_assert || dev->pm.suspended ||
        !test_bit(MT76_STATE_MCU_RUNNING, &mdev->phy.state) ||
        test_bit(MT76_RESET, &mdev->phy.state) ||
        test_bit(MT76_MCU_RESET, &mdev->phy.state)) {
        rc = -EBUSY;
        goto release;
    }
    rc = mt76_connac_pm_wake(&mdev->phy, &dev->pm);
    if (rc)
        goto release;
    bar = pci_iomap(pdev, 0, 0);
    if (!bar) {
        rc = -ENOMEM;
        goto release;
    }
    rc = run_exchange(mdev, bar);
    pci_iounmap(pdev, bar);
release:
    mt76_connac_power_save_sched(&mdev->phy, &dev->pm);
    mutex_unlock(&mdev->mutex);
    pm_runtime_put(&pdev->dev);
unlock:
    device_unlock(&pdev->dev);
    pci_dev_put(pdev);
    if (rc)
        return rc;
    root = debugfs_create_dir("ftm_active_fast", NULL);
    if (IS_ERR(root))
        return PTR_ERR(root);
    blob.size = sample_count * sizeof(samples[0]);
    debugfs_create_blob("bytes", 0400, root, &blob);
    debugfs_create_blob("baseline", 0400, root, &baseline_blob);
    debugfs_create_blob("response", 0400, root, &response_blob);
    return 0;
}
static void __exit ftm_live_exit(void) { debugfs_remove_recursive(root); }
module_init(ftm_live_init);
module_exit(ftm_live_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Revision-checked read-only MT7925 FTM producer inventory");
