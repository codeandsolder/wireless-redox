// SPDX-License-Identifier: GPL-2.0-only
/* Read-only sparse MCU state observation for the exact Wyse firmware build.
 * The MCU continues to run during the host remap transaction. Bracket
 * each sample with forward and reverse reads of its measurement identity.
 */
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/stop_machine.h>
#include <linux/debugfs.h>
#include <linux/seq_file.h>
#include <linux/pm_runtime.h>
#include "mt792x.h"

#define L1 0x155024
#define L2 0x120
#define WINDOW 0x130000
#define L2_BASE 0x18500000
/*
 * The exact captured WM image supplies the fixed station/BSS addresses.
 * No arbitrary host-supplied address is dereferenced. The MCU keeps running
 * while the host remap lock is held, so two equal snapshots are observations,
 * not a firmware stop or producer exclusion proof.
 */
#define STATIONS 20
#define BSS_COUNT 5
#define HMLO_WORD(address) address,
static const u32 metric_addresses[] = {
#include "metric_words.def"
};
#undef HMLO_WORD
#define METRIC_WORDS ARRAY_SIZE(metric_addresses)

struct station {
    u32 bss, active_wlan, rate0, rate1;
};
struct bss {
    u32 address, active, own_index, rf, group;
};
struct snapshot {
    struct station stations[STATIONS];
    struct bss bss[BSS_COUNT];
    u32 metric[METRIC_WORDS];
};
struct sample {
    void __iomem *bar;
    struct snapshot views[2];
    u64 before, after;
};
static struct dentry *root;

static u32 word(void __iomem *bar, u32 addr)
{
    writel(addr, bar + L2);
    readl(bar + L1);
    return readl(bar + WINDOW);
}

/* Bracket both complete snapshots with exact dispatcher checks. */
static bool qualified(void __iomem *bar)
{
    return word(bar, 0x02228ee0) == 0xe0040e02 &&
           word(bar, 0x02215c78) == 0xe0040f3c &&
           word(bar, 0x02215c84) == 0xe0041146 &&
           word(bar, 0x0221bf44) == 2 &&
           word(bar, 0x0221bf48) == 0xe0092f2e &&
           word(bar, 0x02219738) == 0 &&
           word(bar, 0x0221973c) == 0xe00929fc &&
           word(bar, 0x02219740) == 0x1a &&
           word(bar, 0x02219744) == 0xe0091d5e &&
           word(bar, 0x02214390) == 0xe0026dc2 &&
           word(bar, 0x02214398) == 0xe0026dd8 &&
           word(bar, 0x02230e98) == 0xfedcba98 &&
           word(bar, 0x0225e084) == 0xe00695b4 &&
           word(bar, 0x0225e334) == 0xe0066148 &&
           word(bar, 0x0225e35c) == 0xe00695b4 &&
           word(bar, 0x0225e60c) == 0xe0066148 &&
           word(bar, 0x02249d10) == 0xe00425e8 &&
           word(bar, 0x02249d2c) == 0xe0044574;
}

/*
 * Preserve original identity fields, candidate metadata and measurements
 * separately. A same-generation or same-WLAN observation is not a producer
 * receipt. No dynamic station pointer is dereferenced; the BSS inventory
 * is independently read from its exact fixed table.
 *
 * Metric store begins at 0x02249af8. The selected aligned words carry
 * collection mode and generation, all candidate/WLAN/RF/config/RSSI
 * fields, current and previous rate words, and both counter banks.
 * The two ratio words are independent. Retain the separate post-collection
 * rate-scan gate and the raw per-station inputs; neither is a receipt.
 */
/* Read forward, then reverse, including the identity words. Volatile
 * counters may legitimately differ between views. */
static int snapshot(void __iomem *bar, struct snapshot *v, bool reverse)
{
    unsigned int n;
    for (n = 0; n < STATIONS + BSS_COUNT + METRIC_WORDS; ++n) {
        unsigned int i = reverse ? STATIONS + BSS_COUNT + METRIC_WORDS - 1 - n : n;
        if (i < STATIONS) {
            u32 a = 0x02233e98 + 0x100 * i;
            struct station *st = &v->stations[i];
            if (reverse) {
                st->rate1 = word(bar, a + 0x9c);
                st->rate0 = word(bar, a + 0x98);
                st->active_wlan = word(bar, a + 0x18);
                st->bss = word(bar, a + 0xc);
            } else {
                st->bss = word(bar, a + 0xc);
                st->active_wlan = word(bar, a + 0x18);
                st->rate0 = word(bar, a + 0x98);
                st->rate1 = word(bar, a + 0x9c);
            }
        } else if (i < STATIONS + BSS_COUNT) {
            unsigned int b = i - STATIONS;
            struct bss *bs = &v->bss[b];
            u32 a = 0x02231008 + 0x10c * b;
            if (reverse) {
                bs->group = word(bar, a + 0x104);
                bs->rf = word(bar, a + 0xc4);
                bs->own_index = word(bar, a + 0x20);
                bs->active = word(bar, a + 0x18);
                bs->address = word(bar, 0x02212904 + 4 * b);
            } else {
                bs->address = word(bar, 0x02212904 + 4 * b);
                bs->active = word(bar, a + 0x18);
                bs->own_index = word(bar, a + 0x20);
                bs->rf = word(bar, a + 0xc4);
                bs->group = word(bar, a + 0x104);
            }
            if (bs->address != a)
                return -ENODATA;
        } else {
            unsigned int m = i - STATIONS - BSS_COUNT;
            v->metric[m] = word(bar, metric_addresses[m]);
        }
    }
    return 0;
}

static int capture(void *opaque)
{
    struct sample *s = opaque;
    u32 l1 = readl(s->bar + L1), l2 = readl(s->bar + L2);
    int rc = -ENODATA;
    if (l1 == U32_MAX || l2 == U32_MAX)
        return -EIO;
    writel((l1 & 0x0000ffff) | L2_BASE, s->bar + L1);
    readl(s->bar + L1);
    s->before = ktime_get_ns();
    if (qualified(s->bar)) {
        rc = snapshot(s->bar, &s->views[0], false);
        if (!rc)
            rc = snapshot(s->bar, &s->views[1], true);
        if (!qualified(s->bar))
            rc = -ENODATA;
    }
    s->after = ktime_get_ns();
    writel(l2, s->bar + L2);
    writel(l1, s->bar + L1);
    if (readl(s->bar + L1) != l1 || readl(s->bar + L2) != l2)
        return -EIO;
    return rc;
}

static void show_view(struct seq_file *seq, const struct snapshot *v)
{
    unsigned int i;
    for (i = 0; i < STATIONS; ++i)
        seq_printf(seq, "STA %u %08x %08x %08x %08x\n", i,
                   v->stations[i].bss, v->stations[i].active_wlan,
                   v->stations[i].rate0, v->stations[i].rate1);
    for (i = 0; i < BSS_COUNT; ++i) {
        const struct bss *bs = &v->bss[i];
        seq_printf(seq, "BSS %u %08x %08x %08x %08x %08x\n", i,
                   bs->address, bs->active, bs->own_index, bs->rf, bs->group);
    }
    for (i = 0; i < METRIC_WORDS; ++i)
        seq_printf(seq, "METRIC %08x %08x\n", metric_addresses[i],
                   v->metric[i]);
}

static int sample_show(struct seq_file *seq, void *unused)
{
    struct pci_dev *pdev;
    struct mt76_dev *mdev;
    struct mt792x_dev *dev;
    struct sample *s;
    int rc = -ENODEV;

    static_assert(sizeof(struct mt76_dev) == 27288);
    static_assert(sizeof(struct mt76_phy) == 2072);
    static_assert(sizeof(struct mt792x_dev) == 41840);
    static_assert(offsetof(struct mt76_dev, mutex) == 2224);
    static_assert(offsetof(struct mt76_dev, dev) == 2280);
    static_assert(offsetof(struct mt76_phy, state) == 24);
    static_assert(offsetof(struct mt792x_dev, pm) == 41120);

    s = kzalloc(sizeof(*s), GFP_KERNEL);
    if (!s)
        return -ENOMEM;
    pdev = pci_get_domain_bus_and_slot(0, 2, PCI_DEVFN(0, 0));
    if (!pdev)
        goto free_sample;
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
    s->bar = pci_iomap(pdev, 0, 0);
    if (!s->bar) {
        rc = -ENOMEM;
        goto release;
    }
    rc = stop_machine(capture, s, NULL);
    pci_iounmap(pdev, s->bar);
release:
    mt76_connac_power_save_sched(&mdev->phy, &dev->pm);
    mutex_unlock(&mdev->mutex);
    pm_runtime_put(&pdev->dev);
unlock:
    device_unlock(&pdev->dev);
    pci_dev_put(pdev);
    if (!rc) {
        bool stable = !memcmp(&s->views[0], &s->views[1], sizeof(s->views[0]));
        seq_printf(seq, "SAMPLE %llu %llu %s\n", s->before, s->after,
                   stable ? "equal" : "changed");
        show_view(seq, &s->views[0]);
        seq_puts(seq, "SECOND\n");
        show_view(seq, &s->views[1]);
    }
free_sample:
    kfree(s);
    return rc;
}
DEFINE_SHOW_ATTRIBUTE(sample);

static int __init hmlo_observer_init(void)
{
    root = debugfs_create_dir("mt7925_hmlo_provenance", NULL);
    if (IS_ERR(root))
        return PTR_ERR(root);
    debugfs_create_file("sample", 0400, root, NULL, &sample_fops);
    return 0;
}
static void __exit hmlo_observer_exit(void) { debugfs_remove_recursive(root); }
module_init(hmlo_observer_init);
module_exit(hmlo_observer_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Revision-checked MT7925 HMLO measurement provenance observation");
