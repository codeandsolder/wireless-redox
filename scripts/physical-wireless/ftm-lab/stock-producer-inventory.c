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
static struct fast_record arm_after;
static struct debugfs_blob_wrapper arm_after_blob = { .data = &arm_after, .size = sizeof(arm_after) };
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
static bool arm_idle;
module_param(arm_idle, bool, 0400);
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

/*
 * Diagnostic-only reversible idle arming control, never a firmware
 * session, producer fence, or timing-report retirement. Exact values
 * come from the original ROM paths and stock positive/negative control.
 * No request is sent in this mode. Keep the route until every gate
 * has been restored; do not acknowledge any unexpected held latch.
 */
struct arm_step {
    u32 address, before, after;
    bool direct;
};

/*
 * These two exact baselines were independently captured on the same
 * firmware image: after a PCI reset, and after the stock FTM exchange.
 * The cold plan adds only the three ROM-proven field transitions
 * that were already present in the warm profile. Never initialize
 * the MCU's private workspace from the host.
 */
static const struct arm_step warm_steps[] = {
    {DMA0, 0xd803, 0xd001, true},
    {0x8308f114, 0x08000000, 0x08000004, false},
    {0x83080018, 0x200, 0x201, false},
    {0x8308f114, 0x08000004, 0x08000084, false},
    {RMAC0, 0x40d34d34, 0xe0d34d34, true},
};

static const struct arm_step cold_steps[] = {
    {DMA0, 0xd803, 0xd001, true},
    {0x820e506c, 0x40, 0x43, false},
    {0x8308f114, 0x08000000, 0x08000004, false},
    {0x83007254, 0x80000, 0x800f0, false},
    {0x83080018, 0x200, 0x201, false},
    {0x8308f114, 0x08000004, 0x08000084, false},
    {0x820e5600, 0xb0f0f0f, 0xb0f0d0f, false},
    {RMAC0, 0x20000000, 0xe0d34d34, true},
};
struct arm_profile {
    const struct arm_step *steps;
    unsigned int count;
    u32 rmac, bb, receive, rmac600;
};
static const struct arm_profile warm_profile = {
    warm_steps, ARRAY_SIZE(warm_steps), 0x40d34d34, 0x800f0, 0x43, 0xb0f0d0f,
};
static const struct arm_profile cold_profile = {
    cold_steps, ARRAY_SIZE(cold_steps), 0x20000000, 0x80000, 0x40, 0xb0f0f0f,
};
static const struct arm_profile *arm_profile;

/* These two independently observed receive-status bits are not an
 * arming control; preserve them, never write a stale sampled value. */
#define RMAC6C_STATUS 0x01010000u
static u32 arm_mask(u32 address)
{
    return address == 0x820e506c ? ~RMAC6C_STATUS : U32_MAX;
}

struct arm_record {
    __le32 version, attempted, arm_rc, restore_rc;
    __le32 restored, recovery_required;
    __le32 arm_l1, arm_l2, arm_final_l1, arm_final_l2;
    __le32 restore_l1, restore_l2, restore_final_l1, restore_final_l2;
    __le32 observed[ARRAY_SIZE(cold_steps)];
    __le32 restored_words[ARRAY_SIZE(cold_steps)];
};

static struct arm_record arm_record;
static struct debugfs_blob_wrapper arm_blob = {
    .data = &arm_record, .size = sizeof(arm_record),
};

struct arm_transfer {
    void __iomem *bar;
    bool restore;
};

static u32 arm_read(void __iomem *bar, u32 address, bool direct)
{
    if (direct)
        return readl(bar + address);
    writel(address, bar + L2);
    readl(bar + L1);
    return readl(bar + L2) == address ? readl(bar + WINDOW) : U32_MAX;
}

static bool arm_matches(void __iomem *bar, const struct arm_step *step,
                        u32 expected)
{
    u32 observed = arm_read(bar, step->address, step->direct);
    return observed != U32_MAX &&
           (observed & arm_mask(step->address)) == expected;
}

static bool arm_write(void __iomem *bar, const struct arm_step *step,
                      u32 expected)
{
    u32 mask = arm_mask(step->address);
    u32 observed = arm_read(bar, step->address, step->direct);
    u32 value;
    if (observed == U32_MAX ||
        (observed & mask) != (expected == step->after ? step->before : step->after))
        return false;
    value = (observed & ~mask) | expected;
    if (step->direct) {
        /* Neither the arming nor restore value sets the W1C latch bit. */
        writel(value, bar + step->address);
    } else {
        writel(step->address, bar + L2);
        readl(bar + L1);
        if (readl(bar + L2) != step->address)
            return false;
        writel(value, bar + WINDOW);
    }
    return arm_matches(bar, step, expected);
}

static bool arm_authority(void __iomem *bar)
{
    return arm_read(bar, STATE, false) == 1 &&
           arm_read(bar, STATE+4, false) == 255 &&
           !arm_read(bar, 0x02264f88, false) &&
           !arm_read(bar, 0x02264f8c, false) &&
           !(arm_read(bar, 0x02239d60, false) & 0xff) &&
           !(arm_read(bar, 0x02239d6c, false) & 0xff0000) &&
           !arm_read(bar, 0x0225d93c, false) &&
           !(arm_read(bar, 0x0225d95c, false) & 0xff0000) &&
           !(readl(bar + RMAC0) & BIT(28));
}

static int arm_capture(void *opaque)
{
    struct arm_transfer *t = opaque;
    void __iomem *bar = t->bar;
    u32 l1 = readl(bar + L1), l2 = readl(bar + L2);
    unsigned int n = le32_to_cpu(arm_record.attempted);
    int rc = -EBUSY;

    if (l1 == U32_MAX || l2 == U32_MAX)
        goto uncertain;
    if (t->restore) {
        arm_record.restore_l1 = cpu_to_le32(l1);
        arm_record.restore_l2 = cpu_to_le32(l2);
    } else {
        arm_record.arm_l1 = cpu_to_le32(l1);
        arm_record.arm_l2 = cpu_to_le32(l2);
    }
    writel((l1 & 0x0000ffff) | L2_BASE, bar + L1);
    if (readl(bar + L1) != ((l1 & 0x0000ffff) | L2_BASE)) {
        rc = -EIO;
        goto out;
    }
    if (!arm_authority(bar))
        goto out;
    if (!t->restore) {
        u32 ready = readl(bar + RMAC0);
        const struct arm_profile *profile =
            ready == cold_profile.rmac ? &cold_profile :
            ready == warm_profile.rmac ? &warm_profile : NULL;
        if (!profile ||
            arm_read(bar, 0x830a4448, false) != 0x7de ||
            arm_read(bar, 0x83007254, false) != profile->bb ||
            (arm_read(bar, 0x820e506c, false) & ~RMAC6C_STATUS) != profile->receive ||
            arm_read(bar, 0x820e5600, false) != profile->rmac600 ||
            arm_read(bar, 0x820e53e4, false) != 0xfffe7eff ||
            arm_read(bar, 0x830a5e88, false) != 0x08000000 ||
            readl(bar + DMA0) != 0xd803 ||
            arm_read(bar, 0x8308f114, false) != 0x08000000 ||
            arm_read(bar, 0x83080018, false) != 0x200)
            goto out;
        arm_profile = profile;
        if (le32_to_cpu(samples[0].words[1]) != profile->rmac ||
            le32_to_cpu(samples[0].words[8]) != profile->bb ||
            (le32_to_cpu(samples[0].words[10]) & ~RMAC6C_STATUS) != profile->receive ||
            le32_to_cpu(samples[0].words[11]) != profile->rmac600)
            goto out;
        for (n = 0; n < arm_profile->count; ++n) {
            const struct arm_step *step = &arm_profile->steps[n];
            if (!arm_authority(bar) ||
                readl(bar + DMA0) != (n ? 0xd001 : 0xd803) ||
                readl(bar + RMAC0) != arm_profile->rmac ||
                !arm_matches(bar, step, step->before))
                goto out;
            /* Journal before the potentially ambiguous posted write. */
            arm_record.attempted = cpu_to_le32(n + 1);
            if (!arm_write(bar, step, step->after)) {
                rc = -EIO;
                goto out;
            }
            arm_record.observed[n] = cpu_to_le32(step->after);
        }
    } else {
        while (n) {
            const struct arm_step *step = &arm_profile->steps[n-1];
            u32 observed;
            if (!arm_authority(bar) ||
                (n > 1 && readl(bar + DMA0) != 0xd001) ||
                (n < arm_profile->count &&
                 readl(bar + RMAC0) != arm_profile->rmac))
                goto out;
            observed = arm_read(bar, step->address, step->direct);
            if (observed == U32_MAX ||
                ((observed & arm_mask(step->address)) != step->before &&
                 ((observed & arm_mask(step->address)) != step->after ||
                  !arm_write(bar, step, step->before)))) {
                rc = -EIO;
                goto out;
            }
            arm_record.restored_words[n-1] = cpu_to_le32(step->before);
            --n;
        }
    }
    if (!arm_authority(bar) ||
        readl(bar + DMA0) != (t->restore ? 0xd803 : 0xd001) ||
        readl(bar + RMAC0) != (t->restore ? arm_profile->rmac : 0xe0d34d34) ||
        arm_read(bar, 0x83007254, false) != (t->restore ? arm_profile->bb : 0x800f0) ||
        (arm_read(bar, 0x820e506c, false) & ~RMAC6C_STATUS) != (t->restore ? arm_profile->receive : 0x43) ||
        arm_read(bar, 0x820e5600, false) != (t->restore ? arm_profile->rmac600 : 0xb0f0d0f) ||
        arm_read(bar, 0x8308f114, false) !=
            (t->restore ? 0x08000000 : 0x08000084) ||
        arm_read(bar, 0x83080018, false) !=
            (t->restore ? 0x200 : 0x201))
        goto out;
    rc = 0;
out:
    writel(l2, bar + L2);
    writel(l1, bar + L1);
    {
        u32 final_l1 = readl(bar + L1), final_l2 = readl(bar + L2);
        if (t->restore) {
            arm_record.restore_final_l1 = cpu_to_le32(final_l1);
            arm_record.restore_final_l2 = cpu_to_le32(final_l2);
        } else {
            arm_record.arm_final_l1 = cpu_to_le32(final_l1);
            arm_record.arm_final_l2 = cpu_to_le32(final_l2);
        }
        if (final_l1 != l1 || final_l2 != l2)
            goto uncertain;
    }
    if (t->restore && !rc)
        arm_record.restored = cpu_to_le32(1);
    return rc;
uncertain:
    arm_record.recovery_required = cpu_to_le32(1);
    return -EIO;
}

static bool arm_sample(const struct fast_record *sample, bool armed)
{
    const __le32 *w = sample->words;
    u32 dma = armed ? 0xd001 : 0xd803;
    u32 rmac = armed ? 0xe0d34d34 : arm_profile->rmac;

    return le32_to_cpu(w[0]) == dma && le32_to_cpu(w[35]) == dma &&
           le32_to_cpu(w[1]) == rmac && le32_to_cpu(w[36]) == rmac &&
           !w[2] && !w[3] && !w[33] && !w[34] &&
           le32_to_cpu(w[4]) == 1 && le32_to_cpu(w[5]) == 255 &&
           le32_to_cpu(w[7]) == (armed ? 0x08000084 : 0x08000000) &&
           le32_to_cpu(w[8]) == (armed ? 0x800f0 : arm_profile->bb) &&
           le32_to_cpu(w[9]) == (armed ? 0x201 : 0x200) &&
           (le32_to_cpu(w[10]) & ~RMAC6C_STATUS) == (armed ? 0x43 : arm_profile->receive) &&
           le32_to_cpu(w[11]) == (armed ? 0xb0f0d0f : arm_profile->rmac600) &&
           !w[17] && !w[31] &&
           !(le32_to_cpu(w[18]) & 0xff0000) &&
           !(le32_to_cpu(w[32]) & 0xff0000) &&
           !(le32_to_cpu(w[24]) & 0xff) &&
           !(le32_to_cpu(w[27]) & 0xff0000) &&
           le32_to_cpu(w[14]) == 0x08000000;
}

static int run_arm(void __iomem *bar, bool restore)
{
    struct arm_transfer t = { .bar = bar, .restore = restore };
    return stop_machine(arm_capture, &t, NULL);
}

/*
 * The first held PHY snapshot in an armed ordinary host request.
 * This is an observation, not a retirement receipt. In particular
 * firmware scratch fields may remain stale when its FSM is idle.
 */
static const u32 held_ports[] = {
    0x83080cb0, 0x83080cb4, 0x83080cb8, 0x83080cbc,
    0x83080cc0, 0x83080cc4, 0x83080cc8, 0x83081000,
    0x83080c40, 0x83080ce8, 0x0225dab8, 0x0225dae4,
    0x022300a0, 0x0225db14, 0x830a5e64, 0x830a5e88,
    STATE, STATE+4, 0x02264f88, 0x02264f8c,
    0x0225d93c, 0x0225d95c, 0x02239d60, 0x02239d6c,
};
struct held_record {
    __le64 start_ns, end_ns;
    __le32 route_before, ready_before, route_after, ready_after;
    __le32 first[ARRAY_SIZE(held_ports)], second[ARRAY_SIZE(held_ports)];
};
static struct held_record first_held;
static struct debugfs_blob_wrapper held_blob = {
    .data = &first_held,
};
static int capture_held(void *opaque)
{
    void __iomem *bar = opaque;
    u32 l1 = readl(bar + L1), l2 = readl(bar + L2);
    unsigned int i;
    int rc = -EIO;

    if (l1 == U32_MAX || l2 == U32_MAX)
        return rc;
    first_held.start_ns = cpu_to_le64(ktime_get_ns());
    first_held.route_before = cpu_to_le32(readl(bar + DMA0));
    first_held.ready_before = cpu_to_le32(readl(bar + RMAC0));
    if (le32_to_cpu(first_held.route_before) != 0xd001 ||
        (le32_to_cpu(first_held.ready_before) >> 28) != 15)
        return -EAGAIN;
    writel((l1 & 0x0000ffff) | L2_BASE, bar + L1);
    if (readl(bar + L1) != ((l1 & 0x0000ffff) | L2_BASE))
        goto out;
    for (i = 0; i < ARRAY_SIZE(held_ports); ++i) {
        u32 value = arm_read(bar, held_ports[i], false);
        if (value == U32_MAX)
            goto out;
        first_held.first[i] = cpu_to_le32(value);
    }
    for (i = 0; i < ARRAY_SIZE(held_ports); ++i) {
        u32 value = arm_read(bar, held_ports[i], false);
        if (value == U32_MAX)
            goto out;
        first_held.second[i] = cpu_to_le32(value);
    }
    rc = 0;
out:
    writel(l2, bar + L2);
    writel(l1, bar + L1);
    first_held.route_after = cpu_to_le32(readl(bar + DMA0));
    first_held.ready_after = cpu_to_le32(readl(bar + RMAC0));
    first_held.end_ns = cpu_to_le64(ktime_get_ns());
    if (readl(bar + L1) != l1 || readl(bar + L2) != l2)
        rc = -EIO;
    /* Preserve even an incoherent observation for recovery analysis. */
    held_blob.size = sizeof(first_held);
    return rc;
}

static int sampler(void *opaque)
{
    void __iomem *bar = opaque;
    unsigned int n;
    for (n = 1; n < (arm_idle && !host_action ? 64 : MAX_SAMPLES) && !kthread_should_stop(); ++n) {
        struct fast_transfer t = { .bar = bar, .out = &samples[n] };
        sample_error = stop_machine(fast_capture, &t, NULL);
        if (sample_error)
            break;
        WRITE_ONCE(sample_count, n+1);
        if (arm_idle && host_action && !held_blob.size &&
            (le32_to_cpu(samples[n].words[1]) & BIT(28))) {
            sample_error = stop_machine(capture_held, bar, NULL);
            if (sample_error)
                break;
        }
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
    if (arm_idle) {
        int arm_rc, restore_rc = 0;
        arm_record.version = cpu_to_le32(2);
        response_blob.size = 0;
        arm_rc = run_arm(bar, false);
        arm_record.arm_rc = cpu_to_le32(arm_rc);
        if (!arm_rc) {
            task = kthread_run(sampler, bar, "ftm_lab_capture");
            if (IS_ERR(task)) {
                sample_error = PTR_ERR(task);
            } else {
                unsigned int n;
                bool completed;
                if (host_action) {
                    mutex_unlock(&mdev->mutex);
                    pr_info("ftm_active: host_window_ns=%llu\n", ktime_get_ns());
                }
                completed = wait_for_completion_timeout(&sample_done,
                                     msecs_to_jiffies(host_action ? 3000 : 1000));
                kthread_stop(task);
                if (host_action)
                    mutex_lock(&mdev->mutex);
                if (sample_error)
                    arm_record.recovery_required = cpu_to_le32(1);
                else if (!completed)
                    sample_error = -ETIMEDOUT;
                /* Any observation of an unexpected producer or latch
                 * invalidates retirement even if it later disappears. */
                for (n = 1; n < sample_count; ++n) {
                    if (!arm_sample(&samples[n], true)) {
                        arm_record.recovery_required = cpu_to_le32(1);
                        sample_error = -EIO;
                        break;
                    }
                }
            }
        }
        /* Never restore an uncertain remap or clear an unowned report.
         * The hardware lease owner must persist a recovery hold instead. */
        if (le32_to_cpu(arm_record.attempted) &&
            !le32_to_cpu(arm_record.recovery_required))
            restore_rc = run_arm(bar, true);
        if (restore_rc || (le32_to_cpu(arm_record.attempted) &&
                           !le32_to_cpu(arm_record.restored)))
            arm_record.recovery_required = cpu_to_le32(1);
        if (le32_to_cpu(arm_record.restored)) {
            struct fast_transfer after = { .bar = bar, .out = &arm_after };
            int rc_after = stop_machine(fast_capture, &after, NULL);
            if (rc_after || !arm_sample(&arm_after, false)) {
                arm_record.recovery_required = cpu_to_le32(1);
                arm_record.restored = 0;
                restore_rc = rc_after ? rc_after : -EIO;
            }
        }
        arm_record.restore_rc = cpu_to_le32(restore_rc);
        pr_info("ftm_active: arm_idle rc=%d restore=%d samples=%u capture_error=%d recovery=%u\n",
                arm_rc, restore_rc, sample_count, sample_error,
                le32_to_cpu(arm_record.recovery_required));
        return 0; /* Preserve even failed journal for hardware owner. */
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
    if (arm_idle) {
        debugfs_create_blob("arm-receipt", 0400, root, &arm_blob);
        debugfs_create_blob("arm-after", 0400, root, &arm_after_blob);
        if (host_action)
            debugfs_create_blob("first-held", 0400, root, &held_blob);
    }
    return 0;
}
static void __exit ftm_live_exit(void) { debugfs_remove_recursive(root); }
module_init(ftm_live_init);
module_exit(ftm_live_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Revision-checked read-only MT7925 FTM producer inventory");
