// SPDX-License-Identifier: GPL-2.0-only
/* Exact Wyse stock-driver ABI. Read-only synthetic firmware diagnostic test.
 * No arbitrary command parameter, no FTM, no PCI MMIO or RF configuration.
 */
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/unaligned.h>
#include "../reference-kernel/mt792x.h"

struct chip_request {
    u8 prefix[4];
    __le16 tag;
    __le16 len;
    struct mt76_connac_config config;
} __packed;

static unsigned int selector;
module_param(selector, uint, 0400);
static const char * const probes[] = {
    "test 0", "hminfo 0", "hminfo 1 0", "hminfo 1 1",
    "hminfo 1 2", "hminfo 2", "hminfo 3", "hminfo 4"
};

static int __init hminfo_diag_init(void)
{
    struct chip_request req = {
        .tag = cpu_to_le16(2),
        .len = cpu_to_le16(sizeof(struct chip_request) - 4),
        .config = {
            .type = 1,

        },
    };
    struct pci_dev *pdev;
    struct mt76_dev *mdev;
    struct mt792x_dev *dev;
    struct sk_buff *skb = NULL;
    const u8 *p;
    const u8 *body;
    u16 msg_len;
    int rc = -ENODEV;

    /* Offsets and sizes taken independently from the live module BTF. */
    static_assert(sizeof(struct mt76_dev) == 27288);
    static_assert(sizeof(struct mt76_phy) == 2072);
    static_assert(sizeof(struct mt792x_dev) == 41840);
    static_assert(sizeof(struct mt76_connac_pm) == 304);
    static_assert(offsetof(struct mt76_dev, phy) == 0);
    static_assert(offsetof(struct mt76_dev, mutex) == 2224);
    static_assert(offsetof(struct mt76_dev, dev) == 2280);
    static_assert(offsetof(struct mt76_phy, state) == 24);
    static_assert(offsetof(struct mt792x_dev, mt76) == 0);
    static_assert(offsetof(struct mt792x_dev, pm) == 41120);
    static_assert(sizeof(struct mt76_connac_config) == 328);
    static_assert(sizeof(struct chip_request) == 336);

    if (selector >= ARRAY_SIZE(probes))
        return -EINVAL;
    req.config.data_size = cpu_to_le16(strlen(probes[selector]) + 1);
    memcpy(req.config.data, probes[selector], strlen(probes[selector]) + 1);
    pdev = pci_get_domain_bus_and_slot(0, 2, PCI_DEVFN(0, 0));
    if (!pdev)
        return -ENODEV;
    device_lock(&pdev->dev);
    if (pdev->vendor != 0x14c3 || pdev->device != 0x7925 ||
        pdev->subsystem_vendor != 0x103c || pdev->subsystem_device != 0x8c38 ||
        !pdev->dev.driver || strcmp(pdev->dev.driver->name, "mt7925e"))
        goto unlock;
    mdev = pci_get_drvdata(pdev);
    if (!mdev || mdev->dev != &pdev->dev)
        goto unlock;
    dev = container_of(mdev, struct mt792x_dev, mt76);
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
    rc = mt76_mcu_send_and_get_msg(mdev, MCU_UNI_CMD(CHIP_CONFIG), &req,
                                  sizeof(req), true, &skb);
    if (rc)
        goto release;
    if (!skb || skb->len != sizeof(req)) {
        pr_err("hminfo_diag: unexpected response length %u\n", skb ? skb->len : 0);
        rc = -EBADMSG;
        goto release;
    }
    p = skb->data;
    body = p + 8;
    msg_len = get_unaligned_le16(body + 4);
    pr_info("hminfo_diag: response len=%u tag=%u tlv_len=%u id=%u type=%u resp_type=%u size=%u\n",
            skb->len, get_unaligned_le16(p+4), get_unaligned_le16(p+6),
            get_unaligned_le16(body), body[2], body[3], msg_len);
    if (get_unaligned_le16(p+4) != 2 || get_unaligned_le16(p+6) != 332 ||
        get_unaligned_le16(body) != 0 || body[2] != 1 ||
        body[3] != 3 || msg_len > sizeof(req.config.data)) {
        rc = -EBADMSG;
        goto release;
    }
    if (selector == 0 && (msg_len != 7 || memcmp(body+8, "string", 7))) {
        rc = -EBADMSG;
        goto release;
    }
    pr_info("hminfo_diag: verified response envelope selector=%u\n", selector);
release:
    dev_kfree_skb(skb);
    mt76_connac_power_save_sched(&mdev->phy, &dev->pm);
    mutex_unlock(&mdev->mutex);
unlock:
    device_unlock(&pdev->dev);
    pci_dev_put(pdev);
    return rc;
}
static void __exit hminfo_diag_exit(void) {}
module_init(hminfo_diag_init);
module_exit(hminfo_diag_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MT7925 exact-ABI fixed read-only hminfo diagnostic response qualification");
