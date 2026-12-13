// SPDX-License-Identifier: GPL-2.0-only
/* Stock-driver-only diagnostic. No private MMIO or firmware commands.
 * Run on the leased lab radio in ordinary process context, independently
 * of the FTM diagnostic's sleeping driver mutex and stop_machine sections.
 */
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/etherdevice.h>
#include <linux/hex.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/pci.h>
#include <linux/rtnetlink.h>
#include <net/mac80211.h>
#include <net/net_namespace.h>

extern u64 mt792x_get_tsf(struct ieee80211_hw *hw, struct ieee80211_vif *vif);

static char *ifname;
static char *peer;
module_param(ifname, charp, 0400);
module_param(peer, charp, 0400);

#define SAMPLE_COUNT 32
struct observation {
	__le64 before_ns, after_ns, tsf;
};

static struct observation observations[SAMPLE_COUNT];
static struct debugfs_blob_wrapper blob = {
	.data = observations,
	.size = sizeof(observations),
};
static struct dentry *root;

static int sample(struct net_device *ndev, struct wireless_dev *expected,
		  const u8 *address, struct observation *out)
{
	struct ieee80211_vif *vif;
	struct ieee80211_hw *hw;
	struct device *dev;
	struct pci_dev *pci;
	struct wireless_dev *wdev;
	u64 before, after, tsf;
	int ret = -ENODEV;

	rtnl_lock();
	wdev = ndev->ieee80211_ptr;
	if (ndev->reg_state != NETREG_REGISTERED || !netif_running(ndev) ||
	    !wdev || wdev != expected || wdev->iftype != NL80211_IFTYPE_STATION)
		goto unlock_rtnl;

	wiphy_lock(wdev->wiphy);
	dev = wiphy_dev(wdev->wiphy);
	if (!dev || !dev_is_pci(dev) || !dev->driver ||
	    strcmp(dev->driver->name, "mt7925e"))
		goto unlock_wiphy;
	pci = to_pci_dev(dev);
	if (pci->vendor != 0x14c3 || pci->device != 0x7925 ||
	    pci_domain_nr(pci->bus) != 0 || pci->bus->number != 2 ||
	    pci->devfn != PCI_DEVFN(0, 0))
		goto unlock_wiphy;
	vif = wdev_to_ieee80211_vif(wdev);
	hw = wiphy_to_ieee80211_hw(wdev->wiphy);
	if (!vif || !hw || vif->type != NL80211_IFTYPE_STATION ||
	    vif->valid_links || !vif->cfg.assoc ||
	    !ether_addr_equal(vif->cfg.ap_addr, address)) {
		ret = -ENOTCONN;
		goto unlock_wiphy;
	}
	/* The exported callback itself takes the driver's mutex and wakes
	 * the device. Host bracket includes any wake/lock/read overhead.
	 * A returned zero is retained, not treated as an advancing clock.
	 */
	before = ktime_get_ns();
	tsf = mt792x_get_tsf(hw, vif);
	after = ktime_get_ns();
	out->before_ns = cpu_to_le64(before);
	out->after_ns = cpu_to_le64(after);
	out->tsf = cpu_to_le64(tsf);
	ret = 0;
unlock_wiphy:
	wiphy_unlock(wdev->wiphy);
unlock_rtnl:
	rtnl_unlock();
	return ret;
}

static int __init stock_tsf_init(void)
{
	struct net_device *ndev;
	struct wireless_dev *expected;
	u8 address[ETH_ALEN];
	unsigned int i;
	int ret;

	if (!ifname || !peer || !mac_pton(peer, address) ||
	    !is_valid_ether_addr(address))
		return -EINVAL;
	ndev = dev_get_by_name(&init_net, ifname);
	if (!ndev)
		return -ENODEV;
	rtnl_lock();
	expected = ndev->ieee80211_ptr;
	rtnl_unlock();
	for (i = 0; i < SAMPLE_COUNT; i++) {
		ret = sample(ndev, expected, address, &observations[i]);
		if (ret)
			goto put;
		if (i + 1 < SAMPLE_COUNT)
			msleep(20);
	}
	pr_info("stock_tsf_callback: interface=%s ifindex=%d peer=%pM count=%u\n",
		ifname, ndev->ifindex, address, SAMPLE_COUNT);
	dev_put(ndev);
	root = debugfs_create_dir("stock_tsf_callback", NULL);
	if (IS_ERR(root))
		return PTR_ERR(root);
	{
		struct dentry *file = debugfs_create_blob("observations", 0400, root, &blob);
		if (IS_ERR(file)) {
			debugfs_remove_recursive(root);
			return PTR_ERR(file);
		}
	}
	return 0;
put:
	dev_put(ndev);
	return ret;
}

static void __exit stock_tsf_exit(void)
{
	debugfs_remove_recursive(root);
}

module_init(stock_tsf_init);
module_exit(stock_tsf_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Independent stock MT7925 TSF callback observation");
