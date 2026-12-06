// SPDX-License-Identifier: GPL-2.0-only
/* Test-only exercise of the real native ndo before registry publication. */
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>

int wireless_redox_test_early_open(int ifindex);

int wireless_redox_test_early_open(int ifindex)
{
    struct net_device *dev;
    int ret = -ENODEV;

    rtnl_lock();
    dev = __dev_get_by_index(&init_net, ifindex);
    if (!dev || dev->ieee80211_ptr || netif_running(dev))
        goto out;
    ret = dev_open(dev, NULL);
    if (ret == -ENODEV && !netif_running(dev) && !netif_carrier_ok(dev)) {
        pr_info("wireless-redox native netdev early open fenced\n");
        ret = 0;
    } else {
        if (!ret)
            dev_close(dev);
        ret = -EINVAL;
    }
out:
    rtnl_unlock();
    return ret;
}
