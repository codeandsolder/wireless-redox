// SPDX-License-Identifier: GPL-2.0-only
/* Generic Linux netdev ABI only. Native inventory and admission remain Rust. */
#include <linux/etherdevice.h>
#include <linux/netdevice.h>
#include <linux/mutex.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>

struct redox_netdev_ops {
    int (*open)(const void *owner, struct net_device *dev);
    void (*stop)(const void *owner, struct net_device *dev);
    void (*renamed)(const void *owner, struct net_device *dev, const u8 *name);
    bool (*xmit)(const void *owner, struct net_device *dev, struct sk_buff *skb);
};

struct redox_native_netdev {
    const void *owner;
    struct redox_netdev_ops ops;
};

static int native_open(struct net_device *dev)
{
    struct redox_native_netdev *priv = netdev_priv(dev);
    return priv->ops.open(priv->owner, dev);
}

static int native_stop(struct net_device *dev)
{
    struct redox_native_netdev *priv = netdev_priv(dev);
    priv->ops.stop(priv->owner, dev);
    return 0;
}

static netdev_tx_t native_xmit(struct sk_buff *skb, struct net_device *dev)
{
    struct redox_native_netdev *priv = netdev_priv(dev);
    return priv->ops.xmit(priv->owner, dev, skb) ? NETDEV_TX_OK : NETDEV_TX_BUSY;
}

static const struct net_device_ops native_ops = {
    .ndo_open = native_open,
    .ndo_stop = native_stop,
    .ndo_start_xmit = native_xmit,
    .ndo_validate_addr = eth_validate_addr,
    .ndo_get_stats64 = dev_get_tstats64,
    /* No ndo_set_mac_address: uncoordinated external MAC changes are
     * rejected by Linux. Native role/address changes require their own
     * qualified hardware/inventory transaction. */
};

static int native_event(struct notifier_block *nb, unsigned long kind, void *ptr)
{
    struct net_device *dev = netdev_notifier_info_to_dev(ptr);
    struct redox_native_netdev *priv;

    if (kind != NETDEV_CHANGENAME || dev->netdev_ops != &native_ops)
        return NOTIFY_DONE;
    ASSERT_RTNL();
    priv = netdev_priv(dev);
    priv->ops.renamed(priv->owner, dev, (const u8 *)dev->name);
    return NOTIFY_OK;
}

static struct notifier_block native_notifier = { .notifier_call = native_event };
static DEFINE_MUTEX(native_notifier_lock);
static bool native_notifier_active;

int wireless_redox_native_notifier_register(void);
void wireless_redox_native_notifier_unregister(void);
int wireless_redox_native_netdev_alloc(void *net, void *parent, const char *name,
                                     const u8 *mac, const void *owner,
                                     const struct redox_netdev_ops *ops,
                                     struct net_device **output);
int wireless_redox_native_netdev_register(struct net_device *dev);
void wireless_redox_native_netdev_free(struct net_device *dev);
void wireless_redox_native_netdev_unregister(struct net_device *dev);
void wireless_redox_netdev_queue(struct net_device *dev, bool writable);
void wireless_redox_netdev_carrier(struct net_device *dev, bool connected);
void wireless_redox_netdev_tx_result(struct net_device *dev, u32 bytes, bool accepted);
void wireless_redox_netdev_rx_result(struct net_device *dev, u32 bytes, bool accepted);

int wireless_redox_native_notifier_register(void)
{
    int ret = -EBUSY;

    mutex_lock(&native_notifier_lock);
    if (!native_notifier_active) {
        ret = register_netdevice_notifier(&native_notifier);
        if (!ret)
            native_notifier_active = true;
    }
    mutex_unlock(&native_notifier_lock);
    return ret;
}

void wireless_redox_native_notifier_unregister(void)
{
    mutex_lock(&native_notifier_lock);
    if (native_notifier_active) {
        unregister_netdevice_notifier(&native_notifier);
        native_notifier_active = false;
    }
    mutex_unlock(&native_notifier_lock);
}

int wireless_redox_native_netdev_alloc(void *net, void *parent, const char *name,
                                     const u8 *mac, const void *owner,
                                     const struct redox_netdev_ops *ops,
                                     struct net_device **output)
{
    struct redox_native_netdev *priv;
    struct net_device *dev;

    *output = NULL;
    /* The native production profiles currently do not qualify netns
     * migration or namespace-exit teardown. Do not pin a foreign netns. */
    if (!net_eq(net, &init_net))
        return -EOPNOTSUPP;
    if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ || !is_valid_ether_addr(mac))
        return -EINVAL;
    dev = alloc_netdev(sizeof(*priv), name, NET_NAME_ENUM, ether_setup);
    if (!dev)
        return -ENOMEM;
    priv = netdev_priv(dev);
    priv->owner = owner;
    priv->ops = *ops;
    dev->netdev_ops = &native_ops;
    dev_net_set(dev, net);
    if (parent)
        SET_NETDEV_DEV(dev, (struct device *)parent);
    dev->netns_immutable = true;
    eth_hw_addr_set(dev, mac);
    dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
    dev->hw_features = 0;
    dev->features &= ~(NETIF_F_GSO_MASK | NETIF_F_SG |
                       NETIF_F_FRAGLIST | NETIF_F_CSUM_MASK |
                       NETIF_F_HW_VLAN_CTAG_TX | NETIF_F_HW_VLAN_STAG_TX);
    netif_carrier_off(dev);
    netif_stop_queue(dev);
    *output = dev;
    return 0;
}

/* Linux assigns the positive index while holding RTNL. The Rust endpoint
 * remains closed until the actual native registry bind and publish. */
int wireless_redox_native_netdev_register(struct net_device *dev)
{
    struct redox_native_netdev *priv = netdev_priv(dev);
    int ret;

    rtnl_lock();
    ret = register_netdevice(dev);
    if (!ret) {
        priv->ops.renamed(priv->owner, dev, (const u8 *)dev->name);
        ret = dev->ifindex;
    }
    rtnl_unlock();
    return ret;
}

void wireless_redox_native_netdev_free(struct net_device *dev)
{
    free_netdev(dev);
}

void wireless_redox_native_netdev_unregister(struct net_device *dev)
{
    unregister_netdev(dev);
    free_netdev(dev);
}

void wireless_redox_netdev_queue(struct net_device *dev, bool writable)
{
	if (writable)
		netif_wake_queue(dev);
	else
		netif_stop_queue(dev);
}

void wireless_redox_netdev_carrier(struct net_device *dev, bool connected)
{
	if (connected)
		netif_carrier_on(dev);
	else
		netif_carrier_off(dev);
}

void wireless_redox_netdev_tx_result(struct net_device *dev, u32 bytes,
				    bool accepted)
{
	if (!accepted) {
		DEV_STATS_INC(dev, tx_dropped);
		return;
	}
	local_bh_disable();
	dev_sw_netstats_tx_add(dev, 1, bytes);
	local_bh_enable();
}

void wireless_redox_netdev_rx_result(struct net_device *dev, u32 bytes,
				    bool accepted)
{
	if (!accepted) {
		DEV_STATS_INC(dev, rx_dropped);
		return;
	}
	local_bh_disable();
	dev_sw_netstats_rx_add(dev, bytes);
	local_bh_enable();
}

