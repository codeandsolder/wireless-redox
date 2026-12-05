// SPDX-License-Identifier: GPL-2.0-only
/* Narrow Linux netdev/cfg80211 ABI bridge. Admission, queueing, packet
 * ownership, association and teardown policy remain in Rust.
 */
#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <net/cfg80211.h>

struct redox_netdev_ops {
	int (*open)(const void *owner, struct net_device *dev);
	void (*stop)(const void *owner, struct net_device *dev);
	bool (*xmit)(const void *owner, struct net_device *dev,
		     struct sk_buff *skb);
};

struct redox_netdev {
	struct wireless_dev wdev;
	const void *owner;
	struct redox_netdev_ops ops;
};

static int redox_ndo_open(struct net_device *dev)
{
	struct redox_netdev *priv = netdev_priv(dev);

	int ret = priv->ops.open(priv->owner, dev);

	if (!ret && priv->wdev.iftype == NL80211_IFTYPE_MONITOR)
		netif_start_queue(dev);
	return ret;
}

static int redox_ndo_stop(struct net_device *dev)
{
	struct redox_netdev *priv = netdev_priv(dev);

	if (priv->wdev.iftype == NL80211_IFTYPE_MONITOR)
		netif_stop_queue(dev);
	priv->ops.stop(priv->owner, dev);
	return 0;
}

static netdev_tx_t redox_ndo_start_xmit(struct sk_buff *skb,
				       struct net_device *dev)
{
	struct redox_netdev *priv = netdev_priv(dev);

	/* false leaves the completely unmodified skb with the qdisc. */
	return priv->ops.xmit(priv->owner, dev, skb) ?
		NETDEV_TX_OK : NETDEV_TX_BUSY;
}

static const struct net_device_ops redox_netdev_ops = {
	.ndo_open = redox_ndo_open,
	.ndo_stop = redox_ndo_stop,
	.ndo_start_xmit = redox_ndo_start_xmit,
	.ndo_validate_addr = eth_validate_addr,
	.ndo_get_stats64 = dev_get_tstats64,
};

int wireless_redox_netdev_alloc(void *radio, const char *name, const u8 *mac,
			       u8 role, const void *owner,
			       const struct redox_netdev_ops *ops,
			       struct net_device **output);
int wireless_redox_netdev_register(struct net_device *dev);
void wireless_redox_netdev_free(struct net_device *dev);
void wireless_redox_netdev_unregister(struct net_device *dev);
void wireless_redox_netdev_queue(struct net_device *dev, bool writable);
void wireless_redox_netdev_carrier(struct net_device *dev, bool connected);
void wireless_redox_netdev_tx_result(struct net_device *dev, u32 bytes,
				    bool accepted);
void wireless_redox_netdev_rx_result(struct net_device *dev, u32 bytes,
				    bool accepted);

int wireless_redox_netdev_alloc(void *radio, const char *name, const u8 *mac,
			       u8 role, const void *owner,
			       const struct redox_netdev_ops *ops,
			       struct net_device **output)
{
	struct wiphy *wiphy = radio;
	struct redox_netdev *priv;
	struct net_device *dev;
	enum nl80211_iftype iftype;

	*output = NULL;
	switch (role) {
	case 0:
		iftype = NL80211_IFTYPE_STATION;
		break;
	case 1:
		iftype = NL80211_IFTYPE_AP;
		break;
	case 2:
		iftype = NL80211_IFTYPE_P2P_CLIENT;
		break;
	case 3:
		iftype = NL80211_IFTYPE_P2P_GO;
		break;
	case 4:
		iftype = NL80211_IFTYPE_MONITOR;
		break;
	default:
		return -EINVAL;
	}
	if (!(wiphy->interface_modes & BIT(iftype)))
		return -EOPNOTSUPP;
	if (strnlen(name, IFNAMSIZ) >= IFNAMSIZ || !is_valid_ether_addr(mac))
		return -EINVAL;

	dev = alloc_netdev(sizeof(*priv), name, NET_NAME_ENUM, ether_setup);
	if (!dev)
		return -ENOMEM;
	priv = netdev_priv(dev);
	priv->wdev.wiphy = wiphy;
	priv->wdev.netdev = dev;
	priv->wdev.iftype = iftype;
	priv->owner = owner;
	priv->ops = *ops;
	dev->netdev_ops = &redox_netdev_ops;
	dev->ieee80211_ptr = &priv->wdev;
	dev_net_set(dev, wiphy_net(wiphy));
	SET_NETDEV_DEV(dev, wiphy_dev(wiphy));
	eth_hw_addr_set(dev, mac);
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	if (iftype == NL80211_IFTYPE_MONITOR) {
		dev->type = ARPHRD_IEEE80211_RADIOTAP;
		dev->header_ops = NULL;
		dev->hard_header_len = 0;
		dev->flags |= IFF_NOARP;
		dev->priv_flags |= IFF_NO_QUEUE;
		dev->tx_queue_len = 0;
	}
	/* No unqualified hardware checksum, segmentation or SG advertising.
	 * The core retains software feature handling.
	 */
	dev->hw_features = 0;
	dev->features &= ~(NETIF_F_GSO_MASK | NETIF_F_SG |
			   NETIF_F_FRAGLIST | NETIF_F_CSUM_MASK |
			   NETIF_F_HW_VLAN_CTAG_TX | NETIF_F_HW_VLAN_STAG_TX);
	netif_carrier_off(dev);
	netif_stop_queue(dev);
	*output = dev;
	return 0;
}

int wireless_redox_netdev_register(struct net_device *dev)
{
	struct wiphy *wiphy = dev->ieee80211_ptr->wiphy;
	int ret;

	rtnl_lock();
	wiphy_lock(wiphy);
	ret = cfg80211_register_netdevice(dev);
	wiphy_unlock(wiphy);
	rtnl_unlock();
	return ret;
}

void wireless_redox_netdev_free(struct net_device *dev)
{
	free_netdev(dev);
}

void wireless_redox_netdev_unregister(struct net_device *dev)
{
	struct wiphy *wiphy = dev->ieee80211_ptr->wiphy;

	rtnl_lock();
	wiphy_lock(wiphy);
	/* Use the exported function, not the CONFIG_CFG80211-dependent inline. */
	cfg80211_unregister_wdev(dev->ieee80211_ptr);
	wiphy_unlock(wiphy);
	rtnl_unlock();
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

/* The native monitor endpoint is receive-only. Unlike an Ethernet
 * endpoint it has no qualified injection path; consume attempted TX. */
static bool redox_monitor_xmit(const void *owner, struct net_device *dev,
			      struct sk_buff *skb)
{
	DEV_STATS_INC(dev, tx_dropped);
	dev_kfree_skb_any(skb);
	return true;
}

int wireless_redox_monitor_alloc(void *radio, const char *name, const u8 *mac,
				 const void *owner,
				 int (*open)(const void *, struct net_device *),
				 void (*stop)(const void *, struct net_device *),
				 struct net_device **output);

int wireless_redox_monitor_alloc(void *radio, const char *name, const u8 *mac,
				 const void *owner,
				 int (*open)(const void *, struct net_device *),
				 void (*stop)(const void *, struct net_device *),
				 struct net_device **output)
{
	const struct redox_netdev_ops ops = {
		.open = open,
		.stop = stop,
		.xmit = redox_monitor_xmit,
	};

	return wireless_redox_netdev_alloc(radio, name, mac, 4, owner, &ops, output);
}

const void *wireless_redox_netdev_wdev(struct net_device *dev);
const void *wireless_redox_netdev_wdev(struct net_device *dev)
{
	return dev->ieee80211_ptr;
}
