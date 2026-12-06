/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef WIRELESS_REDOX_NETDEV_ABI_H
#define WIRELESS_REDOX_NETDEV_ABI_H
#include <linux/netdevice.h>

struct redox_netdev_ops {
	int (*open)(const void *owner, struct net_device *dev);
	void (*stop)(const void *owner, struct net_device *dev);
	void (*renamed)(const void *owner, struct net_device *dev, const u8 *name);
	bool (*xmit)(const void *owner, struct net_device *dev,
		     struct sk_buff *skb);
};

void wireless_redox_netdev_queue(struct net_device *dev, bool writable);
void wireless_redox_netdev_carrier(struct net_device *dev, bool connected);
void wireless_redox_netdev_tx_result(struct net_device *dev, u32 bytes, bool accepted);
void wireless_redox_netdev_rx_result(struct net_device *dev, u32 bytes, bool accepted);

#endif
