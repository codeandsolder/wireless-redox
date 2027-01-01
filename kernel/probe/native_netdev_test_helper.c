// SPDX-License-Identifier: GPL-2.0-only
/* Test-only exercise of the real native ndo before registry publication. */
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/skbuff.h>
#include <linux/rtnetlink.h>
#include <net/net_namespace.h>

#include "netdev_abi.h"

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

/* Real skb payload/ownership test; no radio or DMA mapping is involved. */
int wireless_redox_rx_skb_destination(struct sk_buff *skb, const u8 *destination);
int wireless_redox_rx_skb_payload(const struct sk_buff *skb, u8 *output, u32 bytes);
struct sk_buff *wireless_redox_rx_skb_clone_range(struct sk_buff *skb, u32 offset, u32 bytes);
int wireless_redox_rx_skb_chain(struct sk_buff *head, struct sk_buff *part);
int wireless_redox_rx_skb_enqueue(struct sk_buff *skb, struct net_device *dev,
                                  bool checksum_verified);
int wireless_redox_test_rx_payload(void);
int wireless_redox_test_rx_accounting(void);

int wireless_redox_test_rx_accounting(void)
{
    static const struct net_device_ops ops = { .ndo_get_stats64 = dev_get_tstats64 };
    static const u8 frame[ETH_ZLEN] = { [12] = 0x08, [13] = 0x00 };
    struct rtnl_link_stats64 stats = {};
    struct net_device *dev = alloc_etherdev(0);
    struct sk_buff *skb;
    int ret = -ENOMEM;

    if (!dev)
        return ret;
    dev->netdev_ops = &ops;
    dev->tstats = netdev_alloc_pcpu_stats(struct pcpu_sw_netstats);
    if (!dev->tstats)
        goto out;

    wireless_redox_netdev_rx_result(dev, 64, true);
    skb = alloc_skb(sizeof(frame), GFP_KERNEL);
    if (!skb)
        goto free_stats;
    skb_put_data(skb, frame, sizeof(frame));
    /* A device that has never been opened is rejected by the backlog. */
    if (wireless_redox_rx_skb_enqueue(skb, dev, false) != NET_RX_DROP) {
        ret = -EINVAL;
        goto free_stats;
    }
    wireless_redox_netdev_rx_result(dev, sizeof(frame), false);
    dev_get_stats(dev, &stats);
    ret = stats.rx_packets == 1 && stats.rx_bytes == 64 &&
          stats.rx_dropped == 1 && !stats.rx_errors ? 0 : -EINVAL;
free_stats:
    free_percpu(dev->tstats);
    dev->tstats = NULL;
out:
    free_netdev(dev);
    return ret;
}

int wireless_redox_test_rx_payload(void)
{
    static const u8 destination[ETH_ALEN] = { 2, 0x11, 0x22, 0x33, 0x44, 0x55 };
    struct sk_buff *head = NULL, *original = NULL, *part = NULL;
    u8 wire[ETH_HLEN + 192], out[sizeof(wire)], saved[sizeof(wire)];
    unsigned int i, split;
    int ret = -ENOMEM;

    for (i = 0; i < sizeof(wire); i++)
        wire[i] = (u8)(i * 13 + 19);
    /* Original Ethernet destination, source and EAPOL EtherType. */
    wire[0] = 0x01;
    wire[1] = 0x80;
    wire[2] = 0xc2;
    wire[3] = 0;
    wire[4] = 0;
    wire[5] = 3;
    wire[12] = 0x88;
    wire[13] = 0x8e;

    /* Both exclusive linear RX and nonlinear RX with an original owner
     * shared through a frag_list. Include the 64-byte normal head split. */
    for (split = ETH_HLEN; split <= sizeof(wire); split += 64) {
        head = alloc_skb(sizeof(wire), GFP_KERNEL);
        original = alloc_skb(sizeof(wire), GFP_KERNEL);
        if (!head || !original)
            goto out;
        skb_put_data(original, wire, sizeof(wire));
        skb_put_data(head, wire, split);
        if (split < sizeof(wire)) {
            part = wireless_redox_rx_skb_clone_range(original, split, sizeof(wire) - split);
            if (!part)
                goto out;
            ret = wireless_redox_rx_skb_chain(head, part);
            if (ret)
                goto out;
            part = NULL; /* head now owns the shared payload */
        }
        ret = -EINVAL;
        memset(out, 0x5a, sizeof(out));
        if (wireless_redox_rx_skb_payload(head, out, sizeof(wire) - ETH_HLEN - 1) != -EINVAL ||
            wireless_redox_rx_skb_payload(head, out, sizeof(wire) - ETH_HLEN + 1) != -EINVAL)
            goto out;
        for (i = 0; i < sizeof(out); i++)
            if (out[i] != 0x5a)
                goto out;
        if (wireless_redox_rx_skb_payload(head, out, sizeof(wire) - ETH_HLEN) ||
            memcmp(out, wire + ETH_HLEN, sizeof(wire) - ETH_HLEN))
            goto out;
        if (wireless_redox_rx_skb_destination(head, destination) ||
            skb_copy_bits(head, 0, out, sizeof(out)) ||
            memcmp(out, destination, ETH_ALEN) ||
            memcmp(out + ETH_ALEN, wire + ETH_ALEN, sizeof(wire) - ETH_ALEN))
            goto out;
        if (skb_copy_bits(original, 0, saved, sizeof(saved)) ||
            memcmp(saved, wire, sizeof(wire)))
            goto out;
        if (wireless_redox_rx_skb_payload(head, out, sizeof(wire) - ETH_HLEN) ||
            memcmp(out, wire + ETH_HLEN, sizeof(wire) - ETH_HLEN))
            goto out;
        kfree_skb(head);
        kfree_skb(original);
        head = NULL;
        original = NULL;
    }
    head = alloc_skb(ETH_HLEN, GFP_KERNEL);
    if (!head) {
        ret = -ENOMEM;
        goto out;
    }
    skb_put_data(head, wire, ETH_HLEN - 1);
    ret = -EINVAL;
    if (wireless_redox_rx_skb_payload(head, out, 0) != -EINVAL ||
        wireless_redox_rx_skb_destination(head, destination) != -EINVAL)
        goto out;
    skb_put_data(head, wire + ETH_HLEN - 1, 1);
    if (wireless_redox_rx_skb_payload(head, out, 0))
        goto out;
    ret = 0;
    pr_info("wireless-redox native skb RX payload and rewrite passed\n");
out:
    kfree_skb(part);
    kfree_skb(head);
    kfree_skb(original);
    return ret;
}
