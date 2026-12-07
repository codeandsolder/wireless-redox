// SPDX-License-Identifier: GPL-2.0-only
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/overflow.h>
#include <linux/dma-mapping.h>
#include <linux/delay.h>
#include <asm/barrier.h>

// Expose the architecture DMA barrier to the Rust kernel adapter.
void wireless_redox_dma_wmb(void);

void wireless_redox_dma_wmb(void)
{
	dma_wmb();
}

u32 wireless_redox_dma_read_once(const u32 *address);
void wireless_redox_dma_rmb(void);
void wireless_redox_mmio_mb(void);

u32 wireless_redox_dma_read_once(const u32 *address)
{
	return READ_ONCE(*address);
}

void wireless_redox_dma_rmb(void)
{
	dma_rmb();
}

void wireless_redox_mmio_mb(void)
{
	mb();
}


void wireless_redox_dma_publish_head(u32 *address, u32 words);
void wireless_redox_dma_publish_tail(u32 *address, u32 words);

void wireless_redox_dma_publish_head(u32 *address, u32 words)
{
	dma_wmb();
	WRITE_ONCE(*address, words);
}

void wireless_redox_dma_publish_tail(u32 *address, u32 words)
{
	dma_mb();
	WRITE_ONCE(*address, words);
}

/* Hybrid CMEM selector readback uses the reference non-sleeping delay. */
void wireless_redox_delay_ms(void);

void wireless_redox_delay_ms(void)
{
	mdelay(1);
}

void wireless_redox_memzero(u8 *data, size_t bytes);

void wireless_redox_memzero(u8 *data, size_t bytes)
{
	memzero_explicit(data, bytes);
}

/* Narrow kernel operations: ownership and transfer policy stay in Rust. */
struct sk_buff *wireless_redox_skb_alloc(u32 bytes);
void wireless_redox_skb_free(struct sk_buff *packet);
u8 *wireless_redox_skb_data(struct sk_buff *packet);
u32 wireless_redox_skb_tailroom(const struct sk_buff *packet);
int wireless_redox_skb_expose(struct sk_buff *packet, u32 offset, u32 bytes);
void wireless_redox_skb_put(struct sk_buff *packet, u32 bytes);
int wireless_redox_dma_map_single(void *device, u8 *data,
				 u32 bytes, u32 direction, u64 *address);
void wireless_redox_dma_unmap_single(void *device, u64 address,
				     u32 bytes, u32 direction);

struct sk_buff *wireless_redox_skb_alloc(u32 bytes)
{
	return dev_alloc_skb(bytes);
}

void wireless_redox_skb_free(struct sk_buff *packet)
{
	dev_kfree_skb_any(packet);
}

u8 *wireless_redox_skb_data(struct sk_buff *packet)
{
	return packet->data;
}

u32 wireless_redox_skb_tailroom(const struct sk_buff *packet)
{
	return skb_tailroom(packet);
}

/* Publish a checked subrange of a uniquely owned, unmapped, empty skb. */
int wireless_redox_skb_expose(struct sk_buff *packet, u32 offset, u32 bytes)
{
	u32 capacity = skb_tailroom(packet);

	if (packet->len || skb_is_nonlinear(packet) || skb_shared(packet) ||
	    skb_cloned(packet) || offset > capacity || bytes > capacity - offset)
		return -EINVAL;
	skb_reserve(packet, offset);
	skb_put(packet, bytes);
	return 0;
}

void wireless_redox_skb_put(struct sk_buff *packet, u32 bytes)
{
	skb_put(packet, bytes);
}

int wireless_redox_dma_map_single(void *device, u8 *data,
				 u32 bytes, u32 direction, u64 *address)
{
	dma_addr_t mapped;

	mapped = dma_map_single(device, data, bytes, (enum dma_data_direction)direction);
	if (dma_mapping_error(device, mapped))
		return -EIO;
	*address = mapped;
	return 0;
}

void wireless_redox_dma_unmap_single(void *device, u64 address,
				     u32 bytes, u32 direction)
{
	dma_unmap_single(device, (dma_addr_t)address, bytes,
			 (enum dma_data_direction)direction);
}

int wireless_redox_dma_mask_32(void *device);

int wireless_redox_dma_mask_32(void *device)
{
	return dma_set_mask_and_coherent(device, DMA_BIT_MASK(32));
}


/* Common linear RX head and checked skb range-sharing operations. */
struct sk_buff *wireless_redox_rx_skb_alloc(u32 bytes);
int wireless_redox_rx_skb_append(struct sk_buff *skb, const u8 *data, u32 bytes);
struct sk_buff *wireless_redox_rx_skb_clone_range(struct sk_buff *skb,
                                                  u32 offset, u32 bytes);
int wireless_redox_rx_skb_chain(struct sk_buff *head, struct sk_buff *part);
int wireless_redox_rx_skb_rewrite(struct sk_buff *skb, u32 offset, u32 bytes,
                                  const u8 *header);
int wireless_redox_rx_skb_destination(struct sk_buff *skb, const u8 *destination);
int wireless_redox_rx_skb_payload(const struct sk_buff *skb, u8 *output, u32 bytes);
int wireless_redox_rx_skb_enqueue(struct sk_buff *skb, struct net_device *dev,
                                  bool checksum_verified);

struct sk_buff *wireless_redox_rx_skb_alloc(u32 bytes)
{
	return netdev_alloc_skb_ip_align(NULL, bytes);
}

int wireless_redox_rx_skb_append(struct sk_buff *skb, const u8 *data, u32 bytes)
{
	if (skb_is_nonlinear(skb) || bytes > skb_tailroom(skb))
		return -EINVAL;
	skb_put_data(skb, data, bytes);
	return 0;
}

/* An original RX owner remains immutable while this shared range exists. */
struct sk_buff *wireless_redox_rx_skb_clone_range(struct sk_buff *skb,
                                                  u32 offset, u32 bytes)
{
	struct sk_buff *part;

	if (!bytes || skb_is_nonlinear(skb) || offset > skb->len ||
	    bytes > skb->len - offset)
		return NULL;
	part = skb_clone(skb, GFP_KERNEL);
	if (!part)
		return NULL;
	skb_pull(part, offset);
	skb_trim(part, bytes);
	return part;
}

/* On success the head owns part; on failure both owners remain unchanged. */
int wireless_redox_rx_skb_chain(struct sk_buff *head, struct sk_buff *part)
{
	struct sk_buff **tail;
	u32 length, data_len, truesize;

	if (skb_shared(head) || skb_cloned(head) || skb_shared(part) ||
	    skb_is_nonlinear(part) || !part->len || part->next ||
	    skb_shinfo(head)->nr_frags ||
	    check_add_overflow(head->len, part->len, &length) ||
	    check_add_overflow(head->data_len, part->len, &data_len) ||
	    check_add_overflow(head->truesize, part->truesize, &truesize))
		return -EINVAL;
	tail = &skb_shinfo(head)->frag_list;
	while (*tail)
		tail = &(*tail)->next;
	*tail = part;
	head->len = length;
	head->data_len = data_len;
	head->truesize = truesize;
	skb_shinfo(head)->flags |= SKBFL_SHARED_FRAG;
	return 0;
}

/* Rewrite only a uniquely owned linear skb after all Rust borrows end. */
int wireless_redox_rx_skb_rewrite(struct sk_buff *skb, u32 offset, u32 bytes,
                                  const u8 *header)
{
	if (skb_shared(skb) || skb_cloned(skb) || skb_is_nonlinear(skb) ||
	    bytes < ETH_HLEN || offset > skb->len || bytes > skb->len - offset)
		return -EINVAL;
	memcpy(skb->data + offset, header, ETH_HLEN);
	skb_pull(skb, offset);
	skb_trim(skb, bytes);
	return 0;
}

/* Only the exceptional control-port Ethernet path needs header mutation. */
int wireless_redox_rx_skb_destination(struct sk_buff *skb, const u8 *destination)
{
	int ret;

	if (skb->len < ETH_HLEN || skb_shared(skb))
		return -EINVAL;
	ret = skb_ensure_writable(skb, ETH_HLEN);
	if (ret)
		return ret;
	memcpy(skb->data, destination, ETH_ALEN);
	return 0;
}

/* Encode the exact nonlinear payload directly into the netlink attribute. */
int wireless_redox_rx_skb_payload(const struct sk_buff *skb, u8 *output, u32 bytes)
{
	if (skb->len < ETH_HLEN || bytes != skb->len - ETH_HLEN || bytes > INT_MAX)
		return -EINVAL;
	return skb_copy_bits(skb, ETH_HLEN, output, bytes);
}

/* The MT7925 RX workers run in process context, not NAPI softirq. */
int wireless_redox_rx_skb_enqueue(struct sk_buff *skb, struct net_device *dev,
                                  bool checksum_verified)
{
	skb->protocol = eth_type_trans(skb, dev);
	skb->ip_summed = checksum_verified ? CHECKSUM_UNNECESSARY : CHECKSUM_NONE;
	return netif_rx(skb);
}

struct sk_buff *wireless_redox_host_control_skb(const u8 *header,
                                               const u8 *payload, u32 len);
int wireless_redox_host_skb_header(const struct sk_buff *packet, u8 *header);

/* Copy the borrowed control request directly into its one original skb. */
struct sk_buff *wireless_redox_host_control_skb(const u8 *header,
                                               const u8 *payload, u32 len)
{
	struct sk_buff *skb;

	if (len > U16_MAX - ETH_HLEN)
		return NULL;
	skb = alloc_skb(NET_IP_ALIGN + ETH_HLEN + len, GFP_KERNEL);
	if (!skb)
		return NULL;
	skb_reserve(skb, NET_IP_ALIGN);
	skb_put_data(skb, header, ETH_HLEN);
	skb_put_data(skb, payload, len);
	skb_reset_mac_header(skb);
	skb_set_network_header(skb, ETH_HLEN);
	skb->protocol = ((struct ethhdr *)skb->data)->h_proto;
	return skb;
}

int wireless_redox_host_skb_header(const struct sk_buff *packet, u8 *header)
{
	return skb_copy_bits(packet, 0, header, ETH_HLEN);
}

/* Capture original skb facts before the consuming preparation can push
 * accelerated VLAN metadata into the Ethernet payload. No WMM/DSCP
 * policy belongs in this helper.
 */
struct redox_priority_facts {
	u32 priority;
	u16 protocol;
	u8 vlan_pcp;
	u8 length;
	u8 header[40];
};

void wireless_redox_host_skb_priority(const struct sk_buff *packet,
				     struct redox_priority_facts *facts);
void wireless_redox_host_skb_priority(const struct sk_buff *packet,
				     struct redox_priority_facts *facts)
{
	unsigned int len = packet->len > ETH_HLEN ?
		min_t(unsigned int, packet->len - ETH_HLEN, sizeof(facts->header)) : 0;

	memset(facts, 0, sizeof(*facts));
	facts->priority = packet->priority;
	facts->protocol = ntohs(packet->protocol);
	facts->vlan_pcp = skb_vlan_tag_present(packet) ?
		(skb_vlan_tag_get(packet) & VLAN_PRIO_MASK) >> VLAN_PRIO_SHIFT : U8_MAX;
	if (len && !skb_copy_bits(packet, ETH_HLEN, facts->header, len))
		facts->length = len;
}

u32 wireless_redox_skb_length(const struct sk_buff *packet);
int wireless_redox_host_skb_prepare(struct sk_buff *packet, struct sk_buff **output);

u32 wireless_redox_skb_length(const struct sk_buff *packet)
{
	return packet->len;
}

/* Consume exactly one original ndo_start_xmit reference on every path.
 * Normal feature-negotiated linear Ethernet skbs are not copied.
 */
int wireless_redox_host_skb_prepare(struct sk_buff *packet, struct sk_buff **output)
{
	int ret = -EINVAL;

	*output = NULL;
	if (skb_is_gso(packet)) {
		ret = -EOPNOTSUPP;
		goto drop;
	}

	packet = skb_share_check(packet, GFP_KERNEL);
	if (!packet)
		return -ENOMEM;
	packet = skb_unshare(packet, GFP_KERNEL);
	if (!packet)
		return -ENOMEM;
	if (skb_vlan_tag_present(packet)) {
		packet = __vlan_hwaccel_push_inside(packet);
		if (!packet)
			return -ENOMEM;
	}
	if (packet->len < ETH_HLEN || packet->len > U16_MAX)
		goto drop;
	ret = skb_linearize(packet);
	if (ret)
		goto drop;
	if (packet->ip_summed == CHECKSUM_PARTIAL) {
		ret = skb_checksum_help(packet);
		if (ret)
			goto drop;
	}
	*output = packet;
	return 0;

drop:
	dev_kfree_skb_any(packet);
	return ret;
}
