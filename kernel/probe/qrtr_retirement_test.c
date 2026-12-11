// SPDX-License-Identifier: GPL-2.0-only
/* Exercise the actual QRTR helper against Linux local and hard-IRQ QRTR transport.
 * No firmware, RF hardware, fake socket or physical DMA witness.
 */
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/hrtimer.h>
#include <linux/preempt.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/qrtr.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "qrtr.h"
#include "qrtr_helper.h"

struct fixture {
	struct socket *peer;
	struct sockaddr_qrtr original;
	struct delayed_work send;
	atomic_t wakes;
	atomic_t irq_wakes;
	int result;
};

/* Exact QRTR v1 DATA header followed by four payload bytes. The
 * registered endpoint exercises qrtr_endpoint_post() as GLINK does.
 */
struct irq_packet {
	__le32 header[8];
	u8 data[4];
};

struct irq_delivery {
	struct qrtr_endpoint endpoint;
	struct hrtimer timer;
	struct completion done;
	struct irq_packet packet;
	int result;
};

static const u32 irq_node = 0x7f01;
static const u32 irq_port = 0x4021;
static const u8 irq_data[] = { 9, 10, 11, 12 };

static int discard_xmit(struct qrtr_endpoint *endpoint, struct sk_buff *skb)
{
	consume_skb(skb);
	return 0;
}

static enum hrtimer_restart deliver_irq(struct hrtimer *timer)
{
	struct irq_delivery *delivery = container_of(timer, struct irq_delivery,
						     timer);

	delivery->result = in_hardirq() ?
		qrtr_endpoint_post(&delivery->endpoint, &delivery->packet,
				   sizeof(delivery->packet)) : -EIO;
	complete(&delivery->done);
	return HRTIMER_NORESTART;
}

static const u8 first[] = { 1, 2, 3, 4 };
static const u8 second[] = { 5, 6, 7, 8 };

static void record_wake(void *cookie)
{
	struct fixture *fixture = cookie;

	atomic_inc(&fixture->wakes);
	if (in_hardirq())
		atomic_inc(&fixture->irq_wakes);
}

static int peer_send(struct fixture *fixture, const u8 *bytes, size_t length)
{
	struct msghdr msg = {
		.msg_name = &fixture->original,
		.msg_namelen = sizeof(fixture->original),
		.msg_flags = MSG_DONTWAIT,
	};
	struct kvec vec = { .iov_base = (void *)bytes, .iov_len = length };
	int count = kernel_sendmsg(fixture->peer, &msg, &vec, 1, length);

	return count == length ? 0 : count < 0 ? count : -EIO;
}

static void send_delayed(struct work_struct *work)
{
	struct fixture *fixture = container_of(to_delayed_work(work),
					       struct fixture, send);

	fixture->result = peer_send(fixture, second, sizeof(second));
}

/* Learn the actual automatically bound helper port, or verify that the
 * same original socket still sends after detaching ordinary callbacks.
 */
static int peer_receive(struct fixture *fixture, bool initial)
{
	struct sockaddr_qrtr source;
	struct msghdr msg = { .msg_name = &source, .msg_namelen = sizeof(source) };
	u8 bytes[sizeof(first)];
	struct kvec vec = { .iov_base = bytes, .iov_len = sizeof(bytes) };
	int count = kernel_recvmsg(fixture->peer, &msg, &vec, 1, sizeof(bytes),
				   MSG_DONTWAIT);

	if (count < 0)
		return count;
	if (count != sizeof(first) || memcmp(bytes, first, sizeof(first)) ||
	    msg.msg_namelen != sizeof(source) || source.sq_family != AF_QIPCRTR ||
	    !source.sq_port)
		return -EIO;
	if (initial)
		fixture->original = source;
	else if (source.sq_node != fixture->original.sq_node ||
		 source.sq_port != fixture->original.sq_port)
		return -EIO;
	return 0;
}

static int original_receive(void *handle, const struct sockaddr_qrtr *peer,
			    const u8 *expected)
{
	u32 node, port;
	u8 bytes[sizeof(first)];
	int count = wireless_redox_qrtr_receive(handle, bytes, sizeof(bytes),
						 &node, &port);

	if (count < 0)
		return count;
	if (count != sizeof(first) || memcmp(bytes, expected, sizeof(first)) ||
	    node != peer->sq_node || port != peer->sq_port)
		return -EIO;
	return 0;
}

static int irq_receive(struct fixture *fixture, void *handle, bool attached)
{
	struct irq_delivery delivery = {
		.endpoint = { .xmit = discard_xmit },
		.packet.header = {
			cpu_to_le32(1), cpu_to_le32(QRTR_TYPE_DATA),
			cpu_to_le32(irq_node), cpu_to_le32(irq_port),
			0, cpu_to_le32(sizeof(irq_data)),
			cpu_to_le32(fixture->original.sq_node),
			cpu_to_le32(fixture->original.sq_port),
		},
		.result = -EINPROGRESS,
	};
	const struct sockaddr_qrtr remote = {
		.sq_family = AF_QIPCRTR, .sq_node = irq_node, .sq_port = irq_port,
	};
	int wakes = atomic_read(&fixture->wakes);
	int irq_wakes = atomic_read(&fixture->irq_wakes);
	unsigned long start;
	int ret;

	memcpy(delivery.packet.data, irq_data, sizeof(irq_data));
	init_completion(&delivery.done);
	ret = qrtr_endpoint_register(&delivery.endpoint, irq_node);
	if (ret)
		return ret;
	hrtimer_setup_on_stack(&delivery.timer, deliver_irq, CLOCK_MONOTONIC,
			       HRTIMER_MODE_REL_HARD);
	start = jiffies;
	hrtimer_start(&delivery.timer, ms_to_ktime(50), HRTIMER_MODE_REL_HARD);
	if (!attached) {
		ret = wireless_redox_qrtr_wait(handle, 5000);
		if (ret || time_after_eq(jiffies, start + msecs_to_jiffies(5000))) {
			ret = ret ?: -ETIMEDOUT;
			goto out;
		}
	}
	if (!wait_for_completion_timeout(&delivery.done, msecs_to_jiffies(5000))) {
		ret = -ETIMEDOUT;
		goto out;
	}
	ret = delivery.result;
	if (ret)
		goto out;
	if (atomic_read(&fixture->wakes) != wakes + attached ||
	    atomic_read(&fixture->irq_wakes) != irq_wakes + attached) {
		ret = -EIO;
		goto out;
	}
	ret = original_receive(handle, &remote, irq_data);
out:
	hrtimer_cancel(&delivery.timer);
	destroy_hrtimer_on_stack(&delivery.timer);
	qrtr_endpoint_unregister(&delivery.endpoint);
	if (!ret)
		pr_info("QRTR RETIREMENT HARDIRQ %s PASS\n",
			attached ? "ATTACHED" : "DETACHED");
	return ret;
}

static int exercise(struct fixture *fixture, void *handle,
		    struct sockaddr_qrtr *peer)
{
	unsigned long started, woke;
	int ret, wakes;

	ret = wireless_redox_qrtr_attach(handle, fixture, record_wake);
	if (ret)
		return ret;
	if (wireless_redox_qrtr_wait(handle, 100) != -EINVAL)
		return -EIO;
	ret = wireless_redox_qrtr_send(handle, peer->sq_node, peer->sq_port,
				       first, sizeof(first));
	if (ret)
		return ret;
	ret = peer_receive(fixture, true);
	if (ret)
		return ret;
	ret = irq_receive(fixture, handle, true);
	if (ret)
		return ret;
	ret = peer_send(fixture, first, sizeof(first));
	if (ret)
		return ret;
	wireless_redox_qrtr_detach(handle);
	wakes = atomic_read(&fixture->wakes);
	if (!wakes)
		return -EIO;
	/* A datagram already queued when the callback was detached must not
	 * be lost and must not require a second notification to wake.
	 */
	started = jiffies;
	ret = wireless_redox_qrtr_wait(handle, 5000);
	if (ret || time_after_eq(jiffies, started + msecs_to_jiffies(5000)))
		return ret ?: -ETIMEDOUT;
	ret = original_receive(handle, peer, first);
	if (ret)
		return ret;
	pr_info("QRTR RETIREMENT QUEUED PASS\n");

	/* The original socket has no ordinary wake callback. A new packet
	 * arriving from the peer must wake the actual socket wait queue.
	 */
	fixture->result = -EINPROGRESS;
	if (!schedule_delayed_work(&fixture->send, msecs_to_jiffies(50)))
		return -EIO;
	started = jiffies;
	ret = wireless_redox_qrtr_wait(handle, 5000);
	woke = jiffies;
	cancel_delayed_work_sync(&fixture->send);
	if (ret || time_after_eq(woke, started + msecs_to_jiffies(5000)))
		return ret ?: -ETIMEDOUT;
	if (fixture->result)
		return fixture->result;
	if (atomic_read(&fixture->wakes) != wakes)
		return -EIO;
	ret = original_receive(handle, peer, second);
	if (ret)
		return ret;
	pr_info("QRTR RETIREMENT WAKE PASS\n");
	ret = irq_receive(fixture, handle, false);
	if (ret)
		return ret;

	/* Empty receive waits to the supplied deadline rather than a fixed
	 * retry tick. The production Rust lane owns the absolute deadline.
	 */
	started = jiffies;
	ret = wireless_redox_qrtr_wait(handle, 100);
	if (ret || time_before(jiffies, started + msecs_to_jiffies(100)))
		return ret ?: -EIO;
	if (original_receive(handle, peer, second) != -EAGAIN)
		return -EIO;
	pr_info("QRTR RETIREMENT DEADLINE PASS\n");
	ret = wireless_redox_qrtr_send(handle, peer->sq_node, peer->sq_port,
				       first, sizeof(first));
	if (ret)
		return ret;
	return peer_receive(fixture, false);
}

int wireless_redox_test_reschedule(void);

static int __init test_init(void)
{
	struct fixture fixture = { .wakes = ATOMIC_INIT(0),
				   .irq_wakes = ATOMIC_INIT(0) };
	struct sockaddr_qrtr peer = { .sq_family = AF_QIPCRTR };
	void *handle = NULL;
	int ret;

	ret = wireless_redox_test_reschedule();
	if (ret)
		return ret;
	ret = wireless_redox_qrtr_create(&handle, &peer.sq_node);
	if (ret)
		return ret;
	INIT_DELAYED_WORK_ONSTACK(&fixture.send, send_delayed);
	ret = sock_create_kern(&init_net, AF_QIPCRTR, SOCK_DGRAM, PF_QIPCRTR,
			       &fixture.peer);
	if (ret)
		goto out;
	ret = kernel_bind(fixture.peer, (struct sockaddr *)&peer, sizeof(peer));
	if (ret)
		goto out;
	ret = kernel_getsockname(fixture.peer, (struct sockaddr *)&peer);
	if (ret != sizeof(peer) || !peer.sq_port) {
		ret = ret < 0 ? ret : -EIO;
		goto out;
	}
	ret = exercise(&fixture, handle, &peer);
out:
	cancel_delayed_work_sync(&fixture.send);
	destroy_delayed_work_on_stack(&fixture.send);
	wireless_redox_qrtr_destroy(handle);
	if (fixture.peer)
		sock_release(fixture.peer);
	if (!ret)
		pr_info("QRTR RETIREMENT ORIGINAL SOCKET PASS\n");
	else
		pr_err("QRTR RETIREMENT FAIL %d\n", ret);
	return ret;
}

static void __exit test_exit(void)
{
	pr_info("QRTR RETIREMENT UNLOAD PASS\n");
}

module_init(test_init);
module_exit(test_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Actual QRTR retirement receive qualification");
