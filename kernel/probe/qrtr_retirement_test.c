// SPDX-License-Identifier: GPL-2.0-only
/* Exercise the actual QRTR helper against Linux local QRTR transport.
 * No firmware, RF hardware, fake socket or physical DMA witness.
 */
#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/qrtr.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "qrtr_helper.h"

struct fixture {
	struct socket *peer;
	struct sockaddr_qrtr original;
	struct delayed_work send;
	atomic_t wakes;
	int result;
};

static const u8 first[] = { 1, 2, 3, 4 };
static const u8 second[] = { 5, 6, 7, 8 };

static void record_wake(void *cookie)
{
	struct fixture *fixture = cookie;

	atomic_inc(&fixture->wakes);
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
	struct fixture fixture = { .wakes = ATOMIC_INIT(0) };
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
