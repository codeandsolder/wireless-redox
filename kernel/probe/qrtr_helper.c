// SPDX-License-Identifier: GPL-2.0-only
#include <linux/jiffies.h>
#include <linux/net.h>
#include <linux/qrtr.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "qrtr_helper.h"

struct wireless_redox_qrtr {
	struct socket *sock;
	void *cookie;
	void (*wake)(void *);
	void (*old_ready)(struct sock *);
	void (*old_error)(struct sock *);
	bool attached;
};


static void wireless_redox_qrtr_wake(struct sock *sk)
{
	struct wireless_redox_qrtr *owner;

	/* GLINK can deliver QRTR datagrams directly in hard IRQ context.
	 * Do not acquire the socket callback rwlock or change BH state.
	 * The process owner retains the cookie until an RCU grace period
	 * after unpublishing it. A stale callback after detach must still
	 * wake the original retirement socket's interruptible waiter.
	 */
	rcu_read_lock();
	owner = rcu_dereference_sk_user_data(sk);
	if (owner) {
		owner->wake(owner->cookie);
	} else {
		struct socket_wq *wq = rcu_dereference(sk->sk_wq);

		if (wq)
			wake_up_interruptible_all(&wq->wait);
	}
	rcu_read_unlock();
}

int wireless_redox_qrtr_create(void **handle, u32 *node)
{
	struct wireless_redox_qrtr *owner;
	struct sockaddr_qrtr address;
	int ret;

	owner = kzalloc(sizeof(*owner), GFP_KERNEL);
	if (!owner)
		return -ENOMEM;
	ret = sock_create_kern(&init_net, AF_QIPCRTR, SOCK_DGRAM,
			       PF_QIPCRTR, &owner->sock);
	if (ret < 0)
		goto free_owner;
	ret = kernel_getsockname(owner->sock, (struct sockaddr *)&address);
	if (ret < 0)
		goto release_sock;
	if (ret != sizeof(address) || address.sq_family != AF_QIPCRTR) {
		ret = -EIO;
		goto release_sock;
	}
	/* The name service can change the local node at startup. Never
	 * bind a discovery incarnation to the broadcast placeholder.
	 */
	if (address.sq_node == QRTR_NODE_BCAST) {
		ret = -EAGAIN;
		goto release_sock;
	}
	*node = address.sq_node;
	*handle = owner;
	return 0;

release_sock:
	sock_release(owner->sock);
free_owner:
	kfree(owner);
	return ret;
}

int wireless_redox_qrtr_attach(void *handle, void *cookie, void (*wake)(void *))
{
	struct wireless_redox_qrtr *owner = handle;
	struct sock *sk = owner->sock->sk;

	write_lock_bh(&sk->sk_callback_lock);
	if (owner->attached || rcu_access_pointer(sk->sk_user_data)) {
		write_unlock_bh(&sk->sk_callback_lock);
		return -EBUSY;
	}
	owner->cookie = cookie;
	owner->wake = wake;
	owner->old_ready = sk->sk_data_ready;
	owner->old_error = sk->sk_error_report;
	rcu_assign_sk_user_data(sk, owner);
	WRITE_ONCE(sk->sk_data_ready, wireless_redox_qrtr_wake);
	WRITE_ONCE(sk->sk_error_report, wireless_redox_qrtr_wake);
	owner->attached = true;
	write_unlock_bh(&sk->sk_callback_lock);
	return 0;
}

int wireless_redox_qrtr_send(void *handle, u32 node, u32 port,
			    const u8 *bytes, size_t len)
{
	struct wireless_redox_qrtr *owner = handle;
	struct sockaddr_qrtr address = {
		.sq_family = AF_QIPCRTR, .sq_node = node, .sq_port = port,
	};
	struct msghdr msg = {
		.msg_name = &address, .msg_namelen = sizeof(address),
		.msg_flags = MSG_DONTWAIT,
	};
	struct kvec vec = { .iov_base = (void *)bytes, .iov_len = len };
	int ret;

	ret = kernel_sendmsg(owner->sock, &msg, &vec, 1, len);
	if (ret < 0)
		return ret;
	return ret == len ? 0 : -EIO;
}

int wireless_redox_qrtr_receive(void *handle, u8 *bytes, size_t capacity,
			       u32 *node, u32 *port)
{
	struct wireless_redox_qrtr *owner = handle;
	struct sockaddr_qrtr address;
	struct msghdr msg = {
		.msg_name = &address, .msg_namelen = sizeof(address),
	};
	struct kvec vec = { .iov_base = bytes, .iov_len = capacity };
	int ret;

	ret = kernel_recvmsg(owner->sock, &msg, &vec, 1, capacity, MSG_DONTWAIT);
	if (ret < 0)
		return ret;
	if (msg.msg_flags & MSG_TRUNC)
		return -EMSGSIZE;
	if (msg.msg_namelen != sizeof(address) || address.sq_family != AF_QIPCRTR)
		return -EIO;
	*node = address.sq_node;
	*port = address.sq_port;
	return ret;
}

/* The ordinary wake callback has been joined and the socket's original
 * callbacks restored. Wait on the actual socket receive/error queue.
 * The exclusive Rust owner retains the socket and checks its original
 * absolute command deadline again after waking.
 */
int wireless_redox_qrtr_wait(void *handle, u32 timeout_ms)
{
	struct wireless_redox_qrtr *owner = handle;
	struct sock *sk = owner->sock->sk;
	long result;

	if (owner->attached || !timeout_ms)
		return -EINVAL;
	/* sock_def_readable/error_report wake TASK_INTERRUPTIBLE waiters. */
	result = wait_event_interruptible_timeout(
		*sk_sleep(sk),
		!skb_queue_empty_lockless(&sk->sk_receive_queue) ||
		READ_ONCE(sk->sk_err) ||
		(READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN),
		msecs_to_jiffies(timeout_ms));
	return result < 0 ? (int)result : 0;
}

void wireless_redox_qrtr_detach(void *handle)
{
	struct wireless_redox_qrtr *owner = handle;
	struct sock *sk = owner->sock->sk;
	bool detached = false;

	write_lock_bh(&sk->sk_callback_lock);
	if (owner->attached) {
		rcu_assign_sk_user_data(sk, NULL);
		WRITE_ONCE(sk->sk_data_ready, owner->old_ready);
		WRITE_ONCE(sk->sk_error_report, owner->old_error);
		owner->attached = false;
		detached = true;
	}
	write_unlock_bh(&sk->sk_callback_lock);
	/* Never wait with the socket callback lock held. The serialized
	 * process owner cannot release or replace its cookie until here.
	 */
	if (detached)
		synchronize_rcu();
}

void wireless_redox_qrtr_destroy(void *handle)
{
	struct wireless_redox_qrtr *owner = handle;

	wireless_redox_qrtr_detach(owner);
	sock_release(owner->sock);
	kfree(owner);
}
