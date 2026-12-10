// SPDX-License-Identifier: GPL-2.0-only
#include <linux/jiffies.h>
#include <linux/net.h>
#include <linux/qrtr.h>
#include <linux/slab.h>
#include <net/net_namespace.h>
#include <net/sock.h>

struct wireless_redox_qrtr {
	struct socket *sock;
	void *cookie;
	void (*wake)(void *);
	void (*old_ready)(struct sock *);
	void (*old_error)(struct sock *);
	bool attached;
};

int wireless_redox_qrtr_create(void **handle, u32 *node);
int wireless_redox_qrtr_attach(void *handle, void *cookie, void (*wake)(void *));
int wireless_redox_qrtr_send(void *handle, u32 node, u32 port,
			    const u8 *bytes, size_t len);
int wireless_redox_qrtr_receive(void *handle, u8 *bytes, size_t capacity,
			       u32 *node, u32 *port);
int wireless_redox_qrtr_wait(void *handle, u32 timeout_ms);
void wireless_redox_qrtr_detach(void *handle);
void wireless_redox_qrtr_destroy(void *handle);

static void wireless_redox_qrtr_wake(struct sock *sk)
{
	struct wireless_redox_qrtr *owner;

	/* The callback must only enqueue the Rust process worker. Detach
	 * takes the write side, joining every callback that saw this owner.
	 */
	read_lock_bh(&sk->sk_callback_lock);
	owner = rcu_dereference_sk_user_data(sk);
	if (owner)
		owner->wake(owner->cookie);
	read_unlock_bh(&sk->sk_callback_lock);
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
	sk->sk_data_ready = wireless_redox_qrtr_wake;
	sk->sk_error_report = wireless_redox_qrtr_wake;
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

	if (owner->attached || !timeout_ms)
		return -EINVAL;
	wait_event_timeout(*sk_sleep(sk),
			   !skb_queue_empty_lockless(&sk->sk_receive_queue) ||
			   READ_ONCE(sk->sk_err) ||
			   (READ_ONCE(sk->sk_shutdown) & RCV_SHUTDOWN),
			   msecs_to_jiffies(timeout_ms));
	return 0;
}

void wireless_redox_qrtr_detach(void *handle)
{
	struct wireless_redox_qrtr *owner = handle;
	struct sock *sk = owner->sock->sk;

	write_lock_bh(&sk->sk_callback_lock);
	if (owner->attached) {
		rcu_assign_sk_user_data(sk, NULL);
		sk->sk_data_ready = owner->old_ready;
		sk->sk_error_report = owner->old_error;
		owner->attached = false;
	}
	write_unlock_bh(&sk->sk_callback_lock);
}

void wireless_redox_qrtr_destroy(void *handle)
{
	struct wireless_redox_qrtr *owner = handle;

	wireless_redox_qrtr_detach(owner);
	sock_release(owner->sock);
	kfree(owner);
}
