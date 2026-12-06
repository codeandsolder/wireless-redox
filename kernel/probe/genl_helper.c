// SPDX-License-Identifier: GPL-2.0-only
/* Generic kernel ABI glue. All wireless request semantics and owner state
 * reside in Rust. The generated policy graph exists for CTRL_GETPOLICY.
 */
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>
#include <linux/netlink.h>
#include <linux/netdevice.h>
#include <linux/sock_diag.h>
#include <linux/string.h>
#include <net/genetlink.h>
#include <net/net_namespace.h>
#include <net/sock.h>

struct redox_request {
	const u8 *bytes;
	size_t len;
	struct net *net;
	const struct nlmsghdr *nlh;
	struct netlink_ext_ack *extack;
	u64 namespace_cookie, socket_cookie;
	u32 port, seq;
	u16 flags;
	u8 features;
	bool namespace_admin, global_admin;
};

struct redox_callbacks {
	int (*request)(const void *, const struct redox_request *);
	int (*start)(const void *, const struct redox_request *, void **);
	int (*dump)(void *, struct sk_buff *, struct netlink_callback *);
	void (*done)(void *);
	void (*closed)(const void *, u64, u64, u32);
};

int wireless_redox_genl_register(const void *new_owner,
				const struct redox_callbacks *new_callbacks);
void wireless_redox_genl_unregister(void);
struct net *wireless_redox_genl_initial_net(u64 *cookie);
void wireless_redox_genl_net_get(struct net *net);
void wireless_redox_genl_net_put(struct net *net);
bool wireless_redox_genl_netdev_exists(struct net *net, int ifindex);
void wireless_redox_genl_clear(u8 *bytes, size_t len);
void wireless_redox_genl_cookie(const struct redox_request *request, u64 cookie);
void wireless_redox_genl_extack(const struct redox_request *request,
			       const char *message, size_t offset, u32 policy);
void wireless_redox_genl_dump_extack(struct netlink_callback *cb,
				    const char *message, size_t offset, u32 policy);
int wireless_redox_genl_send(struct net *net, u64 cookie, u32 port, u32 seq,
			     int group, const u8 *payload, size_t len);
bool wireless_redox_genl_align64(void);
size_t wireless_redox_genl_dump_position(const struct sk_buff *skb);
size_t wireless_redox_genl_dump_room(const struct sk_buff *skb);
void wireless_redox_genl_dump_interrupt(struct netlink_callback *cb);
int wireless_redox_genl_dump_append(struct sk_buff *skb, struct netlink_callback *cb,
				    const u8 *payload, size_t len);

static DEFINE_MUTEX(redox_registration_lock);
static DECLARE_RWSEM(redox_send_gate);
static struct redox_callbacks callbacks;
static const void *owner;
static bool active, registered_once;
static struct genl_family redox_family;

/* Rust formats the original message once into a bounded NUL-terminated
 * buffer. The kernel macro copies it into the extack's own storage, so
 * neither the request nor a Rust stack pointer can outlive the callback.
 */
static_assert(NETLINK_MAX_FMTMSG_LEN == 80);

static void redox_message(struct netlink_ext_ack *extack, const char *message)
{
	if (message && *message)
		NL_SET_ERR_MSG_FMT(extack, "%s", message);
}

extern int wireless_redox_genl_custom(u8 kind, const u8 *bytes, size_t len,
				      char *message, bool *bad_attr);

static int redox_custom(u8 kind, const struct nlattr *attr,
			struct netlink_ext_ack *extack)
{
	char message[NETLINK_MAX_FMTMSG_LEN] = {};
	bool bad_attr = false;
	int ret = wireless_redox_genl_custom(kind, nla_data(attr), nla_len(attr),
					     message, &bad_attr);

	if (ret) {
		redox_message(extack, message);
		if (bad_attr)
			NL_SET_BAD_ATTR(extack, attr);
	}
	return ret;
}

#define REDOX_CUSTOM(n) \
static int redox_custom_##n(const struct nlattr *attr, struct netlink_ext_ack *extack) \
{ return redox_custom(n, attr, extack); }
REDOX_CUSTOM(0)
REDOX_CUSTOM(1)
REDOX_CUSTOM(2)
REDOX_CUSTOM(3)
REDOX_CUSTOM(4)
REDOX_CUSTOM(5)
REDOX_CUSTOM(6)
REDOX_CUSTOM(7)
REDOX_CUSTOM(8)
#undef REDOX_CUSTOM

static int redox_doit(struct sk_buff *skb, struct genl_info *info);
static int redox_start(struct netlink_callback *cb);
static int redox_dump(struct sk_buff *skb, struct netlink_callback *cb);
static int redox_done(struct netlink_callback *cb);
#include "genl_policy.inc"

/* The table/entry identity comes from the same generated graph the Rust
 * decoder traversed. Never infer the descriptor from an attribute ID
 * alone: a nested policy can reuse that ID with unrelated semantics.
 */
static const struct nla_policy *redox_policy(u32 identity)
{
	u16 table = identity >> 16;
	u16 entry = identity;

	if (!identity)
		return NULL;
	if (WARN_ON_ONCE(!table || table >= ARRAY_SIZE(redox_policy_tables) ||
			 entry >= redox_policy_tables[table].len))
		return NULL;
	return &redox_policy_tables[table].entries[entry];
}

static void redox_extack(const struct nlmsghdr *nlh,
			 struct netlink_ext_ack *extack, const char *message,
			 size_t offset, u32 policy)
{
	if (!extack)
		return;
	redox_message(extack, message);
	if (offset >= NLMSG_HDRLEN + GENL_HDRLEN &&
	    offset <= nlh->nlmsg_len &&
	    nlh->nlmsg_len - offset >= NLA_HDRLEN &&
	    IS_ALIGNED(offset, NLA_ALIGNTO))
		NL_SET_BAD_ATTR_POLICY(extack,
			(const struct nlattr *)((const u8 *)nlh + offset),
			redox_policy(policy));
}

void wireless_redox_genl_extack(const struct redox_request *request,
			       const char *message, size_t offset, u32 policy)
{
	redox_extack(request->nlh, request->extack, message, offset, policy);
}

void wireless_redox_genl_dump_extack(struct netlink_callback *cb,
				    const char *message, size_t offset, u32 policy)
{
	redox_extack(cb->nlh, cb->extack, message, offset, policy);
}

static const struct genl_multicast_group redox_groups[] = {
	{ .name = "config" },
	{ .name = "scan" },
	{ .name = "regulatory" },
	{ .name = "mlme" },
	{ .name = "vendor" },
	{ .name = "nan" },
#ifdef REDOX_GENL_TESTMODE
	{ .name = "testmode" },
#endif
};

static struct genl_family redox_family = {
	.name = "nl80211",
	.version = 1,
	.maxattr = REDOX_GENL_MAXATTR,
	.policy = redox_nl80211_policy,
	.netnsok = true,
	.parallel_ops = true,
	.native_attrs = true,
	.module = THIS_MODULE,
	.ops = redox_genl_ops,
	.n_ops = ARRAY_SIZE(redox_genl_ops),
	.resv_start_op = REDOX_GENL_RESV_START,
	.mcgrps = redox_groups,
	.n_mcgrps = ARRAY_SIZE(redox_groups),
};

static int redox_view(struct redox_request *view, struct sk_buff *skb,
		      const struct genl_info *info)
{
	u32 cookie[2];
	struct sock *source = NETLINK_CB(skb).sk;
	struct net *net = genl_info_net(info);

	if (!source || !info->snd_portid ||
	    info->nlhdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
		return -EINVAL;
	sock_diag_save_cookie(source, cookie);
	*view = (struct redox_request) {
		.bytes = nlmsg_data(info->nlhdr),
		.len = nlmsg_len(info->nlhdr),
		.net = net,
		.nlh = info->nlhdr,
		.extack = info->extack,
		.namespace_cookie = net->net_cookie,
		.socket_cookie = (u64)cookie[1] << 32 | cookie[0],
		.port = info->snd_portid,
		.seq = info->snd_seq,
		.flags = info->nlhdr->nlmsg_flags,
		.namespace_admin = netlink_ns_capable(skb, net->user_ns, CAP_NET_ADMIN),
		.global_admin = netlink_capable(skb, CAP_NET_ADMIN),
	};
#ifdef CONFIG_PM
	view->features |= BIT(0);
#endif
#ifdef REDOX_GENL_CRDA
	view->features |= BIT(1);
#endif
#ifdef REDOX_GENL_TESTMODE
	view->features |= BIT(2);
#endif
	return 0;
}

static int redox_doit(struct sk_buff *skb, struct genl_info *info)
{
	struct redox_request request;
	int ret;

	if (!smp_load_acquire(&active))
		return -ESHUTDOWN;
	ret = redox_view(&request, skb, info);
	return ret ?: callbacks.request(owner, &request);
}

/* genl_dumpit_info owns the original request skb; cb->ctx stores only the
 * Rust-owned independent cursor. No borrowed request escapes start.
 */
struct redox_dump_ctx {
	void *state;
};

static int redox_start(struct netlink_callback *cb)
{
	struct redox_dump_ctx *ctx = (void *)cb->ctx;
	struct redox_request request;
	int ret;

	NL_ASSERT_CTX_FITS(struct redox_dump_ctx);
	if (!smp_load_acquire(&active))
		return -ESHUTDOWN;
	ret = redox_view(&request, cb->skb, genl_info_dump(cb));
	if (ret)
		return ret;
	return callbacks.start(owner, &request, &ctx->state);
}

static int redox_dump(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct redox_dump_ctx *ctx = (void *)cb->ctx;
	int ret;

	if (!smp_load_acquire(&active))
		return -ESHUTDOWN;
	ret = callbacks.dump(ctx->state, skb, cb);
	if (ret <= 0)
		return ret;
	/* Positive means more records. An empty continuation cannot make
	 * progress and must fail rather than emit empty messages forever.
	 */
	return skb->len ? skb->len : -EMSGSIZE;
}

static int redox_done(struct netlink_callback *cb)
{
	struct redox_dump_ctx *ctx = (void *)cb->ctx;

	callbacks.done(ctx->state);
	ctx->state = NULL;
	return 0;
}

static int redox_closed(struct notifier_block *nb, unsigned long event, void *data)
{
	const struct netlink_notify *notice = data;

	if (event == NETLINK_URELEASE && notice->protocol == NETLINK_GENERIC &&
	    notice->socket_cookie && smp_load_acquire(&active))
		callbacks.closed(owner, notice->net->net_cookie,
				 notice->socket_cookie, notice->portid);
	return NOTIFY_DONE;
}

static struct notifier_block redox_notifier = {
	.notifier_call = redox_closed,
};

int wireless_redox_genl_register(const void *new_owner,
				const struct redox_callbacks *new_callbacks)
{
	int ret;

	mutex_lock(&redox_registration_lock);
	/* A controller policy dump or old multipart cursor may still hold a
	 * module reference after unregister. Never recycle static family
	 * metadata, callback table or family ID within this module lifetime.
	 */
	if (registered_once || smp_load_acquire(&active)) {
		ret = -EBUSY;
		goto out;
	}
	owner = new_owner;
	callbacks = *new_callbacks;
	ret = netlink_register_notifier(&redox_notifier);
	if (ret)
		goto out;
	smp_store_release(&active, true);
	ret = genl_register_family(&redox_family);
	if (ret) {
		smp_store_release(&active, false);
		netlink_unregister_notifier(&redox_notifier);
		owner = NULL;
	} else {
		registered_once = true;
	}
out:
	mutex_unlock(&redox_registration_lock);
	return ret;
}

void wireless_redox_genl_unregister(void)
{
	mutex_lock(&redox_registration_lock);
	/* Close publication and join every asynchronous send before removing
	 * the family. Do not hold this gate across genl_unregister_family:
	 * a synchronous request may be waiting to acquire it for its reply.
	 */
	down_write(&redox_send_gate);
	smp_store_release(&active, false);
	up_write(&redox_send_gate);
	WARN_ON(genl_unregister_family(&redox_family));
	netlink_unregister_notifier(&redox_notifier);
	/* Both synchronous entry paths are joined. Old dump states own
	 * everything they need and use only the immutable callback table.
	 */
	owner = NULL;
	mutex_unlock(&redox_registration_lock);
}

struct net *wireless_redox_genl_initial_net(u64 *cookie)
{
	*cookie = init_net.net_cookie;
	return get_net(&init_net);
}

void wireless_redox_genl_net_get(struct net *net)
{
	get_net(net);
}

void wireless_redox_genl_net_put(struct net *net)
{
	put_net(net);
}

bool wireless_redox_genl_netdev_exists(struct net *net, int ifindex)
{
	bool exists;

	rcu_read_lock();
	exists = dev_get_by_index_rcu(net, ifindex) != NULL;
	rcu_read_unlock();
	return exists;
}

void wireless_redox_genl_clear(u8 *bytes, size_t len)
{
	memzero_explicit(bytes, len);
}

void wireless_redox_genl_cookie(const struct redox_request *request, u64 cookie)
{
	nl_set_extack_cookie_u64(request->extack, cookie);
}

static int redox_append(struct sk_buff *skb, u32 port, u32 seq, u16 flags,
			const u8 *payload, size_t len)
{
	struct nlmsghdr *nlh;

	if (len < GENL_HDRLEN || len > INT_MAX - NLMSG_HDRLEN - NLMSG_ALIGNTO)
		return -EINVAL;
	nlh = nlmsg_put(skb, port, seq, redox_family.id, len, flags);
	if (!nlh)
		return -EMSGSIZE;
	memcpy(nlmsg_data(nlh), payload, len);
	return 0;
}

static int redox_send(struct net *net, u64 cookie, u32 port, u32 seq,
		      int group, const u8 *payload, size_t len)
{
	struct sk_buff *skb;
	int ret;

	if (!smp_load_acquire(&active))
		return -ESHUTDOWN;
	if (len < GENL_HDRLEN || len > INT_MAX - NLMSG_HDRLEN - NLMSG_ALIGNTO)
		return -EINVAL;
	if (group >= 0) {
		if (group >= ARRAY_SIZE(redox_groups) || cookie || port || seq)
			return -EINVAL;
	} else if (!net || !port || !cookie) {
		return -EINVAL;
	}
	skb = nlmsg_new(len, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	ret = redox_append(skb, port, seq, 0, payload, len);
	if (ret) {
		kfree_skb(skb);
		return ret;
	}
	/* The explicit all-namespace route does not borrow an arbitrary net.
	 * Allocate before RCU; the multicast primitive uses GFP_ATOMIC. */
	if (!net) {
		rcu_read_lock();
		ret = genlmsg_multicast_allns(&redox_family, skb, 0, group);
		rcu_read_unlock();
		return ret;
	}
	if (group >= 0)
		return genlmsg_multicast_netns(&redox_family, net, skb, 0, group, GFP_KERNEL);
	ret = netlink_unicast_cookie(net->genl_sock, skb, port, cookie);
	return ret < 0 ? ret : 0;
}

int wireless_redox_genl_send(struct net *net, u64 cookie, u32 port, u32 seq,
			     int group, const u8 *payload, size_t len)
{
	int ret;

	down_read(&redox_send_gate);
	ret = redox_send(net, cookie, port, seq, group, payload, len);
	up_read(&redox_send_gate);
	return ret;
}

bool wireless_redox_genl_align64(void)
{
	return !IS_ENABLED(CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS);
}

size_t wireless_redox_genl_dump_position(const struct sk_buff *skb)
{
	return skb->len;
}

size_t wireless_redox_genl_dump_room(const struct sk_buff *skb)
{
	return skb_tailroom(skb);
}

void wireless_redox_genl_dump_interrupt(struct netlink_callback *cb)
{
	cb->answer_flags |= NLM_F_DUMP_INTR;
}

int wireless_redox_genl_dump_append(struct sk_buff *skb, struct netlink_callback *cb,
				    const u8 *payload, size_t len)
{
	const struct genl_info *info = genl_info_dump(cb);

	return redox_append(skb, info->snd_portid, info->snd_seq,
			    NLM_F_MULTI | cb->answer_flags, payload, len);
}
