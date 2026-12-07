// SPDX-License-Identifier: GPL-2.0-only
/* Run only inside the disposable native-family qualification guest.
 * No host module load, hardware access, or legacy cfg80211 dependency.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT 96U
#define REF_MAXATTR 382U
#define REF_NEW_COMMAND 153U
#define REUSE_PORT 0x52445831U
#define RX_SIZE 8192U

static bool guest_init;
static uint32_t sequence;
static unsigned checks;

static void finish(int code)
{
	if (guest_init && getpid() == 1) {
		printf("GENL PROBE %s (%u checks)\n", code ? "FAIL" : "PASS", checks);
		fflush(NULL);
		sync();
		/* QEMU uses -no-reboot, including guests without ACPI poweroff. */
		reboot(RB_AUTOBOOT);
		for (;;)
			pause();
	}
	exit(code);
}

static void failure(const char *expr, unsigned line)
{
	fprintf(stderr, "line %u: %s (errno=%d: %s)\n", line, expr, errno, strerror(errno));
	finish(1);
}

#define CHECK(expr) do { if (!(expr)) failure(#expr, __LINE__); ++checks; } while (0)

struct message {
	struct nlmsghdr nlh;
	struct genlmsghdr genl;
	unsigned char attrs[256];
};

struct packet {
	_Alignas(struct nlmsghdr) unsigned char data[RX_SIZE];
	size_t length;
};

struct family {
	uint16_t id;
	uint32_t config, regulatory;
};

static struct message make_message(uint16_t family, uint8_t command, uint16_t flags)
{
	struct message m = {
		.nlh = {
			.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN,
			.nlmsg_type = family,
			.nlmsg_flags = NLM_F_REQUEST | flags,
			.nlmsg_seq = ++sequence,
			/* Deliberately false. The kernel must use NETLINK_CB portid. */
			.nlmsg_pid = 0xdeadbeefU,
		},
		.genl = { .cmd = command, .version = 1 },
	};
	return m;
}

static void put(struct message *m, uint16_t kind, const void *value, size_t length)
{
	size_t extent = NLA_ALIGN(NLA_HDRLEN + length);
	CHECK(m->nlh.nlmsg_len + extent <= sizeof(*m));
	struct nlattr *a = (void *)((unsigned char *)m + m->nlh.nlmsg_len);
	memset(a, 0, extent);
	a->nla_type = kind;
	a->nla_len = NLA_HDRLEN + length;
	if (length)
		memcpy((unsigned char *)a + NLA_HDRLEN, value, length);
	m->nlh.nlmsg_len += extent;
}

static void put32(struct message *m, uint16_t kind, uint32_t value)
{
	put(m, kind, &value, sizeof(value));
}

static size_t attr_len(const struct nlattr *a)
{
	CHECK(a && a->nla_len >= NLA_HDRLEN);
	return a->nla_len - NLA_HDRLEN;
}

static const void *attr_data(const struct nlattr *a)
{
	return (const unsigned char *)a + NLA_HDRLEN;
}

static const struct nlattr *next_attr(const void **data, size_t *length)
{
	const struct nlattr *a = *data;
	if (*length < NLA_HDRLEN)
		return NULL;
	CHECK(a->nla_len >= NLA_HDRLEN && a->nla_len <= *length);
	size_t aligned = NLA_ALIGN(a->nla_len);
	CHECK(aligned <= *length);
	*data = (const unsigned char *)*data + aligned;
	*length -= aligned;
	return a;
}

static const struct nlattr *find(const void *data, size_t length, uint16_t kind)
{
	const struct nlattr *a;
	while ((a = next_attr(&data, &length)))
		if ((a->nla_type & NLA_TYPE_MASK) == kind)
			return a;
	CHECK(length == 0);
	return NULL;
}

static const struct nlattr *nested(const struct nlattr *a, uint16_t kind)
{
	CHECK(a);
	return find(attr_data(a), attr_len(a), kind);
}

static const struct nlattr *attr(const struct nlmsghdr *h, uint16_t kind)
{
	CHECK(h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN);
	return find((const unsigned char *)h + NLMSG_HDRLEN + GENL_HDRLEN,
		    h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN, kind);
}

static uint16_t read16(const struct nlattr *a)
{
	uint16_t v;
	CHECK(a && attr_len(a) == sizeof(v));
	memcpy(&v, attr_data(a), sizeof(v));
	return v;
}

static uint32_t read32(const struct nlattr *a)
{
	uint32_t v;
	CHECK(a && attr_len(a) == sizeof(v));
	memcpy(&v, attr_data(a), sizeof(v));
	return v;
}

static uint64_t read64(const struct nlattr *a)
{
	uint64_t v;
	CHECK(a && attr_len(a) == sizeof(v));
	memcpy(&v, attr_data(a), sizeof(v));
	return v;
}

static void string_is(const struct nlattr *a, const char *expected)
{
	size_t len = strlen(expected) + 1;
	CHECK(a && attr_len(a) == len && !memcmp(attr_data(a), expected, len));
}

static uint8_t command(const struct nlmsghdr *h)
{
	CHECK(h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN);
	return ((const struct genlmsghdr *)NLMSG_DATA(h))->cmd;
}

static int open_netlink(uint32_t port)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	CHECK(fd >= 0);
	struct sockaddr_nl address = { .nl_family = AF_NETLINK, .nl_pid = port };
	struct timeval timeout = { .tv_sec = 3 };
	int one = 1;
	CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
	CHECK(!setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one)));
	CHECK(!setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one)));
	CHECK(!bind(fd, (struct sockaddr *)&address, sizeof(address)));
	return fd;
}

static void send_message(int fd, const struct message *m)
{
	struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
	CHECK(sendto(fd, m, m->nlh.nlmsg_len, 0,
		     (struct sockaddr *)&kernel, sizeof(kernel)) == (ssize_t)m->nlh.nlmsg_len);
}

static void receive(int fd, struct packet *p)
{
	struct sockaddr_nl from = {0};
	struct iovec iov = { .iov_base = p->data, .iov_len = sizeof(p->data) };
	struct msghdr m = {
		.msg_name = &from, .msg_namelen = sizeof(from),
		.msg_iov = &iov, .msg_iovlen = 1,
	};
	ssize_t n = recvmsg(fd, &m, 0);
	CHECK(n >= NLMSG_HDRLEN && !(m.msg_flags & MSG_TRUNC));
	CHECK(from.nl_family == AF_NETLINK && from.nl_pid == 0);
	p->length = n;
}

static const struct nlmsghdr *next_message(const void **data, size_t *len)
{
	const struct nlmsghdr *h = *data;
	if (!*len)
		return NULL;
	CHECK(*len >= NLMSG_HDRLEN && h->nlmsg_len >= NLMSG_HDRLEN);
	size_t aligned = NLMSG_ALIGN(h->nlmsg_len);
	CHECK(aligned <= *len);
	*data = (const unsigned char *)*data + aligned;
	*len -= aligned;
	return h;
}

static const struct nlmsghdr *single(int fd, struct packet *p, uint32_t seq)
{
	receive(fd, p);
	const void *data = p->data;
	size_t len = p->length;
	const struct nlmsghdr *h = next_message(&data, &len);
	CHECK(h && !len && h->nlmsg_seq == seq);
	return h;
}

static void expect_error(int fd, struct message *m, int error, int offset)
{
	struct packet p;
	send_message(fd, m);
	const struct nlmsghdr *h = single(fd, &p, m->nlh.nlmsg_seq);
	CHECK(h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr)));
	const struct nlmsgerr *e = NLMSG_DATA(h);
	CHECK(e->error == -error);
	if (offset >= 0) {
		CHECK(h->nlmsg_flags & NLM_F_ACK_TLVS);
		size_t start = NLMSG_ALIGN(sizeof(*e));
		if (!(h->nlmsg_flags & NLM_F_CAPPED))
			start += NLMSG_ALIGN(e->msg.nlmsg_len - NLMSG_HDRLEN);
		CHECK(h->nlmsg_len >= NLMSG_HDRLEN + start);
		const void *data = (const unsigned char *)e + start;
		size_t len = h->nlmsg_len - NLMSG_HDRLEN - start;
		CHECK(read32(find(data, len, NLMSGERR_ATTR_OFFS)) == (uint32_t)offset);
		CHECK(find(data, len, NLMSGERR_ATTR_MSG));
	}
}

/* All these requests reach the family validator before the unsupported
 * operation handler. Assert actual ACK TLVs, including their absence.
 */
static void expect_exact_ack(int fd, struct message *m, int error, int offset,
                             const char *message, uint32_t policy_type,
                             uint64_t max_value)
{
	struct packet p;
	send_message(fd, m);
	const struct nlmsghdr *h = single(fd, &p, m->nlh.nlmsg_seq);
	CHECK(h->nlmsg_type == NLMSG_ERROR &&
	      h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr)));
	const struct nlmsgerr *e = NLMSG_DATA(h);
	CHECK(e->error == -error);
	size_t start = NLMSG_ALIGN(sizeof(*e));
	if (!(h->nlmsg_flags & NLM_F_CAPPED))
		start += NLMSG_ALIGN(e->msg.nlmsg_len - NLMSG_HDRLEN);
	CHECK(h->nlmsg_len >= NLMSG_HDRLEN + start);
	const void *data = (const unsigned char *)e + start;
	size_t len = h->nlmsg_len - NLMSG_HDRLEN - start;
	const struct nlattr *msg = find(data, len, NLMSGERR_ATTR_MSG);
	const struct nlattr *off = find(data, len, NLMSGERR_ATTR_OFFS);
	const struct nlattr *pol = find(data, len, NLMSGERR_ATTR_POLICY);
	if (message)
		string_is(msg, message);
	else
		CHECK(!msg);
	if (offset >= 0)
		CHECK(read32(off) == (uint32_t)offset);
	else
		CHECK(!off);
	if (policy_type) {
		CHECK(read32(nested(pol, NL_POLICY_TYPE_ATTR_TYPE)) == policy_type);
		if (policy_type == NL_ATTR_TYPE_U32 || policy_type == NL_ATTR_TYPE_U8) {
			CHECK(read64(nested(pol, NL_POLICY_TYPE_ATTR_MIN_VALUE_U)) == 0);
			CHECK(read64(nested(pol, NL_POLICY_TYPE_ATTR_MAX_VALUE_U)) == max_value);
		}
	} else {
		CHECK(!pol);
	}
}

static void exact_acks(int fd, struct family f)
{
	struct message m = make_message(f.id, REF_NEW_COMMAND, 0);
	const unsigned char short_value = 1;
	put(&m, NL80211_ATTR_WIPHY, &short_value, 1);
	expect_exact_ack(fd, &m, EINVAL, 20, "invalid attribute length",
			 NL_ATTR_TYPE_U32, UINT32_MAX);
	m = make_message(f.id, REF_NEW_COMMAND, 0);
	put32(&m, NL80211_ATTR_WIPHY | NLA_F_NESTED, 1);
	expect_exact_ack(fd, &m, EINVAL, 20, "NLA_F_NESTED not expected",
			 NL_ATTR_TYPE_U32, UINT32_MAX);
	m = make_message(f.id, REF_NEW_COMMAND, 0);
	put32(&m, REF_MAXATTR + 1, 1);
	expect_exact_ack(fd, &m, EINVAL, 20, "Unknown attribute type", 0, 0);
	m = make_message(f.id, REF_NEW_COMMAND, 0);
	struct message child = make_message(f.id, REF_NEW_COMMAND, 0);
	const unsigned char bad_link = 255;
	put(&child, NL80211_ATTR_MLO_LINK_ID, &bad_link, 1);
	struct message entry = make_message(f.id, REF_NEW_COMMAND, 0);
	put(&entry, 1, child.attrs, child.nlh.nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN);
	put(&m, NL80211_ATTR_MLO_LINKS | NLA_F_NESTED, entry.attrs,
	    entry.nlh.nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN);
	expect_exact_ack(fd, &m, ERANGE, 28, "integer out of range", NL_ATTR_TYPE_U8, 14);
	m = make_message(f.id, REF_NEW_COMMAND, 0);
	const unsigned char bad_ie[] = {1, 2, 3};
	put(&m, NL80211_ATTR_IE, bad_ie, sizeof(bad_ie));
	expect_exact_ack(fd, &m, EINVAL, 20, "malformed information elements", 0, 0);
	m = make_message(f.id, REF_NEW_COMMAND, 0);
	const unsigned char bad_ulw[] = {0x17, 16, 0};
	put(&m, NL80211_ATTR_NAN_ULW, bad_ulw, sizeof(bad_ulw));
	expect_exact_ack(fd, &m, EINVAL, -1,
			 "ULW: Length field (16) exceeds remaining data (0)", 0, 0);
	m = make_message(f.id, REF_NEW_COMMAND, 0);
	const unsigned char bad_he[20] = {};
	put(&m, NL80211_ATTR_HE_CAPABILITY, bad_he, sizeof(bad_he));
	expect_exact_ack(fd, &m, EINVAL, -1, NULL, 0, 0);
	printf("exact extended ACK messages, policy descriptors and offsets verified\n");
}

static uint32_t op_flags(const struct nlattr *ops, uint32_t id)
{
	const void *data = attr_data(ops);
	size_t len = attr_len(ops);
	const struct nlattr *a;
	while ((a = next_attr(&data, &len)))
		if (read32(nested(a, CTRL_ATTR_OP_ID)) == id)
			return read32(nested(a, CTRL_ATTR_OP_FLAGS));
	return 0;
}

static struct family lookup(int fd)
{
	struct message m = make_message(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 0);
	put(&m, CTRL_ATTR_FAMILY_NAME, "nl80211", sizeof("nl80211"));
	send_message(fd, &m);
	struct packet p;
	const struct nlmsghdr *h = single(fd, &p, m.nlh.nlmsg_seq);
	CHECK(h->nlmsg_type == GENL_ID_CTRL && command(h) == CTRL_CMD_NEWFAMILY);
	string_is(attr(h, CTRL_ATTR_FAMILY_NAME), "nl80211");
	CHECK(read32(attr(h, CTRL_ATTR_VERSION)) == 1);
	CHECK(read32(attr(h, CTRL_ATTR_HDRSIZE)) == 0);
	CHECK(read32(attr(h, CTRL_ATTR_MAXATTR)) == REF_MAXATTR);
	struct family f = { .id = read16(attr(h, CTRL_ATTR_FAMILY_ID)) };
	CHECK(f.id > GENL_ID_CTRL);
	const struct nlattr *ops = attr(h, CTRL_ATTR_OPS);
	CHECK(ops);
	CHECK((op_flags(ops, NL80211_CMD_GET_WIPHY) &
	       (GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP | GENL_CMD_CAP_HASPOL)) ==
	      (GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP | GENL_CMD_CAP_HASPOL));
	CHECK((op_flags(ops, NL80211_CMD_GET_PROTOCOL_FEATURES) &
	       (GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP | GENL_CMD_CAP_HASPOL)) ==
	      (GENL_CMD_CAP_DO | GENL_CMD_CAP_HASPOL));
	CHECK(op_flags(ops, REF_NEW_COMMAND) & GENL_UNS_ADMIN_PERM);
	CHECK(op_flags(ops, NL80211_CMD_REQ_SET_REG) & GENL_ADMIN_PERM);
	const struct nlattr *groups = attr(h, CTRL_ATTR_MCAST_GROUPS);
	CHECK(groups);
	static const char *const names[] = { "config", "scan", "regulatory", "mlme", "vendor", "nan" };
	uint32_t ids[6];
	for (unsigned i = 0; i < 6; ++i) {
		const struct nlattr *group = nested(groups, i + 1);
		string_is(nested(group, CTRL_ATTR_MCAST_GRP_NAME), names[i]);
		ids[i] = read32(nested(group, CTRL_ATTR_MCAST_GRP_ID));
		CHECK(ids[i]);
		for (unsigned j = 0; j < i; ++j)
			CHECK(ids[i] != ids[j]);
	}
	f.config = ids[0];
	f.regulatory = ids[2];
	return f;
}

static void done_message(const struct nlmsghdr *h)
{
	int code;
	CHECK(h->nlmsg_len >= NLMSG_LENGTH(sizeof(code)));
	memcpy(&code, NLMSG_DATA(h), sizeof(code));
	CHECK(code == 0 && !(h->nlmsg_flags & NLM_F_DUMP_INTR));
}

static void policy_dump(int fd, struct family f)
{
	struct message m = make_message(GENL_ID_CTRL, CTRL_CMD_GETPOLICY, NLM_F_DUMP);
	put(&m, CTRL_ATTR_FAMILY_ID, &f.id, sizeof(f.id));
	put32(&m, CTRL_ATTR_OP, NL80211_CMD_GET_WIPHY);
	send_message(fd, &m);
	uint32_t root = UINT32_MAX;
	bool wiphy = false, ifname = false, complete = false;
	unsigned rules = 0, nested_tables = 0;
	while (!complete) {
		struct packet p;
		receive(fd, &p);
		const void *data = p.data;
		size_t len = p.length;
		const struct nlmsghdr *h;
		while ((h = next_message(&data, &len))) {
			CHECK(h->nlmsg_seq == m.nlh.nlmsg_seq);
			if (h->nlmsg_type == NLMSG_DONE) {
				done_message(h);
				complete = true;
				continue;
			}
			CHECK(h->nlmsg_type == GENL_ID_CTRL && command(h) == CTRL_CMD_GETPOLICY);
			const struct nlattr *mapping = attr(h, CTRL_ATTR_OP_POLICY);
			if (mapping) {
				const struct nlattr *op = nested(mapping, NL80211_CMD_GET_WIPHY);
				root = read32(nested(op, CTRL_ATTR_POLICY_DO));
				CHECK(!nested(op, CTRL_ATTR_POLICY_DUMP));
				continue;
			}
			const struct nlattr *policy = attr(h, CTRL_ATTR_POLICY);
			CHECK(policy && root != UINT32_MAX);
			const void *table_data = attr_data(policy);
			size_t table_len = attr_len(policy);
			const struct nlattr *table;
			while ((table = next_attr(&table_data, &table_len))) {
				unsigned index = table->nla_type & NLA_TYPE_MASK;
				if (index != root)
					++nested_tables;
				const void *rule_data = attr_data(table);
				size_t rule_len = attr_len(table);
				const struct nlattr *rule;
				while ((rule = next_attr(&rule_data, &rule_len))) {
					++rules;
					unsigned kind = rule->nla_type & NLA_TYPE_MASK;
					if (index != root)
						continue;
					if (kind == NL80211_ATTR_WIPHY) {
						CHECK(read32(nested(rule, NL_POLICY_TYPE_ATTR_TYPE)) == NL_ATTR_TYPE_U32);
						CHECK(read64(nested(rule, NL_POLICY_TYPE_ATTR_MIN_VALUE_U)) == 0);
						CHECK(read64(nested(rule, NL_POLICY_TYPE_ATTR_MAX_VALUE_U)) == UINT32_MAX);
						wiphy = true;
					} else if (kind == NL80211_ATTR_IFNAME) {
						CHECK(read32(nested(rule, NL_POLICY_TYPE_ATTR_TYPE)) == NL_ATTR_TYPE_NUL_STRING);
						CHECK(read32(nested(rule, NL_POLICY_TYPE_ATTR_MAX_LENGTH)) == 15);
						ifname = true;
					}
				}
			}
		}
	}
	CHECK(root != UINT32_MAX && wiphy && ifname && rules > 300 && nested_tables > 20);
	printf("policy graph: %u rules, %u nested records\n", rules, nested_tables);
}

static void protocol(int fd, struct family f, uint32_t port)
{
	struct message m = make_message(f.id, NL80211_CMD_GET_PROTOCOL_FEATURES, 0);
	send_message(fd, &m);
	struct packet p;
	const struct nlmsghdr *h = single(fd, &p, m.nlh.nlmsg_seq);
	CHECK(h->nlmsg_type == f.id && command(h) == NL80211_CMD_GET_PROTOCOL_FEATURES);
	CHECK(read32(attr(h, NL80211_ATTR_PROTOCOL_FEATURES)) == 1);
	if (port)
		CHECK(h->nlmsg_pid == port);
}

static void no_message(int fd)
{
	unsigned char bytes[16];
	CHECK(recv(fd, bytes, sizeof(bytes), MSG_DONTWAIT) < 0 && errno == EAGAIN);
}

static void event(int fd, struct family f)
{
	struct packet p;
	const struct nlmsghdr *h = single(fd, &p, 0);
	CHECK(h->nlmsg_type == f.id && h->nlmsg_pid == 0 && command(h) == NL80211_CMD_NEW_WIPHY);
	CHECK(read32(attr(h, NL80211_ATTR_WIPHY)) == 0);
}

static void regulatory_event(int fd, struct family f)
{
	struct packet p;
	const struct nlmsghdr *h = single(fd, &p, 0);
	CHECK(h->nlmsg_type == f.id && h->nlmsg_pid == 0 &&
	      command(h) == NL80211_CMD_REG_CHANGE);
	const unsigned char core = NL80211_REGDOM_SET_BY_CORE;
	const unsigned char world = NL80211_REGDOM_TYPE_WORLD;
	const struct nlattr *initiator = attr(h, NL80211_ATTR_REG_INITIATOR);
	CHECK(initiator && attr_len(initiator) == 1 && !memcmp(attr_data(initiator), &core, 1));
	const struct nlattr *type = attr(h, NL80211_ATTR_REG_TYPE);
	CHECK(type && attr_len(type) == 1 && !memcmp(attr_data(type), &world, 1));
	CHECK(!attr(h, NL80211_ATTR_REG_ALPHA2) && !attr(h, NL80211_ATTR_DFS_REGION));
}

static void dump_wiphy_request(int fd, struct family f, struct message *m,
                               unsigned first, unsigned expected, bool split)
{
	send_message(fd, m);
	unsigned count = 0, packets = 0;
	bool complete = false;
	while (!complete) {
		struct packet p;
		receive(fd, &p);
		++packets;
		const void *data = p.data;
		size_t len = p.length;
		const struct nlmsghdr *h;
		while ((h = next_message(&data, &len))) {
			CHECK(h->nlmsg_seq == m->nlh.nlmsg_seq && h->nlmsg_flags & NLM_F_MULTI);
			if (h->nlmsg_type == NLMSG_DONE) {
				done_message(h);
				complete = true;
				continue;
			}
			CHECK(h->nlmsg_type == f.id && command(h) == NL80211_CMD_NEW_WIPHY);
			unsigned id = first + (split ? count / 2 : count);
			CHECK(read32(attr(h, NL80211_ATTR_WIPHY)) == id);
			CHECK(read32(attr(h, NL80211_ATTR_GENERATION)) == 1);
			char name[32];
			CHECK(snprintf(name, sizeof(name), "redox-fixture-%03u", id) > 0);
			string_is(attr(h, NL80211_ATTR_WIPHY_NAME), name);
			++count;
		}
	}
	CHECK(count == expected * (split ? 2 : 1));
	if (expected == COUNT)
		CHECK(packets > 1);
	printf("dump: %u records in %u datagrams\n", count, packets);
}


static void dump_wiphy(int fd, struct family f, unsigned expected, bool split)
{
	struct message m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	if (split)
		put(&m, NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0);
	dump_wiphy_request(fd, f, &m, 0, expected, split);
}

static void discovery_dump_selectors(int fd, struct family f)
{
	/* A WDEV's high bits override WIPHY regardless of low-bit lifetime. */
	struct message m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	uint64_t wdev = (UINT64_C(7) << 32) | UINT32_MAX;
	put32(&m, NL80211_ATTR_WIPHY, 4);
	put(&m, NL80211_ATTR_WDEV, &wdev, sizeof(wdev));
	put(&m, NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0);
	/* Loopback is an actual non-wireless netdev in this namespace. */
	put32(&m, NL80211_ATTR_IFINDEX, 1);
	dump_wiphy_request(fd, f, &m, 7, 1, true);

	m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_WIPHY, UINT32_MAX);
	dump_wiphy_request(fd, f, &m, 0, 0, false);

	m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_IFINDEX, 1);
	dump_wiphy_request(fd, f, &m, 0, COUNT, false);

	m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_IFINDEX, 0);
	expect_error(fd, &m, ENODEV, -1);

	m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_IFINDEX, 99999);
	expect_error(fd, &m, ENODEV, -1);

	m = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_WIPHY, 7);
	put32(&m, NL80211_ATTR_IFINDEX, 99999);
	put(&m, NL80211_ATTR_SPLIT_WIPHY_DUMP, NULL, 0);
	const unsigned char short_value = 1;
	put(&m, NL80211_ATTR_WIPHY_FREQ, &short_value, 1);
	dump_wiphy_request(fd, f, &m, 0, COUNT, false);

	/* The diagnostic has no interfaces. A high-bit selector and a
	 * non-wireless ifindex both permit a successful empty dump. */
	m = make_message(f.id, NL80211_CMD_GET_INTERFACE, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_WIPHY, UINT32_MAX);
	put32(&m, NL80211_ATTR_IFINDEX, 1);
	send_message(fd, &m);
	struct packet p;
	const struct nlmsghdr *h = single(fd, &p, m.nlh.nlmsg_seq);
	CHECK(h->nlmsg_type == NLMSG_DONE);
	done_message(h);

	m = make_message(f.id, NL80211_CMD_GET_INTERFACE, NLM_F_DUMP);
	put32(&m, NL80211_ATTR_IFINDEX, 99999);
	expect_error(fd, &m, ENODEV, -1);
}

static void malformed(int fd, struct family f, int error)
{
	struct message m = make_message(f.id, REF_NEW_COMMAND, 0);
	put32(&m, REF_MAXATTR + 1, 123);
	expect_error(fd, &m, error, error == EINVAL ? (int)(NLMSG_HDRLEN + GENL_HDRLEN) : -1);
}

static void wait_child(pid_t child)
{
	int status;
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void write_file(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(write(fd, value, strlen(value)) == (ssize_t)strlen(value));
	CHECK(!close(fd));
}

static void namespaces(struct family parent)
{
	pid_t child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(!unshare(CLONE_NEWNET));
		int fd = open_netlink(0);
		struct family f = lookup(fd);
		CHECK(f.id == parent.id);
		dump_wiphy(fd, f, 0, false);
		int regulatory = open_netlink(0);
		CHECK(!setsockopt(regulatory, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
				  &f.regulatory, sizeof(f.regulatory)));
		protocol(fd, f, 0);
		regulatory_event(regulatory, f);
		CHECK(!close(regulatory) && !close(fd));
		_exit(0);
	}
	wait_child(child);

	child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(!setgid(65534) && !setuid(65534));
		int fd = open_netlink(0);
		malformed(fd, parent, EPERM);
		CHECK(!close(fd));
		_exit(0);
	}
	wait_child(child);

	child = fork();
	CHECK(child >= 0);
	if (!child) {
		CHECK(!unshare(CLONE_NEWUSER));
		write_file("/proc/self/setgroups", "deny");
		write_file("/proc/self/uid_map", "0 0 1");
		write_file("/proc/self/gid_map", "0 0 1");
		CHECK(!unshare(CLONE_NEWNET));
		int fd = open_netlink(0);
		struct family f = lookup(fd);
		/* Namespace admin passes the initial privilege check. */
		malformed(fd, f, EINVAL);
		/* Global admin cannot be acquired through a new user namespace. */
		struct message m = make_message(f.id, NL80211_CMD_REQ_SET_REG, 0);
		expect_error(fd, &m, EPERM, -1);
		CHECK(!close(fd));
		_exit(0);
	}
	wait_child(child);
	printf("namespace visibility and both capability scopes verified\n");
}

static void exercise(void)
{
	int fd = open_netlink(REUSE_PORT);
	struct family f = lookup(fd);
	policy_dump(fd, f);
	int subscriber = open_netlink(0);
	CHECK(!setsockopt(subscriber, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &f.config, sizeof(f.config)));
	protocol(fd, f, REUSE_PORT);
	event(subscriber, f);
	CHECK(!close(fd));

	/* The fixture attempts delivery to the OLD cookie before replying.
	 * The new socket with the same port must not receive the old message.
	 */
	fd = open_netlink(REUSE_PORT);
	protocol(fd, f, REUSE_PORT);
	event(subscriber, f);
	no_message(fd);
	printf("closed/rebound port: stale unicast rejected\n");

	struct message reserved = make_message(f.id, REF_NEW_COMMAND, 0);
	reserved.genl.reserved = 1;
	expect_error(fd, &reserved, EINVAL, -1);
	malformed(fd, f, EINVAL);
	exact_acks(fd, f);
	struct message unsupported = make_message(f.id, REF_NEW_COMMAND, 0);
	expect_error(fd, &unsupported, EOPNOTSUPP, -1);

	dump_wiphy(fd, f, COUNT, false);
	dump_wiphy(fd, f, COUNT, true);
	discovery_dump_selectors(fd, f);
	int abandoned = open_netlink(0);
	struct message partial = make_message(f.id, NL80211_CMD_GET_WIPHY, NLM_F_DUMP);
	send_message(abandoned, &partial);
	struct packet p;
	receive(abandoned, &p);
	CHECK(((struct nlmsghdr *)p.data)->nlmsg_type == f.id);
	CHECK(!close(abandoned));

	int regulatory = open_netlink(0);
	CHECK(!setsockopt(regulatory, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
			  &f.regulatory, sizeof(f.regulatory)));
	namespaces(f);
	/* The child protocol request emits to both network namespaces,
	 * whereas the config subscriber must see no foreign wiphy. */
	regulatory_event(regulatory, f);
	no_message(regulatory);
	CHECK(!close(regulatory));
	no_message(subscriber);
	CHECK(!close(subscriber) && !close(fd));
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	guest_init = getpid() == 1;
	if (!guest_init) {
		fputs("Run only as PID 1 in the disposable qualification guest.\n", stderr);
		return 1;
	}
	{
		CHECK(!mount("proc", "/proc", "proc", 0, NULL));
		int fd = open("/wireless_genl_probe.ko", O_RDONLY | O_CLOEXEC);
		CHECK(fd >= 0);
		CHECK(!syscall(SYS_finit_module, fd, "", 0));
		CHECK(!close(fd));
	}
	exercise();
	if (guest_init)
		CHECK(!syscall(SYS_delete_module, "wireless_genl_probe", O_NONBLOCK));
	finish(0);
}
