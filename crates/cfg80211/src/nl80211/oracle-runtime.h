// SPDX-License-Identifier: GPL-2.0-only
// Userspace test shim for the extracted, unmodified Linux validators.
// This is never compiled into the Rust wireless stack.
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdarg.h>
#include <errno.h>
#include <linux/netlink.h>
#include <endian.h>
#include <arpa/inet.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;
#define U16_MAX UINT16_MAX
#define U32_MAX UINT32_MAX
#define U64_MAX UINT64_MAX
#define S8_MIN INT8_MIN
#define S8_MAX INT8_MAX
#define S16_MIN INT16_MIN
#define S16_MAX INT16_MAX
#define S32_MIN INT32_MIN
#define S32_MAX INT32_MAX
#define S64_MIN INT64_MIN
#define S64_MAX INT64_MAX
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define BUG_ON(x) do { if (x) abort(); } while (0)
#define WARN_ON(x) BUG_ON(x)
#define WARN_ON_ONCE(x) BUG_ON(x)
#define unlikely(x) (x)
#define array_index_nospec(i, n) (i)
#define pr_warn_ratelimited(...) ((void)0)
#define fallthrough __attribute__((fallthrough))
#define __packed __attribute__((packed))
#define __aligned(x) __attribute__((aligned(x)))
#define offsetofend(t, m) (offsetof(t, m) + sizeof(((t *)0)->m))
#define cpu_to_le16(x) htole16(x)
#define cpu_to_le32(x) htole32(x)
#define BIT(n) (1U << (n))
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define hweight8(x) __builtin_popcount((u8)(x))
#define IEEE80211_QOS_CTL_LEN 2
#define IEEE80211_HT_CTL_LEN 4

struct netlink_ext_ack {
    const char *_msg;
    const struct nlattr *bad_attr;
    const struct nla_policy *policy;
    char _msg_buf[80];
};
static void set_err_msg_fmt(struct netlink_ext_ack *e, const char *fmt, ...)
{
    if (!e)
        return;
    va_list args;
    va_start(args, fmt);
    vsnprintf(e->_msg_buf, sizeof(e->_msg_buf), fmt, args);
    va_end(args);
    e->_msg = e->_msg_buf;
}
#define NL_SET_ERR_MSG(e, m) do { if (e) (e)->_msg = (m); } while (0)
#define NL_SET_BAD_ATTR(e, a) do { if (e) { (e)->bad_attr = (a); (e)->policy = NULL; } } while (0)
#define NL_SET_ERR_MSG_ATTR(e, a, m) do { NL_SET_BAD_ATTR(e, a); NL_SET_ERR_MSG(e, m); } while (0)
#define NL_SET_ERR_MSG_ATTR_POL(e, a, p, m) do { if (e) { (e)->bad_attr = (a); (e)->policy = (p); (e)->_msg = (m); } } while (0)
#define NL_SET_ERR_MSG_FMT(e, m, ...) set_err_msg_fmt(e, m, __VA_ARGS__)

enum {
    NL_VALIDATE_LIBERAL = 0,
    NL_VALIDATE_TRAILING = BIT(0),
    NL_VALIDATE_MAXTYPE = BIT(1),
    NL_VALIDATE_UNSPEC = BIT(2),
    NL_VALIDATE_STRICT_ATTRS = BIT(3),
    NL_VALIDATE_NESTED = BIT(4),
    NL_VALIDATE_STRICT = 31,
};

static inline void *nla_data(const struct nlattr *a)
{
    return (char *)a + NLA_HDRLEN;
}
static inline int nla_len(const struct nlattr *a)
{
    return a->nla_len - NLA_HDRLEN;
}
static inline int nla_type(const struct nlattr *a)
{
    return a->nla_type & NLA_TYPE_MASK;
}
static inline bool nla_ok(const struct nlattr *a, int remaining)
{
    return remaining >= NLA_HDRLEN && a->nla_len >= NLA_HDRLEN &&
           a->nla_len <= remaining;
}
static inline const struct nlattr *nla_next(const struct nlattr *a, int *remaining)
{
    int len = NLA_ALIGN(a->nla_len);
    *remaining -= len;
    return (const struct nlattr *)((const char *)a + len);
}
#define nla_for_each_attr(a, head, len, rem) \
    for (a = head, rem = len; nla_ok(a, rem); a = nla_next(a, &rem))
#define GETTER(name, type) \
    static inline type nla_get_##name(const struct nlattr *a) \
    { type v; memcpy(&v, nla_data(a), sizeof(v)); return v; }
GETTER(u8, u8)
GETTER(u16, u16)
GETTER(u32, u32)
GETTER(u64, u64)
GETTER(s8, s8)
GETTER(s16, s16)
GETTER(s32, s32)
GETTER(s64, s64)
GETTER(be16, __be16)
GETTER(be32, __be32)
static inline u64 nla_get_uint(const struct nlattr *a)
{
    return nla_len(a) == 4 ? nla_get_u32(a) : nla_get_u64(a);
}
static inline s64 nla_get_sint(const struct nlattr *a)
{
    return nla_len(a) == 4 ? nla_get_s32(a) : nla_get_s64(a);
}
static inline u16 get_unaligned_le16(const u8 *p)
{
    return (u16)p[0] | ((u16)p[1] << 8);
}

// Extracted helpers and structures from the original wireless headers.
// The management-frame shim includes only fields used by offsetof().
struct ieee80211_mgmt {
    __le16 frame_control, duration;
    u8 da[ETH_ALEN], sa[ETH_ALEN], bssid[ETH_ALEN];
    __le16 seq_ctrl;
    union {
        struct {
            __le64 timestamp;
            __le16 beacon_int, capab_info;
            u8 variable[];
        } __packed beacon;
    } u;
} __packed;
#include "wireless-helpers.inc"
#include "callbacks.inc"
