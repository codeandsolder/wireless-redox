// SPDX-License-Identifier: GPL-2.0-only
// Deterministic corpus evaluated by the extracted Linux attribute parser.
#include "nlattr.inc"

struct fixture {
    _Alignas(8) u8 bytes[2048];
    size_t len;
};
static void attr(struct fixture *f, u16 type, const void *data, size_t len)
{
    size_t n = NLA_HDRLEN + len;
    struct nlattr h = { .nla_len = n, .nla_type = type };
    BUG_ON(f->len + NLA_ALIGN(n) > sizeof(f->bytes));
    memcpy(f->bytes + f->len, &h, NLA_HDRLEN);
    if (len)
        memcpy(f->bytes + f->len + NLA_HDRLEN, data, len);
    memset(f->bytes + f->len + n, 0, NLA_ALIGN(n) - n);
    f->len += NLA_ALIGN(n);
}
static u32 policy_token(const struct nla_policy *policy)
{
    if (!policy)
        return 0;
    for (size_t i = 0; i < ARRAY_SIZE(tables); i++)
        for (size_t j = 0; j < tables[i].size; j++)
            if (policy == &tables[i].policy[j])
                return ((i + 1) << 16) | j;
    abort();
}
static void emit(const struct fixture *f, bool strict)
{
    struct nlattr *tb[NUM_NL80211_ATTR];
    struct netlink_ext_ack ack = {0};
    int err = __nla_validate_parse((const void *)f->bytes, f->len,
        NL80211_ATTR_MAX, nl80211_policy, strict ? NL_VALIDATE_STRICT :
        NL_VALIDATE_LIBERAL, &ack, tb, 0);
    long off = ack.bad_attr ? (const u8 *)ack.bad_attr - f->bytes + 20 : -1;
    printf("%u %d %ld %u ", strict, err, off, policy_token(ack.policy));
    if (ack._msg)
        for (const char *p = ack._msg; *p; p++)
            printf("%02x", (unsigned char)*p);
    else
        printf("-");
    printf(" ");
    if (!err) {
        u64 hash = 14695981039346656037ULL;
        for (size_t i = 0; i < ARRAY_SIZE(tb); i++) {
            u64 offset = tb[i] ? (const u8 *)tb[i] - f->bytes + 20 : 0;
            hash = (hash ^ offset) * 1099511628211ULL;
        }
        printf("%llu ", (unsigned long long)hash);
    } else {
        printf("0 ");
    }
    for (size_t i = 0; i < f->len; i++)
        printf("%02x", f->bytes[i]);
    puts("");
}
static void both(const struct fixture *f)
{
    emit(f, false);
    emit(f, true);
}
static void one(u16 type, const void *data, size_t len)
{
    struct fixture f = {0};
    attr(&f, type, data, len);
    both(&f);
}
static int fixtures(void)
{
    const size_t lengths[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17,
        20, 21, 22, 23, 24, 25, 31, 32, 33, 35, 36, 37, 63, 64, 65,
        127, 128, 255, 256, 257, 512};
    u8 data[512];
    // Every UAPI ID, all flag combinations, length boundaries, and varied
    // scalar payloads including all-zero and all-one values.
    for (u16 id = 0; id <= NL80211_ATTR_MAX + 1; id++) {
        for (unsigned flags = 0; flags < 4; flags++) {
            for (size_t n = 0; n < ARRAY_SIZE(lengths); n++) {
                for (unsigned pattern = 0; pattern < 3; pattern++) {
                    memset(data, pattern == 0 ? 0 : pattern == 1 ? 255 : 1, sizeof(data));
                    one(id | (flags << 14), data, lengths[n]);
                }
            }
        }
    }

    // Exercise every typed nested policy: each possible child, nested flag,
    // and boundary length. Arrays wrap the child in an independently indexed
    // array entry. This covers nested policies not encountered in random data.
    for (u16 id = 1; id <= NL80211_ATTR_MAX; id++) {
        const struct nla_policy *p = &nl80211_policy[id];
        if (!p->nested_policy)
            continue;
        for (u16 child = 0; child <= p->len + 1; child++) {
            for (size_t n = 0; n < 13; n++) {
                for (unsigned flags = 0; flags < 2; flags++) {
                    struct fixture inner = {0}, entry = {0};
                    memset(data, n & 1 ? 255 : 0, sizeof(data));
                    attr(&inner, child | (flags ? NLA_F_NESTED : 0),
                         data, lengths[n]);
                    if (p->type == NLA_NESTED_ARRAY) {
                        attr(&entry, 1, inner.bytes, inner.len);
                        one(id | NLA_F_NESTED, entry.bytes, entry.len);
                    } else {
                        one(id | NLA_F_NESTED, inner.bytes, inner.len);
                    }
                }
            }
        }
    }

    for (size_t depth = 0; depth <= 12; depth++) {
        struct fixture f = {0};
        u32 value = 5;
        attr(&f, NL80211_ATTR_IFINDEX, &value, sizeof(value));
        for (size_t i = 0; i < depth; i++) {
            struct fixture outer = {0};
            attr(&outer, NL80211_ATTR_COLOR_CHANGE_ELEMS | NLA_F_NESTED,
                 f.bytes, f.len);
            f = outer;
        }
        both(&f);
    }

    // Duplicates, positive trailing remnants, truncated headers and missing
    // final padding. Include a bad earlier duplicate followed by a valid one.
    for (size_t n = 0; n <= 8; n++) {
        struct fixture f = {0};
        u32 a = 1, b = 2;
        attr(&f, NL80211_ATTR_IFINDEX, &a, n > 4 ? 4 : n);
        attr(&f, NL80211_ATTR_IFINDEX, &b, sizeof(b));
        attr(&f, NL80211_ATTR_SSID, "abc", 3);
        for (size_t cut = 0; cut <= f.len; cut++) {
            struct fixture truncated = f;
            truncated.len = cut;
            both(&truncated);
        }
    }
    // Dynamic NAN diagnostics: malformed IDs, declared lengths and partial
    // concatenated ULW attributes, including each accepted ULW length.
    const u16 ulw_lengths[] = {0, 1, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 65535};
    for (size_t i = 0; i < ARRAY_SIZE(ulw_lengths); i++) {
        memset(data, 0, sizeof(data));
        data[0] = 0x17;
        data[1] = ulw_lengths[i] & 255;
        data[2] = ulw_lengths[i] >> 8;
        for (size_t n = 0; n <= 30; n++)
            one(NL80211_ATTR_NAN_ULW, data, n);
        data[0] = 0x12;
        for (size_t n = 0; n <= 30; n++)
            one(NL80211_ATTR_NAN_AVAIL_BLOB, data, n);
    }
    memset(data, 0, sizeof(data));
    data[0] = 0x17;
    data[1] = 16;
    data[19] = 0x17;
    data[20] = 18;
    for (size_t n = 19; n <= 40; n++)
        one(NL80211_ATTR_NAN_ULW, data, n);

    // Every nested-array policy must report its child table's entry zero
    // for an incomplete array element, not the enclosing attribute policy.
    for (u16 id = 1; id <= NL80211_ATTR_MAX; id++) {
        if (nl80211_policy[id].type != NLA_NESTED_ARRAY)
            continue;
        for (size_t n = 1; n < NLA_HDRLEN; n++) {
            struct fixture entry = {0};
            attr(&entry, 1, data, n);
            one(id | NLA_F_NESTED, entry.bytes, entry.len);
        }
    }

    // Explicit nonzero HE PPE and optional UHR fields, varied declared lengths.
    for (unsigned flags = 0; flags < 16; flags++) {
        memset(data, 0, sizeof(data));
        data[0] = flags;
        data[8] = 128;
        data[10] = 8;
        data[12] = 128;
        for (size_t n = 0; n <= 40; n++)
            one(NL80211_ATTR_UHR_OPERATION, data, n);
        for (size_t n = 0; n <= 53; n++) {
            data[6] = flags << 3;
            data[21] = data[25] = data[29] = 127;
            one(NL80211_ATTR_HE_CAPABILITY, data, n);
        }
    }
    return 0;
}

// Minimal transport for the unmodified C event producers. Only generic
// netlink payload bytes are compared; namespace routing belongs to the kernel
// adapter and is not simulated.
typedef int gfp_t;
struct wiphy { int unused; };
struct cfg80211_registered_device { u32 wiphy_idx; struct wiphy wiphy; };
struct net_device { int ifindex; };
struct sk_buff { struct fixture data; };
static struct sk_buff message;
#define NLMSG_DEFAULT_SIZE 512
#define NL80211_MCGRP_MLME 1
static int nl80211_fam;
#define wiphy_net(w) 0
static struct sk_buff *nlmsg_new(size_t len, gfp_t gfp)
{
    message.data.len = 0;
    return &message;
}
static void nlmsg_free(struct sk_buff *msg) {}
static void *nl80211hdr_put(struct sk_buff *msg, u32 port, u32 seq,
                            int flags, u8 command)
{
    const u8 header[] = {command, 1, 0, 0};
    memcpy(msg->data.bytes, header, sizeof(header));
    msg->data.len = sizeof(header);
    return msg->data.bytes;
}
static int nla_put(struct sk_buff *msg, u16 type, size_t len, const void *value)
{
    attr(&msg->data, type, value, len);
    return 0;
}
static int nla_put_u32(struct sk_buff *msg, u16 type, u32 value)
{
    return nla_put(msg, type, sizeof(value), &value);
}
static int nla_put_u8(struct sk_buff *msg, u16 type, u8 value)
{
    return nla_put(msg, type, sizeof(value), &value);
}
static int nla_put_flag(struct sk_buff *msg, u16 type)
{
    return nla_put(msg, type, 0, NULL);
}
static struct nlattr *nla_nest_start_noflag(struct sk_buff *msg, u16 type)
{
    struct nlattr *start = (void *)(msg->data.bytes + msg->data.len);
    nla_put_flag(msg, type);
    return start;
}
static void nla_nest_end(struct sk_buff *msg, struct nlattr *start)
{
    start->nla_len = msg->data.bytes + msg->data.len - (u8 *)start;
}
static void genlmsg_end(struct sk_buff *msg, void *header) {}
static int genlmsg_multicast_netns(int *family, int net, struct sk_buff *msg,
                                   u32 port, int group, gfp_t gfp)
{
    BUG_ON(group != NL80211_MCGRP_MLME);
    for (size_t i = 0; i < msg->data.len; i++)
        printf("%02x", msg->data.bytes[i]);
    puts("");
    return 0;
}
#include "notifications.inc"

static void notification_fixtures(void)
{
    const u8 commands[] = { NL80211_CMD_UNPROT_DEAUTHENTICATE,
        NL80211_CMD_UNPROT_DISASSOCIATE, NL80211_CMD_UNPROT_BEACON };
    const u8 subtypes[] = { 12, 10, 8 };
    for (unsigned i = 0; i < 16; i++) {
        struct cfg80211_registered_device rdev = { .wiphy_idx = 257 * i };
        struct net_device dev = { .ifindex = 1 + 31 * i };
        const u8 peer[] = {2, 1, 2, 3, 4, i};
        const u8 tsc[] = {i + 1, i + 2, i + 3, i + 4, i + 5, i + 6};
        for (size_t kind = 0; kind < 2; kind++) {
            // The native producer always has a verified key identity, peer
            // and PN; absent optional fields are not an equivalent event.
            u8 key = i % (kind ? 2 : 4);
            printf("michael %u %d %zu %u %u ", rdev.wiphy_idx, dev.ifindex, kind, key, i);
            nl80211_michael_mic_failure(&rdev, &dev, peer,
                kind ? NL80211_KEYTYPE_PAIRWISE : NL80211_KEYTYPE_GROUP,
                key, tsc, 0);
        }
        for (size_t kind = 0; kind < ARRAY_SIZE(commands); kind++) {
            u8 frame[128] = {0};
            frame[0] = subtypes[kind] << 4;
            memset(frame + 4, 255, ETH_ALEN);
            memcpy(frame + 10, peer, ETH_ALEN);
            memcpy(frame + 16, peer, ETH_ALEN);
            size_t body = (kind == 2 ? 12 : 2) + i;
            struct nl80211_mlme_event event = {
                .cmd = commands[kind], .buf = frame, .buf_len = 24 + body,
                .uapsd_queues = -1,
            };
            printf("mlme %u %d %u %zu %u ", rdev.wiphy_idx, dev.ifindex, subtypes[kind], body, i);
            nl80211_send_mlme_event(&rdev, &dev, &event, 0);
        }
    }
}
