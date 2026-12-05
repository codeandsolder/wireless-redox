// SPDX-License-Identifier: GPL-2.0-only
// Compile original nl80211 policy initializers with a userspace representation.
// The pinned lib/nlattr.c semantics are implemented in decoder.rs; no C code
// or C layout is linked into the native stack.
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include "nl80211.h"
#include "constants.inc"
#define U8_MAX UINT8_MAX
#define VLAN_N_VID 4096 /* Linux 6.18 include/linux/if_vlan.h */
#define IEEE80211_QOS_MAP_LEN_MAX (IEEE80211_QOS_MAP_LEN_MIN + 2 * IEEE80211_QOS_MAP_MAX_EX)
#define VHT_MUMIMO_GROUPS_DATA_LEN (WLAN_MEMBERSHIP_LEN + WLAN_USER_POSITION_LEN)
typedef uint16_t u16;
struct ieee80211_he_6ghz_capa { uint16_t capa; } __attribute__((packed));
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
enum kind { NLA_UNSPEC, NLA_U8, NLA_U16, NLA_U32, NLA_U64, NLA_S8,
    NLA_S16, NLA_S32, NLA_S64, NLA_FLAG, NLA_NUL_STRING, NLA_BINARY,
    NLA_NESTED, NLA_NESTED_ARRAY, NLA_REJECT };
enum validation { NONE, MIN, MAX, RANGE, WARN_LONG, FULL_RANGE, FUNCTION };
enum custom { validate_ie_attr, validate_beacon_head, validate_he_capa,
    validate_supported_selectors, validate_nan_cluster_id,
    validate_nan_avail_blob, validate_nan_ulw, validate_uhr_capa,
    validate_uhr_operation };
struct netlink_range_validation { int64_t min, max; };
struct nla_policy {
    enum kind type;
    unsigned len, strict_start_type;
    enum validation validation_type;
    int64_t min, max;
    const struct netlink_range_validation *range;
    const struct nla_policy *nested_policy;
    enum custom validate;
};
#define NLA_POLICY_RANGE(tp, lo, hi) { .type = tp, .validation_type = RANGE, .min = lo, .max = hi }
#define NLA_POLICY_MIN(tp, lo) { .type = tp, .validation_type = MIN, .min = lo }
#define NLA_POLICY_MAX(tp, hi) { .type = tp, .validation_type = MAX, .max = hi }
#define NLA_POLICY_FULL_RANGE(tp, ptr) { .type = tp, .validation_type = FULL_RANGE, .range = ptr }
#define NLA_POLICY_EXACT_LEN(len) NLA_POLICY_RANGE(NLA_BINARY, len, len)
#define NLA_POLICY_EXACT_LEN_WARN(len) { .type = NLA_BINARY, .validation_type = WARN_LONG, .min = len, .max = len }
#define NLA_POLICY_MIN_LEN(len) NLA_POLICY_MIN(NLA_BINARY, len)
#define NLA_POLICY_ETH_ADDR NLA_POLICY_EXACT_LEN(ETH_ALEN)
#define NLA_POLICY_ETH_ADDR_COMPAT NLA_POLICY_EXACT_LEN_WARN(ETH_ALEN)
#define NLA_POLICY_NESTED(p) { .type = NLA_NESTED, .nested_policy = p, .len = ARRAY_SIZE(p) - 1 }
#define NLA_POLICY_NESTED_ARRAY(p) { .type = NLA_NESTED_ARRAY, .nested_policy = p, .len = ARRAY_SIZE(p) - 1 }
#define NLA_POLICY_VALIDATE_FN(tp, fn, ...) { .type = tp, .validation_type = FUNCTION, .validate = fn, .len = __VA_ARGS__ + 0 }
#include "policy.inc"

struct table {
    const char *name;
    const struct nla_policy *policy;
    size_t size;
};
#define TABLE(p) { #p, p, ARRAY_SIZE(p) },
static const struct table tables[] = {
#include "tables.inc"
};
#undef TABLE

static void table_name(const char *name)
{
    while (*name)
        putchar(toupper((unsigned char)*name++));
}

static int table_reference(const struct nla_policy *p)
{
    for (size_t i = 0; i < ARRAY_SIZE(tables); i++) {
        if (tables[i].policy == p) {
            putchar('&');
            table_name(tables[i].name);
            return 0;
        }
    }
    return 1;
}

static int emit_rule(const struct nla_policy *p)
{
    static const char *const kinds[] = {
        "Unspecified", "Unsigned(1)", "Unsigned(2)", "Unsigned(4)",
        "Unsigned(8)", "Signed(1)", "Signed(2)", "Signed(4)", "Signed(8)",
        "Flag", "NulString", "Binary", "Nested", "NestedArray", "Reject",
    };
    static const char *const callbacks[] = {
        "Ie", "Beacon", "He", "Selectors", "NanCluster", "NanAvailability",
        "NanUlw", "UhrCapability", "UhrOperation",
    };
    if (p->type == NLA_UNSPEC && !p->len && p->validation_type == NONE) {
        puts("        UNSPEC,");
        return 0;
    }
    printf("        rule(Kind::%s", kinds[p->type]);
    if (p->type == NLA_NESTED || p->type == NLA_NESTED_ARRAY) {
        putchar('(');
        if (p->type == NLA_NESTED && !p->nested_policy)
            printf("None");
        else {
            if (p->type == NLA_NESTED)
                printf("Some(");
            if (table_reference(p->nested_policy))
                return 1;
            if (p->type == NLA_NESTED)
                putchar(')');
        }
        putchar(')');
    }
    printf(", %u, Check::", p->len);
    switch (p->validation_type) {
    case NONE: printf("None"); break;
    case MIN: printf("Min(%lld)", (long long)p->min); break;
    case MAX: printf("Max(%lld)", (long long)p->max); break;
    case RANGE: printf("Range(%lld, %lld)", (long long)p->min, (long long)p->max); break;
    case WARN_LONG: printf("WarnLong(%lld, %lld)", (long long)p->min, (long long)p->max); break;
    case FULL_RANGE:
        printf("Range(%lld, ", (long long)p->range->min);
        if (p->range->max == INT_MAX)
            printf("2_147_483_647)");
        else
            printf("%lld)", (long long)p->range->max);
        break;
    case FUNCTION: printf("Custom(Custom::%s)", callbacks[p->validate]); break;
    }
    puts("),");
    return 0;
}

static void emit_uapi(void)
{
    puts("// SPDX-License-Identifier: GPL-2.0-only");
    puts("//! Numeric UAPI from OpenWrt backports 7.2. Generated by generate-schema.sh.");
#define EMIT_CMD(name) printf("/// Pinned UAPI command `%s`.\npub const %s: u8 = %u;\n", #name, #name, (unsigned)name)
#define EMIT_ATTR(name) printf("/// Pinned UAPI attribute `%s`.\npub const %s: u16 = %u;\n", #name, #name, (unsigned)name)
#include "ids.inc"
#undef EMIT_ATTR
#undef EMIT_CMD
}

static int emit_schema(void)
{
    puts("// SPDX-License-Identifier: GPL-2.0-only");
    puts("//! Generated family policy and command registration; do not edit.");
    puts("use super::{decoder::{Check, Custom, Feature, Kind, Operation, Permission, PolicySet, Rule, Validation}, uapi};");
    puts("const fn rule(kind: Kind, len: u16, check: Check) -> Rule { Rule { kind, len, check } }");
    puts("const UNSPEC: Rule = rule(Kind::Unspecified, 0, Check::None);");
    for (size_t i = 0; i < ARRAY_SIZE(tables); i++) {
        const struct table *table = &tables[i];
        printf("pub(super) static ");
        table_name(table->name);
        printf(": PolicySet = PolicySet { strict_start: %u, rules: &[\n", table->policy[0].strict_start_type);
        for (size_t j = 0; j < table->size; j++)
            if (emit_rule(&table->policy[j]))
                return 1;
        puts("    ] };");
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "uapi")) {
        emit_uapi();
        return 0;
    }
    if (!strcmp(argv[1], "schema"))
        return emit_schema();
    return 2;
}
