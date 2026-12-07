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
    NLA_NESTED, NLA_NESTED_ARRAY, NLA_REJECT, NLA_MSECS, NLA_BE16, NLA_BE32, NLA_UINT, NLA_SINT, NLA_BITFIELD32, NLA_STRING, NLA_TYPE_MAX = NLA_STRING };
enum validation { NONE, MIN, MAX, RANGE, WARN_LONG, FULL_RANGE, FUNCTION, MASK };
enum custom { CUSTOM_validate_ie_attr, CUSTOM_validate_beacon_head, CUSTOM_validate_he_capa,
    CUSTOM_validate_supported_selectors, CUSTOM_validate_nan_cluster_id,
    CUSTOM_validate_nan_avail_blob, CUSTOM_validate_nan_ulw, CUSTOM_validate_uhr_capa,
    CUSTOM_validate_uhr_operation };
struct netlink_range_validation { uint64_t min, max; };
struct netlink_range_validation_signed { int64_t min, max; };
struct nlattr;
struct netlink_ext_ack;
struct nla_policy {
    enum kind type;
    unsigned len, strict_start_type;
    enum validation validation_type;
    int64_t min, max;
    const struct netlink_range_validation *range;
    const struct nla_policy *nested_policy;
    enum custom callback;
    int (*validate)(const struct nlattr *, struct netlink_ext_ack *);
    const struct netlink_range_validation_signed *range_signed;
    const char *reject_message;
    uint32_t mask, bitfield32_valid;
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
#ifdef PARITY
#include "oracle-runtime.h"
#define CALLBACK(fn) .validate = fn,
#else
#define CALLBACK(fn)
#endif
#define NLA_POLICY_VALIDATE_FN(tp, fn, ...) { .type = tp, .validation_type = FUNCTION, CALLBACK(fn) .callback = CUSTOM_##fn, .len = __VA_ARGS__ + 0 }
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

/* Format arbitrary signed policy bounds for Rust, without one-off cases
 * for particular kernel constants. */
static void emit_rust_number(int64_t value)
{
    char digits[32];
    snprintf(digits, sizeof(digits), "%lld", (long long)value);
    const char *p = digits;
    if (*p == '-') {
        putchar(*p++);
    }
    size_t n = strlen(p);
    for (size_t i = 0; i < n; i++) {
        if (n >= 6 && i && (n - i) % 3 == 0)
            putchar('_');
        putchar(p[i]);
    }
}

static void emit_bounds(const char *kind, int64_t min, int64_t max)
{
    printf("%s(", kind);
    emit_rust_number(min);
    printf(", ");
    emit_rust_number(max);
    putchar(')');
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
    case MIN: printf("Min("); emit_rust_number(p->min); putchar(')'); break;
    case MAX: printf("Max("); emit_rust_number(p->max); putchar(')'); break;
    case RANGE: emit_bounds("Range", p->min, p->max); break;
    case WARN_LONG: emit_bounds("WarnLong", p->min, p->max); break;
    case FULL_RANGE: emit_bounds("Range", p->range->min, p->range->max); break;
    case MASK: return 1;
    case FUNCTION: printf("Custom(Custom::%s)", callbacks[p->callback]); break;
    }
    puts("),");
    return 0;
}

static void emit_uapi(void)
{
    puts("// SPDX-License-Identifier: GPL-2.0-only");
    puts("//! Numeric UAPI from patched OpenWrt backports 7.2-21. Generated by generate-schema.sh.");
#define EMIT_CMD(name) printf("/// Pinned UAPI command `%s`.\npub const %s: u8 = %u;\n", #name, #name, (unsigned)name)
#define EMIT_ATTR(name) printf("/// Pinned UAPI attribute `%s`.\npub const %s: u16 = %u;\n", #name, #name, (unsigned)name)
#define EMIT_NESTED(name) _Static_assert((name) >= 0 && (name) <= UINT16_MAX, "nested attribute ID must fit u16"); EMIT_ATTR(name)
#include "ids.inc"
#undef EMIT_NESTED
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
        printf(": PolicySet = PolicySet { id: %zu, strict_start: %u, rules: &[\n", i + 1, table->policy[0].strict_start_type);
        for (size_t j = 0; j < table->size; j++)
            if (emit_rule(&table->policy[j]))
                return 1;
        puts("    ] };");
    }
    return 0;
}


/* Export the real generic-netlink policy metadata for CTRL_CMD_GETPOLICY.
 * Native Rust handles validation; the generic core retains this graph.
 */
static int emit_kernel_schema(void)
{
    static const char *const kinds[] = {
        "NLA_UNSPEC", "NLA_U8", "NLA_U16", "NLA_U32", "NLA_U64",
        "NLA_S8", "NLA_S16", "NLA_S32", "NLA_S64", "NLA_FLAG",
        "NLA_NUL_STRING", "NLA_BINARY", "NLA_NESTED", "NLA_NESTED_ARRAY",
        "NLA_REJECT",
    };
    puts("/* SPDX-License-Identifier: GPL-2.0-only */");
    puts("/* Generated by the pinned nl80211 schema oracle. Do not edit. */");
    printf("#define REDOX_GENL_MAXATTR %u\n", (unsigned)NL80211_ATTR_MAX);
    printf("#define REDOX_GENL_RESV_START %u\n", (unsigned)NL80211_CMD_REMOVE_LINK_STA + 1);
    for (size_t i = 0; i < ARRAY_SIZE(tables); i++)
        printf("static const struct nla_policy redox_%s[%zu];\n",
               tables[i].name, tables[i].size);
    for (size_t i = 0; i < ARRAY_SIZE(tables); i++) {
        const struct table *table = &tables[i];
        printf("static const struct nla_policy redox_%s[%zu] = {\n",
               table->name, table->size);
        printf("\t[0] = { .strict_start_type = %u },\n",
               table->policy[0].strict_start_type);
        for (size_t j = 1; j < table->size; j++) {
            const struct nla_policy *p = &table->policy[j];
            if (p->type == NLA_UNSPEC && !p->len && p->validation_type == NONE)
                continue;
            if ((unsigned)p->type >= ARRAY_SIZE(kinds))
                return 1;
            printf("\t[%zu] = { .type = %s, .len = %u", j, kinds[p->type], p->len);
            if (p->nested_policy) {
                size_t k;
                for (k = 0; k < ARRAY_SIZE(tables); k++)
                    if (tables[k].policy == p->nested_policy)
                        break;
                if (k == ARRAY_SIZE(tables))
                    return 1;
                printf(", .nested_policy = redox_%s", tables[k].name);
            }
            switch (p->validation_type) {
            case NONE: break;
            case MIN:
                printf(", .validation_type = NLA_VALIDATE_MIN, .min = %lld", (long long)p->min);
                break;
            case MAX:
                printf(", .validation_type = NLA_VALIDATE_MAX, .max = %lld", (long long)p->max);
                break;
            case RANGE:
            case WARN_LONG:
                printf(", .validation_type = %s, .min = %lld, .max = %lld",
                       p->validation_type == RANGE ? "NLA_VALIDATE_RANGE" : "NLA_VALIDATE_RANGE_WARN_TOO_LONG",
                       (long long)p->min, (long long)p->max);
                break;
            case FULL_RANGE:
                printf(", .validation_type = NLA_VALIDATE_RANGE_PTR, .range = &(const struct netlink_range_validation){ .min = %lluULL, .max = %lluULL }",
                       (unsigned long long)p->range->min, (unsigned long long)p->range->max);
                break;
            case FUNCTION:
                printf(", .validation_type = NLA_VALIDATE_FUNCTION, .validate = redox_custom_%u",
                       (unsigned)p->callback);
                break;
            case MASK: return 1;
            }
            puts(" },");
        }
        puts("};");
    }
    puts("static const struct { const struct nla_policy *entries; size_t len; } redox_policy_tables[] = {");
    for (size_t i = 0; i < ARRAY_SIZE(tables); i++)
        printf("\t[%zu] = { redox_%s, %zu },\n", i + 1, tables[i].name, tables[i].size);
    puts("};");
    return 0;
}

#ifdef PARITY
#define NLA_VALIDATE_NONE NONE
#define NLA_VALIDATE_MIN MIN
#define NLA_VALIDATE_MAX MAX
#define NLA_VALIDATE_RANGE RANGE
#define NLA_VALIDATE_RANGE_WARN_TOO_LONG WARN_LONG
#define NLA_VALIDATE_RANGE_PTR FULL_RANGE
#define NLA_VALIDATE_FUNCTION FUNCTION
#define NLA_VALIDATE_MASK MASK
#include "oracle-fixtures.h"
#endif

int main(int argc, char **argv)
{
#ifdef PARITY
    if (argc == 2 && !strcmp(argv[1], "fixtures"))
        { int result = fixtures(); if (!result) notification_fixtures(); return result; }
#endif
    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "uapi")) {
        emit_uapi();
        return 0;
    }
    if (!strcmp(argv[1], "schema"))
        return emit_schema();
    if (!strcmp(argv[1], "kernel"))
        return emit_kernel_schema();
    return 2;
}
