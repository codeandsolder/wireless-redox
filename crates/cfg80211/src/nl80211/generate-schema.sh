#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Regenerate or verify checked-in Rust UAPI and family policy from original C.
# Usage: generate-schema.sh --check|--write backports-7.2.tar.zst scratch compiler [args...]
set -eu
mode=${1:?mode required}
archive=$(realpath "${2:?reference archive required}")
scratch=$(realpath "${3:?scratch required}")
shift 3
: "${1:?managed compiler command required}"
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/nl80211-schema.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xf "$archive" -C "$work" backports-7.2/include/uapi/linux/nl80211.h backports-7.2/net/wireless/nl80211.c backports-7.2/include/linux/ieee80211.h backports-7.2/include/linux/ieee80211-eht.h backports-7.2/include/linux/ieee80211-mesh.h backports-7.2/include/linux/ieee80211-s1g.h backports-7.2/include/net/cfg80211.h backports-7.2/include/linux/ieee80211-he.h
ref="$work/backports-7.2"
header="$ref/include/uapi/linux/nl80211.h"
source="$ref/net/wireless/nl80211.c"
cp "$header" "$work/nl80211.h"
awk '
/^enum nl80211_commands \{/ { mode="CMD"; next }
/^enum nl80211_attrs \{/ { mode="ATTR"; next }
/^};/ { mode="" }
mode != "" && $1 ~ /^NL80211_(CMD|ATTR)_[A-Z0-9_]+,?$/ {
    name=$1; sub(/,$/, "", name); print "EMIT_" mode "(" name ");"
}
' "$header" > "$work/ids.inc"
# Preserve the original C policy initializers and nested references. The
# shim supplies only the representation/macros and kernel-only constants.
sed -n '/^static const struct nla_policy nl80211_policy\[NUM_NL80211_ATTR\];$/,/^\/\* policy for the key attributes \*\//p' "$source" > "$work/policy.inc"
# Extract the exact simple kernel-only constants rather than transcribing
# their values. Multiline expressions/structure sizes are handled in C.
awk '/^#define[[:space:]]+(IEEE80211_MAX_AID|IEEE80211_MAX_DATA_LEN|IEEE80211_MAX_SSID_LEN|IEEE80211_NUM_TIDS|IEEE80211_NUM_UPS|IEEE80211_MLD_MAX_NUM_LINKS|IEEE80211_MAX_MESH_ID_LEN|IEEE80211_S1G_CAPABILITY_LEN|FILS_NONCE_LEN|FILS_MAX_KEK_LEN|FILS_ERP_MAX_USERNAME_LEN|FILS_ERP_MAX_REALM_LEN|FILS_ERP_MAX_RRK_LEN|PMK_MAX_LEN|SAE_PASSWORD_MAX_LEN|WLAN_MAX_KEY_LEN|WLAN_PMK_NAME_LEN|WLAN_PMKID_LEN|WLAN_MEMBERSHIP_LEN|WLAN_USER_POSITION_LEN|IEEE80211_QOS_MAP_LEN_MIN|IEEE80211_QOS_MAP_MAX_EX|CFG80211_NAN_SCHED_NUM_TIME_SLOTS)[[:space:]]/ { print }' "$ref"/include/linux/ieee80211*.h "$ref/include/net/cfg80211.h" > "$work/constants.inc"
# All recursively referenced family-level policies, including the family
# policy itself; derive names and array extents directly from declarations.
awk '
/^static const struct nla_policy/ {
    line=$0
    if (line !~ /\[/) { getline; line=$0 }
    if (line !~ /\{[[:space:]]*$/) next
    sub(/^static const struct nla_policy[[:space:]]+/, "", line)
    sub(/^[[:space:]]+/, "", line)
    sub(/\[.*/, "", line)
    print "TABLE(" line ")"
}
' "$work/policy.inc" > "$work/tables.inc"
"$@" -std=c17 -O2 -Wall -Wextra -Werror -I"$work" -c "$here/schema-oracle.c" -o "$work/oracle.o"
"$@" "$work/oracle.o" -o "$work/oracle"
"$work/oracle" uapi > "$work/uapi.rs"
"$work/oracle" schema > "$work/schema.rs"
# Command registration is taken from the actual genl_ops/genl_small_ops,
# not the UAPI enum (which also includes notification-only command IDs).
awk '
/^static const struct genl_ops nl80211_ops\[\]/ { active=1; feature="Always"; print "static OPERATIONS: [Option<Operation>; uapi::NL80211_CMD_MAX as usize + 1] = {"; print "    let mut ops = [None; uapi::NL80211_CMD_MAX as usize + 1];"; next }
/^static struct genl_family nl80211_fam/ && active { active=0; print "    ops"; print "};"; print "pub(super) fn operation(command: u8) -> Option<Operation> { OPERATIONS.get(usize::from(command)).copied().flatten() }"; next }
!active { next }
/^#ifdef CONFIG_PM/ { feature="PowerManagement"; next }
/^#ifdef CPTCFG_CFG80211_CRDA_SUPPORT/ { feature="Crda"; next }
/^#ifdef CPTCFG_NL80211_TESTMODE/ { feature="Testmode"; next }
/^#endif/ { feature="Always"; next }
/\.cmd = NL80211_CMD_/ {
    cmd=$3; sub(/,$/, "", cmd); doit="false"; dumpit="false"; liberal="false"; unchecked="false"; permission="None"
}
/\.doit =/ { doit="true" }
/\.dumpit =/ { dumpit="true" }
/GENL_DONT_VALIDATE_STRICT/ { liberal="true" }
/GENL_DONT_VALIDATE_DUMP/ { unchecked="true" }
/\.flags = GENL_UNS_ADMIN_PERM/ { permission="NamespaceAdmin" }
/\.flags = GENL_ADMIN_PERM/ { permission="GlobalAdmin" }
/^[[:space:]]+},/ && cmd != "" {
    do_policy = doit == "true" ? (liberal == "true" ? "Some(Validation::Liberal)" : "Some(Validation::Strict)") : "None"
    dump_policy = dumpit == "true" ? (unchecked == "true" ? "Some(Validation::Unchecked)" : "Some(Validation::Strict)") : "None"
    printf "    ops[uapi::%s as usize] = Some(Operation { doit: %s, dumpit: %s, permission: Permission::%s, feature: Feature::%s });\n", cmd, do_policy, dump_policy, permission, feature
    cmd=""
}
' "$source" >> "$work/schema.rs"
# Keep the generated files in the same canonical format as handwritten Rust.
rustfmt --edition 2024 "$work/uapi.rs" "$work/schema.rs"
case "$mode" in
    --check)
        cmp "$work/uapi.rs" "$here/uapi.rs"
        cmp "$work/schema.rs" "$here/schema.rs"
        ;;
    --write)
        cp "$work/uapi.rs" "$here/uapi.rs"
        cp "$work/schema.rs" "$here/schema.rs"
        ;;
    *) exit 2 ;;
esac
printf 'Verified pinned nl80211 UAPI identifiers, family policies and command registration.\n'
