#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Regenerate or verify checked-in Rust UAPI and family policy from original C.
# Usage: generate-schema.sh --check|--write reference-dir scratch compiler [args...]
set -eu
mode=${1:?mode required}
case "$mode" in --check|--write) ;; *) exit 2 ;; esac
ref=$(realpath "${2:?prepared OpenWrt reference directory required}")
scratch=$(realpath "${3:?scratch required}")
shift 3
: "${1:?managed compiler command required}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/nl80211-schema.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
repo=$(git -C "$here" rev-parse --show-toplevel)
"$repo/scripts/reference/prepare-openwrt-nl80211.sh" --verify "$ref"
header="$ref/include/uapi/linux/nl80211.h"
source="$ref/net/wireless/nl80211.c"
cp "$header" "$work/nl80211.h"
awk '
/^enum nl80211_commands \{/ { mode="CMD"; next }
/^enum nl80211_attrs \{/ { mode="ATTR"; next }
/^enum nl80211_[a-z0-9_]+ (\{)/ {
    if ($2 ~ /_(attr|attrs|attributes)$/ || $2 ~ /^nl80211_(sta_flags|rate_info|sta_bss_param|sta_info|tid_stats|txq_stats|mpath_info|wmm_rule|survey_info|mntr_flags|meshconf_params|mesh_setup_params|bss|key_default_types|band|wowlan_triggers|rekey_data|sched_scan_plan|peer_measurement_type|peer_measurement_req|peer_measurement_resp|peer_measurement_ftm_capa|peer_measurement_ftm_req|peer_measurement_ftm_resp|ftm_responder_stats|wiphy_radio_freq_range|nan_capabilities)$/) mode="NESTED"
}
/^};/ { mode="" }
mode != "" && $1 ~ /^NL80211_[A-Z0-9_]+,?$/ {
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
. "$repo/scripts/reference/build-fixture.sh"
compile_fixture "$work" "$here/schema-declarations.c" declarations "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
link_fixture "$work" declarations "$@"
"$work/declarations" uapi > "$work/uapi.rs"
"$work/declarations" schema > "$work/schema.rs"
"$work/declarations" kernel > "$work/genl_policy.inc"
# Command registration is taken from the actual genl_ops/genl_small_ops,
# not the UAPI enum (which also includes notification-only command IDs).
awk -v kernel="$work/genl_policy.inc" '
FNR == NR {
    if ($1 == "pub" && $2 == "const" && $3 ~ /^NL80211_CMD_/ && $4 == "u8") {
        name=$3; sub(/:$/, "", name); value=$6; sub(/;$/, "", value); ids[name]=value
    }
    next
}
/^static const struct genl_ops nl80211_ops\[\]/ { active=1; feature="Always"; print "static const struct genl_ops redox_genl_ops[] = {" >> kernel; print "static OPERATIONS: [Option<Operation>; uapi::NL80211_CMD_MAX as usize + 1] = {"; print "    let mut ops = [None; uapi::NL80211_CMD_MAX as usize + 1];"; next }
/^static struct genl_family nl80211_fam/ && active { active=0; print "};" >> kernel; print "    ops"; print "};"; print "pub(super) fn operation(command: u8) -> Option<Operation> { OPERATIONS.get(usize::from(command)).copied().flatten() }"; next }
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
    if (!(cmd in ids)) exit 2
    if (feature == "PowerManagement") print "#ifdef CONFIG_PM" >> kernel
    if (feature == "Crda") print "#ifdef REDOX_GENL_CRDA" >> kernel
    if (feature == "Testmode") print "#ifdef REDOX_GENL_TESTMODE" >> kernel
    printf "\t{ .cmd = %s", ids[cmd] >> kernel
    if (doit == "true") printf ", .doit = redox_doit" >> kernel
    if (dumpit == "true") printf ", .start = redox_start, .dumpit = redox_dump, .done = redox_done" >> kernel
    if (liberal == "true" && unchecked == "true") printf ", .validate = GENL_DONT_VALIDATE_STRICT | GENL_DONT_VALIDATE_DUMP" >> kernel
    else if (liberal == "true") printf ", .validate = GENL_DONT_VALIDATE_STRICT" >> kernel
    else if (unchecked == "true") printf ", .validate = GENL_DONT_VALIDATE_DUMP" >> kernel
    if (permission == "NamespaceAdmin") printf ", .flags = GENL_UNS_ADMIN_PERM" >> kernel
    if (permission == "GlobalAdmin") printf ", .flags = GENL_ADMIN_PERM" >> kernel
    print " }," >> kernel
    if (feature != "Always") print "#endif" >> kernel
    cmd=""
}
' "$work/uapi.rs" "$source" >> "$work/schema.rs"
# Keep the generated files in the same canonical format as handwritten Rust.
rustfmt --edition 2024 "$work/uapi.rs" "$work/schema.rs"
kernel_dir=$(git -C "$here" rev-parse --show-toplevel)/kernel/probe
case "$mode" in
    --check)
        cmp "$work/uapi.rs" "$here/uapi.rs"
        cmp "$work/schema.rs" "$here/schema.rs"
        cmp "$work/genl_policy.inc" "$kernel_dir/genl_policy.inc"
        ;;
    --write)
        cp "$work/uapi.rs" "$here/uapi.rs"
        cp "$work/schema.rs" "$here/schema.rs"
        cp "$work/genl_policy.inc" "$kernel_dir/genl_policy.inc"
        ;;
    *) exit 2 ;;
esac
printf 'Verified pinned nl80211 UAPI identifiers, family policies and command registration.\n'
