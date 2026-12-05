#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Regenerate or verify checked-in Rust UAPI and family policy from original C.
# Usage: generate-schema.sh --check|--write archive scratch compiler [args...]
#        generate-schema.sh --parity archive scratch target compiler [args...]
set -eu
mode=${1:?mode required}
archive=$(realpath "${2:?reference archive required}")
scratch=$(realpath "${3:?scratch required}")
shift 3
if [ "$mode" = --parity ]; then
    target=$(realpath -m "${1:?Cargo target directory required}")
    shift
fi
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
if [ "$mode" = --parity ]; then
    curl --fail --location --retry 3 --silent --show-error --output "$work/nlattr.c" https://raw.githubusercontent.com/gregkh/linux/v6.18.64/lib/nlattr.c
    printf "%s  %s\n" f0f72da82496244583173cd27d46bc0a69113d89a3853adc5247dd24a06aa762 "$work/nlattr.c" | sha256sum --check --status
    awk '/^static const u8 nla_attr_len/{active=1} active && /^\/\*\*$/ {exit} active {print}' "$work/nlattr.c" > "$work/nlattr.inc"
    sed -n '/^static int validate_beacon_head(/,/^\/\* policy for the attributes/p' "$source" > "$work/callbacks.inc"
    sed -n '/^struct nl80211_mlme_event {/,/^};/p; /^static void nl80211_send_mlme_event(/,/^}/p; /^void nl80211_michael_mic_failure(/,/^}/p' "$source" > "$work/notifications.inc"
    tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211-uhr.h > "$work/uhr.h"
    tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
    ieee="$ref/include/linux/ieee80211.h"
    he="$ref/include/linux/ieee80211-he.h"
    s1g="$ref/include/linux/ieee80211-s1g.h"
    eht="$ref/include/linux/ieee80211-eht.h"
    {
        sed -n '/^#define IEEE80211_FCTL_/p; /^#define IEEE80211_FTYPE_/p; /^#define IEEE80211_STYPE_QOS_DATA[[:space:]]/p; /^#define IEEE80211_STYPE_S1G_BEACON[[:space:]]/p; /^struct ieee80211_ext {/,/^}/p; /^struct element {/,/^}/p; /^#define for_each_element(_elem,/,/^$/p; /^static inline bool for_each_element_completed(/,/^}/p; /^static inline bool ieee80211_\(has_a4\|has_order\|is_mgmt\|is_ctl\|is_data\|is_ext\|is_data_qos\)(/,/^}/p' "$ieee"
        sed -n '/^#define IEEE80211_S1G_BCN_/p; /^static inline bool ieee80211_\(is_s1g_beacon\|s1g_has_next_tbtt\|s1g_has_ano\|s1g_has_cssid\)(/,/^}/p; /^static inline size_t$/,/^}/p' "$s1g"
        sed -n '/^unsigned int __attribute_const__ ieee80211_hdrlen(/,/^}/p' "$work/util.c"
        sed -n '/^struct ieee80211_he_cap_elem {/,/^}/p; /^#define IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_\(160MHZ\|80PLUS80_MHZ\)_IN_5G[[:space:]]/p; /^#define IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT[[:space:]]/p; /^#define IEEE80211_PPE_THRES_NSS_\(POS\|MASK\)[[:space:]]/p; /^#define IEEE80211_PPE_THRES_RU_INDEX_BITMASK_MASK[[:space:]]/p; /^#define IEEE80211_PPE_THRES_INFO_PPET_SIZE[[:space:]]/p; /^static inline u8$/ { N; /ieee80211_he_\(mcs_nss_size\|ppe_size\)(/ { :a; N; /\n}/!ba; p; }; }; /^static inline bool ieee80211_he_capa_size_ok(/,/^}/p' "$he"
        sed -n '/^struct ieee80211_eht_mcs_nss_supp_bw {/,/^}/p' "$eht"
        sed -n '/^#define IEEE80211_UHR_OPER_PARAMS_/p; /^#define IEEE80211_UHR_NPCA_PARAMS_DIS_SUBCH_BMAP_PRES[[:space:]]/p; /^#define IEEE80211_UHR_DBE_OPER_DIS_SUBCHANNEL_BITMAP_PRES[[:space:]]/p; /^#define IEEE80211_UHR_MAC_CAP1_DBE_SUPP[[:space:]]/p; /^#define IEEE80211_UHR_MAC_CAP_DBE_EHT_MCS_MAP_/p; /^struct ieee80211_uhr_\(operation\|npca_info\|dps_info\|dbe_info\|p_edca_info\|cap_dbe\|cap_mac\|cap_phy\|cap\) {/,/^}/p; /^static inline bool ieee80211_uhr_\(oper_size_ok\|capa_size_ok\)(/,/^}/p' "$work/uhr.h"
    } > "$work/wireless-helpers.inc"
    "$@" -DPARITY -std=gnu17 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -Wno-sign-compare -I"$work" -c "$here/schema-oracle.c" -o "$work/oracle.o"
else
"$@" -std=c17 -O2 -Wall -Wextra -Werror -I"$work" -c "$here/schema-oracle.c" -o "$work/oracle.o"
fi
"$@" "$work/oracle.o" -o "$work/oracle"
"$work/oracle" uapi > "$work/uapi.rs"
"$work/oracle" schema > "$work/schema.rs"
"$work/oracle" kernel > "$work/genl_policy.inc"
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
    --check|--parity)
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
if [ "$mode" = --parity ]; then
    "$work/oracle" fixtures > "$work/fixtures"
    repo=$(git -C "$here" rev-parse --show-toplevel)
    cd "$repo"
    cargo run --quiet --locked --offline --target-dir "$target" -p wireless-cfg80211 --example nl80211_reference < "$work/fixtures"
fi
