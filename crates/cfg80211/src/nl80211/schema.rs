// SPDX-License-Identifier: GPL-2.0-only
//! Generated family policy and command registration; do not edit.
use super::{
    decoder::{Check, Custom, Feature, Kind, Operation, Permission, PolicySet, Rule, Validation},
    uapi,
};
const fn rule(kind: Kind, len: u16, check: Check) -> Rule {
    Rule { kind, len, check }
}
const UNSPEC: Rule = rule(Kind::Unspecified, 0, Check::None);
pub(super) static NL80211_FTM_RESPONDER_POLICY: PolicySet = PolicySet {
    id: 1,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Binary, 255, Check::None),
        rule(Kind::Binary, 255, Check::None),
    ],
};
pub(super) static NL80211_PMSR_FTM_REQ_ATTR_POLICY: PolicySet = PolicySet {
    id: 2,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 4)),
        rule(Kind::Unsigned(1), 0, Check::Max(15)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(15)),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Max(255)),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
    ],
};
pub(super) static NL80211_PMSR_REQ_DATA_POLICY: PolicySet = PolicySet {
    id: 3,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(
            Kind::Nested(Some(&NL80211_PMSR_FTM_REQ_ATTR_POLICY)),
            23,
            Check::None,
        ),
    ],
};
pub(super) static NL80211_PMSR_REQ_ATTR_POLICY: PolicySet = PolicySet {
    id: 4,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(
            Kind::Nested(Some(&NL80211_PMSR_REQ_DATA_POLICY)),
            1,
            Check::None,
        ),
        rule(Kind::Flag, 0, Check::None),
    ],
};
pub(super) static NL80211_PMSR_PEER_ATTR_POLICY: PolicySet = PolicySet {
    id: 5,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Binary, 0, Check::Range(6, 6)),
        rule(Kind::Nested(Some(&NL80211_POLICY)), 382, Check::None),
        rule(
            Kind::Nested(Some(&NL80211_PMSR_REQ_ATTR_POLICY)),
            2,
            Check::None,
        ),
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Max(1)),
    ],
};
pub(super) static NL80211_PMSR_ATTR_POLICY: PolicySet = PolicySet {
    id: 6,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Reject, 0, Check::None),
        rule(
            Kind::NestedArray(&NL80211_PMSR_PEER_ATTR_POLICY),
            5,
            Check::None,
        ),
        UNSPEC,
        UNSPEC,
    ],
};
pub(super) static HE_OBSS_PD_POLICY: PolicySet = PolicySet {
    id: 7,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Range(1, 20)),
        rule(Kind::Unsigned(1), 0, Check::Range(1, 20)),
        rule(Kind::Unsigned(1), 0, Check::Range(1, 20)),
        rule(Kind::Binary, 0, Check::Range(8, 8)),
        rule(Kind::Binary, 0, Check::Range(8, 8)),
        rule(Kind::Unsigned(1), 0, Check::None),
    ],
};
pub(super) static HE_BSS_COLOR_POLICY: PolicySet = PolicySet {
    id: 8,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Range(1, 63)),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
    ],
};
pub(super) static NL80211_TXATTR_POLICY: PolicySet = PolicySet {
    id: 9,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Binary, 32, Check::None),
        rule(Kind::Binary, 77, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(16, 16)),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Binary, 0, Check::Range(16, 16)),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 2)),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 2)),
        rule(Kind::Binary, 0, Check::Range(32, 32)),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 2)),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 4)),
    ],
};
pub(super) static NL80211_TID_CONFIG_ATTR_POLICY: PolicySet = PolicySet {
    id: 10,
    strict_start: 0,
    rules: &[
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::Range(1, 255)),
        rule(Kind::Unsigned(1), 0, Check::Max(1)),
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::Max(1)),
        rule(Kind::Unsigned(1), 0, Check::Max(1)),
        rule(Kind::Unsigned(1), 0, Check::Max(1)),
        rule(Kind::Unsigned(1), 0, Check::Max(2)),
        rule(Kind::Nested(Some(&NL80211_TXATTR_POLICY)), 10, Check::None),
    ],
};
pub(super) static NL80211_FILS_DISCOVERY_POLICY: PolicySet = PolicySet {
    id: 11,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Max(10000)),
        rule(Kind::Unsigned(4), 0, Check::Max(10000)),
        rule(Kind::Binary, 0, Check::Range(42, 2304)),
    ],
};
pub(super) static NL80211_UNSOL_BCAST_PROBE_RESP_POLICY: PolicySet = PolicySet {
    id: 12,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Max(20)),
        rule(Kind::Binary, 2304, Check::None),
    ],
};
pub(super) static SAR_SPECS_POLICY: PolicySet = PolicySet {
    id: 13,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Signed(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        UNSPEC,
    ],
};
pub(super) static SAR_POLICY: PolicySet = PolicySet {
    id: 14,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Max(1)),
        rule(Kind::NestedArray(&SAR_SPECS_POLICY), 4, Check::None),
    ],
};
pub(super) static NL80211_SCS_DESC_POLICY: PolicySet = PolicySet {
    id: 15,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::Max(2)),
        rule(Kind::Unsigned(1), 0, Check::Max(7)),
        rule(Kind::Binary, 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Binary, 0, Check::Range(6, 6)),
    ],
};
pub(super) static NL80211_MSCS_DESC_POLICY: PolicySet = PolicySet {
    id: 16,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Max(2)),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(7)),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        rule(Kind::Binary, 0, Check::Range(6, 6)),
        rule(Kind::Flag, 0, Check::None),
    ],
};
pub(super) static NL80211_MBSSID_CONFIG_POLICY: PolicySet = PolicySet {
    id: 17,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Min(2)),
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 14)),
    ],
};
pub(super) static NL80211_STA_WME_POLICY: PolicySet = PolicySet {
    id: 18,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
    ],
};
pub(super) static NL80211_S1G_SHORT_BEACON: PolicySet = PolicySet {
    id: 19,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Binary, 2304, Check::Custom(Custom::Beacon)),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Ie)),
    ],
};
pub(super) static NL80211_NAN_BAND_CONF_POLICY: PolicySet = PolicySet {
    id: 20,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Max(5)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Signed(1), 0, Check::Min(-59)),
        rule(Kind::Signed(1), 0, Check::Min(-74)),
        rule(Kind::Unsigned(1), 0, Check::Max(5)),
        rule(Kind::Flag, 0, Check::None),
    ],
};
pub(super) static NL80211_NAN_PEER_MAP_POLICY: PolicySet = PolicySet {
    id: 21,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::Max(15)),
        rule(Kind::Binary, 0, Check::Range(32, 32)),
    ],
};
pub(super) static NL80211_NAN_CONF_POLICY: PolicySet = PolicySet {
    id: 22,
    strict_start: 0,
    rules: &[
        UNSPEC,
        rule(Kind::Binary, 6, Check::Custom(Custom::NanCluster)),
        rule(Kind::Binary, 2304, Check::None),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Ie)),
        rule(
            Kind::NestedArray(&NL80211_NAN_BAND_CONF_POLICY),
            6,
            Check::None,
        ),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::Range(50, 512)),
        rule(Kind::Unsigned(1), 0, Check::Range(50, 200)),
        rule(Kind::Flag, 0, Check::None),
    ],
};
pub(super) static NL80211_POLICY: PolicySet = PolicySet {
    id: 23,
    strict_start: 279,
    rules: &[
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::NulString, 19, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::NulString, 15, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Max(14)),
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        rule(Kind::Binary, 32, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(7)),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 16, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Beacon)),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Ie)),
        rule(Kind::Unsigned(2), 0, Check::Range(1, 2007)),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Binary, 32, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Binary, 32, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(2)),
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(26, 26)),
        UNSPEC,
        rule(Kind::Binary, 0, Check::Range(2, 3)),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Binary, 32, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Ie)),
        UNSPEC,
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Binary, 2304, Check::None),
        rule(Kind::Binary, 32, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Max(3)),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 2)),
        rule(Kind::Binary, 0, Check::WarnLong(8, 8)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(2), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 7)),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 0, Check::WarnLong(16, 16)),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Range(0, 1)),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(6)),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 2)),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Ie)),
        rule(Kind::Binary, 2304, Check::Custom(Custom::Ie)),
        rule(Kind::Nested(Some(&NL80211_STA_WME_POLICY)), 2, Check::None),
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Binary, 2304, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unspecified, 26, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 0, Check::Min(4)),
        rule(Kind::Binary, 0, Check::WarnLong(12, 12)),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(127)),
        rule(Kind::Unsigned(1), 0, Check::Max(1)),
        rule(Kind::Unsigned(4), 0, Check::Range(1, 3)),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unspecified, 12, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Binary, 2304, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::Max(5000)),
        rule(Kind::Unsigned(2), 0, Check::Range(1, 2007)),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 0, Check::Min(2)),
        rule(Kind::Binary, 0, Check::Range(2, 253)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 0, Check::Range(16, 58)),
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        rule(Kind::Unsigned(4), 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Binary, 0, Check::None),
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(15)),
        rule(Kind::Unsigned(1), 0, Check::Max(7)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Max(1)),
        UNSPEC,
        UNSPEC,
        rule(Kind::Unspecified, 24, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::Range(1, 2007)),
        rule(Kind::Unsigned(1), 0, Check::Min(1)),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 64, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(32, 32)),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(6, 6)),
        rule(Kind::Signed(1), 0, Check::None),
        rule(Kind::Unspecified, 2, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 16, Check::None),
        rule(Kind::Binary, 253, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Binary, 64, Check::None),
        rule(Kind::Binary, 0, Check::WarnLong(2, 2)),
        rule(Kind::Binary, 64, Check::None),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Binary, 0, Check::Range(16, 16)),
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 2_147_483_647)),
        rule(Kind::Binary, 54, Check::Custom(Custom::He)),
        rule(
            Kind::Nested(Some(&NL80211_FTM_RESPONDER_POLICY)),
            3,
            Check::None,
        ),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Min(1)),
        rule(
            Kind::Nested(Some(&NL80211_PMSR_ATTR_POLICY)),
            7,
            Check::None,
        ),
        rule(Kind::Unsigned(2), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 2)),
        rule(Kind::Signed(2), 0, Check::None),
        rule(Kind::Binary, 128, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Nested(Some(&HE_OBSS_PD_POLICY)), 6, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Range(1, 60)),
        rule(Kind::Unsigned(1), 0, Check::Range(4, 15)),
        rule(Kind::Unsigned(2), 0, Check::Range(1, 4094)),
        rule(Kind::Nested(Some(&HE_BSS_COLOR_POLICY)), 3, Check::None),
        UNSPEC,
        rule(
            Kind::NestedArray(&NL80211_TID_CONFIG_ATTR_POLICY),
            13,
            Check::None,
        ),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Min(1)),
        rule(Kind::Unsigned(1), 0, Check::Range(1, 100)),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 999)),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 999)),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Binary, 0, Check::Range(2, 2)),
        rule(
            Kind::Nested(Some(&NL80211_FILS_DISCOVERY_POLICY)),
            3,
            Check::None,
        ),
        rule(
            Kind::Nested(Some(&NL80211_UNSOL_BCAST_PROBE_RESP_POLICY)),
            2,
            Check::None,
        ),
        rule(Kind::Binary, 0, Check::Range(15, 15)),
        rule(Kind::Binary, 0, Check::Range(15, 15)),
        rule(Kind::Unsigned(1), 0, Check::Range(1, 3)),
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Nested(Some(&SAR_POLICY)), 2, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Nested(Some(&NL80211_POLICY)), 382, Check::None),
        rule(
            Kind::Nested(Some(&NL80211_MBSSID_CONFIG_POLICY)),
            6,
            Check::None,
        ),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 0, Check::Range(13, 51)),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::NestedArray(&NL80211_POLICY), 382, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Range(0, 14)),
        rule(Kind::Binary, 0, Check::Range(6, 6)),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Reject, 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Range(0, 65535)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Nested(None), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Binary, 0, Check::Range(16, 16)),
        rule(Kind::Binary, 0, Check::Range(16, 16)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Binary, 128, Check::Custom(Custom::Selectors)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::Min(2)),
        rule(
            Kind::Nested(Some(&NL80211_S1G_SHORT_BEACON)),
            2,
            Check::None,
        ),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Nested(Some(&NL80211_NAN_CONF_POLICY)), 8, Check::None),
        UNSPEC,
        UNSPEC,
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Flag, 0, Check::None),
        rule(Kind::Binary, 255, Check::Custom(Custom::UhrCapability)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 0, Check::Custom(Custom::UhrOperation)),
        rule(Kind::Nested(Some(&NL80211_POLICY)), 382, Check::None),
        rule(Kind::Binary, 0, Check::Range(6, 6)),
        rule(Kind::Binary, 0, Check::Range(32, 32)),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Binary, 0, Check::Custom(Custom::NanAvailability)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        rule(Kind::Binary, 0, Check::Range(6, 6)),
        rule(Kind::Binary, 0, Check::Custom(Custom::NanUlw)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(1), 0, Check::None),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(
            Kind::NestedArray(&NL80211_NAN_PEER_MAP_POLICY),
            2,
            Check::None,
        ),
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::None),
        rule(Kind::Unsigned(4), 0, Check::Range(0, 65535)),
        rule(Kind::Flag, 0, Check::None),
        UNSPEC,
        UNSPEC,
        UNSPEC,
        UNSPEC,
        rule(Kind::Unsigned(4), 0, Check::Min(1)),
        rule(Kind::Unsigned(2), 0, Check::Min(1)),
        rule(Kind::Unsigned(4), 0, Check::Range(1, 65535)),
        rule(Kind::Unsigned(4), 0, Check::Range(1, 16_777_215)),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::NestedArray(&NL80211_SCS_DESC_POLICY), 7, Check::None),
        rule(
            Kind::Nested(Some(&NL80211_MSCS_DESC_POLICY)),
            7,
            Check::None,
        ),
        rule(Kind::Unsigned(2), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
        rule(Kind::Unsigned(8), 0, Check::None),
    ],
};
static OPERATIONS: [Option<Operation>; uapi::NL80211_CMD_MAX as usize + 1] = {
    let mut ops = [None; uapi::NL80211_CMD_MAX as usize + 1];
    ops[uapi::NL80211_CMD_GET_WIPHY as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_STATION as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_WIPHY as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_INTERFACE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_INTERFACE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NEW_INTERFACE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_INTERFACE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_KEY as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_KEY as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NEW_KEY as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_KEY as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_BEACON as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_START_AP as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_STOP_AP as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_STATION as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NEW_STATION as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_STATION as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_MPATH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_MPP as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_MPATH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NEW_MPATH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_MPATH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_BSS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_REG as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_REG as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Crda,
    });
    ops[uapi::NL80211_CMD_REQ_SET_REG as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_RELOAD_REGDB as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_MESH_CONFIG as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_MESH_CONFIG as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_TRIGGER_SCAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ABORT_SCAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_SCAN as usize] = Some(Operation {
        doit: None,
        dumpit: Some(Validation::Unchecked),
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_START_SCHED_SCAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_STOP_SCHED_SCAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_AUTHENTICATE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ASSOCIATE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEAUTHENTICATE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DISASSOCIATE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_JOIN_IBSS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_LEAVE_IBSS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_TESTMODE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::NamespaceAdmin,
        feature: Feature::Testmode,
    });
    ops[uapi::NL80211_CMD_CONNECT as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_UPDATE_CONNECT_PARAMS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DISCONNECT as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_WIPHY_NETNS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_SURVEY as usize] = Some(Operation {
        doit: None,
        dumpit: Some(Validation::Unchecked),
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_PMKSA as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_PMKSA as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_FLUSH_PMKSA as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_REMAIN_ON_CHANNEL as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_CANCEL_REMAIN_ON_CHANNEL as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_TX_BITRATE_MASK as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_REGISTER_FRAME as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_FRAME as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_FRAME_WAIT_CANCEL as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_POWER_SAVE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_POWER_SAVE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_CQM as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_CHANNEL as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_JOIN_MESH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_LEAVE_MESH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_JOIN_OCB as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_LEAVE_OCB as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_WOWLAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::None,
        feature: Feature::PowerManagement,
    });
    ops[uapi::NL80211_CMD_SET_WOWLAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::PowerManagement,
    });
    ops[uapi::NL80211_CMD_SET_REKEY_OFFLOAD as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_TDLS_MGMT as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_TDLS_OPER as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_UNEXPECTED_FRAME as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_PROBE_CLIENT as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_REGISTER_BEACONS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_NOACK_MAP as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_START_P2P_DEVICE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_STOP_P2P_DEVICE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_START_NAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_STOP_NAN as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ADD_NAN_FUNCTION as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_NAN_FUNCTION as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_CHANGE_NAN_CONFIG as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_START_PD as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_STOP_PD as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_MCAST_RATE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_MAC_ACL as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_RADAR_DETECT as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_PROTOCOL_FEATURES as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_UPDATE_FT_IES as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_CRIT_PROTOCOL_START as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_CRIT_PROTOCOL_STOP as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_COALESCE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_COALESCE as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_CHANNEL_SWITCH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_VENDOR as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: Some(Validation::Unchecked),
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_QOS_MAP as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_SCS as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_MSCS as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ADD_TX_TS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_TX_TS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_TDLS_CHANNEL_SWITCH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_TDLS_CANCEL_CHANNEL_SWITCH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_MULTICAST_TO_UNICAST as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_PMK as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_DEL_PMK as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_EXTERNAL_AUTH as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_CONTROL_PORT_FRAME as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_GET_FTM_RESPONDER_STATS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::None,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_PEER_MEASUREMENT_START as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NOTIFY_RADAR as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_UPDATE_OWE_INFO as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_PROBE_MESH_LINK as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_TID_CONFIG as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_SAR_SPECS as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_COLOR_CHANGE_REQUEST as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_FILS_AAD as usize] = Some(Operation {
        doit: Some(Validation::Liberal),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ADD_LINK as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_REMOVE_LINK as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ADD_LINK_STA as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_MODIFY_LINK_STA as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_REMOVE_LINK_STA as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_HW_TIMESTAMP as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_SET_TID_TO_LINK_MAPPING as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ADV_TTLM_REQUEST as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_ASSOC_MLO_RECONF as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_EPCS_CFG as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::NamespaceAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NAN_SET_LOCAL_SCHED as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops[uapi::NL80211_CMD_NAN_SET_PEER_SCHED as usize] = Some(Operation {
        doit: Some(Validation::Strict),
        dumpit: None,
        permission: Permission::GlobalAdmin,
        feature: Feature::Always,
    });
    ops
};
pub(super) fn operation(command: u8) -> Option<Operation> {
    OPERATIONS.get(usize::from(command)).copied().flatten()
}
