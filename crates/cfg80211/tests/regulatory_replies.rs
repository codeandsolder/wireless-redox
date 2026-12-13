// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::{Error, replies::*},
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceRegistration, InterfaceView,
        Link, Profile, Radio, Selector, Wiphy,
        capability::{Common, Role},
    },
    nl80211::{Multicast, uapi as u},
    regulatory::{Classes, DfsRegion, Limits, PowerClass, Restrictions, Rule, Source},
};

type TestResult<T = ()> = Result<T, String>;
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn interface() -> TestResult<InterfaceView> {
    let ns = NonZeroU64::MIN;
    let profile = Profile {
        radios: &[Radio {
            id: ns,
            common: Common {
                roles: Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: true,
            },
            frequencies: &[FrequencyRange {
                low: 2_400_000,
                high: 2_500_000,
            }],
            combinations: &[],
        }],
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = checked(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [None::<Interface>; 1],
        [None::<Link>; 1],
    ))?;
    let mut registry = authority.registry();
    let wiphy = checked(registry.reserve_wiphy(ns, profile))?;
    checked(registry.publish_wiphy(wiphy))?;
    let id = checked(registry.reserve_interface(
        wiphy,
        InterfaceRegistration {
            role: Role::Station,
            address: [2, 0, 0, 0, 0, 1],
            radio: ns,
        },
    ))?;
    checked(registry.bind_ifindex(ns, id, NonZeroU32::MIN))?;
    checked(registry.publish_interface(id))?;
    checked(registry.resolve(
        ns,
        Selector {
            wdev: Some(id.wire().get()),
            ..Selector::default()
        },
    ))
}

#[derive(Debug)]
struct Attr<'a> {
    kind: u16,
    payload: &'a [u8],
    offset: usize,
}

fn attrs(mut data: &[u8], mut offset: usize) -> TestResult<Vec<Attr<'_>>> {
    let mut result = Vec::new();
    while !data.is_empty() {
        let header = data.get(..4).ok_or("short attribute")?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let padded = length.next_multiple_of(4);
        let kind = u16::from_ne_bytes([header[2], header[3]]);
        let payload = data.get(4..length).ok_or("bad attribute length")?;
        result.push(Attr {
            kind,
            payload,
            offset: offset + 4,
        });
        data = data.get(padded..).ok_or("short padding")?;
        offset += padded;
    }
    Ok(result)
}
fn kinds(attrs: &[Attr<'_>]) -> Vec<u16> {
    attrs.iter().map(|a| a.kind).collect()
}

fn payload<'a>(fields: &[Attr<'a>], kind: u16) -> TestResult<&'a [u8]> {
    let mut matches = fields.iter().filter(|field| field.kind == kind);
    let value = matches.next().ok_or("missing attribute")?.payload;
    assert!(matches.next().is_none(), "duplicate attribute {kind}");
    Ok(value)
}
fn assert_kinds(fields: &[Attr<'_>], expected: &[u16]) {
    let mut actual = kinds(fields);
    let mut expected = expected.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[test]
fn regulatory_change_reports_effective_domain_and_all_namespaces() -> TestResult {
    let wiphy = interface()?.id.wiphy();
    let mut bytes = [0; 128];
    for (alpha2, intersect, kind) in [
        (*b"00", true, 1),
        (*b"99", true, 2),
        (*b"98", false, 3),
        (*b"PL", true, 3),
        (*b"PL", false, 0),
    ] {
        for device in [
            None,
            Some(RegDevice {
                wiphy,
                self_managed: true,
            }),
        ] {
            let event = checked(
                RegChange {
                    command: RegChangeCommand::Wiphy,
                    initiator: RegInitiator::CountryIe,
                    alpha2,
                    intersect,
                    device,
                }
                .event(Encoding::new(&mut bytes, 0, false)),
            )?;
            assert_eq!(
                event.destination,
                Destination::AllNamespaces(Multicast::Regulatory)
            );
            assert_eq!(bytes[0], u::NL80211_CMD_WIPHY_REG_CHANGE);
            let fields = attrs(&bytes[4..event.length], 20)?;
            assert_eq!(payload(&fields, u::NL80211_ATTR_REG_INITIATOR)?, [3]);
            assert_eq!(payload(&fields, u::NL80211_ATTR_REG_TYPE)?, [kind]);
            let mut expected = vec![u::NL80211_ATTR_REG_INITIATOR, u::NL80211_ATTR_REG_TYPE];
            if kind == 0 {
                expected.push(u::NL80211_ATTR_REG_ALPHA2);
                assert_eq!(payload(&fields, u::NL80211_ATTR_REG_ALPHA2)?, b"PL\0");
            }
            if device.is_some() {
                assert_eq!(
                    payload(&fields, u::NL80211_ATTR_WIPHY)?,
                    wiphy.index().to_ne_bytes()
                );
                assert_eq!(
                    payload(&fields, u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?,
                    []
                );
                expected.extend([
                    u::NL80211_ATTR_WIPHY,
                    u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG,
                ]);
            }
            assert_kinds(&fields, &expected);
        }
    }
    Ok(())
}

#[test]
fn domain_reply_scope_values_signed_psd_and_rule_indices() -> TestResult {
    let wiphy = interface()?.id.wiphy();
    let rule = RegRule {
        flags: 1 << 20,
        start_khz: 5_000_000,
        end_khz: 5_080_000,
        bandwidth: RegBandwidth::Explicit(checked(NonZeroU32::new(40_000).ok_or("bandwidth"))?),
        gain_mbi: 600,
        eirp_mbm: 2300,
        cac_ms: 60_000,
        psd_dbm_mhz: Some(-17),
    };
    let rules = [
        rule,
        RegRule {
            flags: 0,
            start_khz: 5_100_000,
            end_khz: 5_180_000,
            gain_mbi: 400,
            eirp_mbm: 1800,
            cac_ms: 0,
            psd_dbm_mhz: None,
            ..rule
        },
    ];
    let mut bytes = [0; 512];
    let private = RegScope::Private(RegDevice {
        wiphy,
        self_managed: true,
    });
    let cases: [(RegScope, RegReply, &[u16]); 5] = [
        (
            RegScope::Global { cell_hint: true },
            RegReply::Single,
            &[u::NL80211_ATTR_USER_REG_HINT_TYPE],
        ),
        (
            RegScope::Global { cell_hint: true },
            RegReply::Dump,
            &[u::NL80211_ATTR_USER_REG_HINT_TYPE],
        ),
        (RegScope::Inherited(wiphy), RegReply::Single, &[]),
        (private, RegReply::Single, &[u::NL80211_ATTR_WIPHY]),
        (
            private,
            RegReply::Dump,
            &[
                u::NL80211_ATTR_WIPHY,
                u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG,
            ],
        ),
    ];
    for (scope, mode, scope_fields) in cases {
        let domain = RegDomain {
            alpha2: *b"PL",
            dfs_region: DfsRegion::Etsi,
            rules: &rules,
            scope,
        };
        let len = checked(domain.encode(mode, Encoding::new(&mut bytes, 0, false)))?;
        let fields = attrs(&bytes[4..len], 20)?;
        let mut expected = vec![
            u::NL80211_ATTR_REG_ALPHA2,
            u::NL80211_ATTR_DFS_REGION,
            u::NL80211_ATTR_REG_RULES,
        ];
        expected.extend(scope_fields);
        assert_kinds(&fields, &expected);
        for &kind in scope_fields {
            match kind {
                u::NL80211_ATTR_WIPHY => {
                    assert_eq!(payload(&fields, kind)?, wiphy.index().to_ne_bytes());
                }
                u::NL80211_ATTR_USER_REG_HINT_TYPE => {
                    assert_eq!(payload(&fields, kind)?, 1_u32.to_ne_bytes());
                }
                u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG => assert_eq!(payload(&fields, kind)?, []),
                _ => return Err("unrecognized scope field in fixture".into()),
            }
        }
        verify_rule_body(&fields)?;
    }
    let invalid = [RegRule {
        psd_dbm_mhz: None,
        ..rule
    }];
    assert_eq!(
        RegDomain {
            alpha2: *b"PL",
            dfs_region: DfsRegion::Unset,
            rules: &invalid,
            scope: RegScope::Global { cell_hint: false }
        }
        .encode(RegReply::Single, Encoding::new(&mut bytes, 0, false)),
        Err(Error::INVALID)
    );
    Ok(())
}

fn verify_rule_body(fields: &[Attr<'_>]) -> TestResult {
    let alpha = fields
        .iter()
        .find(|f| f.kind == u::NL80211_ATTR_REG_ALPHA2)
        .ok_or("alpha2")?;
    assert_eq!(alpha.payload, b"PL\0");
    let nest = fields
        .iter()
        .find(|f| f.kind == u::NL80211_ATTR_REG_RULES)
        .ok_or("rules")?;
    let records = attrs(nest.payload, nest.offset)?;
    assert_eq!(kinds(&records), [0, 1]);
    assert_eq!(payload(fields, u::NL80211_ATTR_DFS_REGION)?, [2]);
    for (index, expected) in [
        (
            0,
            [1 << 20, 5_000_000, 5_080_000, 40_000, 600, 2300, 60_000],
        ),
        (1, [0, 5_100_000, 5_180_000, 40_000, 400, 1800, 0]),
    ] {
        let record = &records[index];
        let fields = attrs(record.payload, record.offset)?;
        let kinds = [
            u::NL80211_ATTR_REG_RULE_FLAGS,
            u::NL80211_ATTR_FREQ_RANGE_START,
            u::NL80211_ATTR_FREQ_RANGE_END,
            u::NL80211_ATTR_FREQ_RANGE_MAX_BW,
            u::NL80211_ATTR_POWER_RULE_MAX_ANT_GAIN,
            u::NL80211_ATTR_POWER_RULE_MAX_EIRP,
            u::NL80211_ATTR_DFS_CAC_TIME,
        ];
        for (kind, expected) in kinds.into_iter().zip(expected) {
            assert_eq!(payload(&fields, kind)?, u32::to_ne_bytes(expected));
        }
        if index == 0 {
            assert_eq!(fields.len(), 8);
            assert_eq!(
                payload(&fields, u::NL80211_ATTR_POWER_RULE_PSD)?,
                (-17i8).to_ne_bytes()
            );
        } else {
            assert_eq!(fields.len(), 7);
        }
    }
    Ok(())
}

#[test]
fn automatic_bandwidth_preserves_nonzero_original() -> TestResult {
    let rule = Rule {
        start_khz: 5_000_000,
        end_khz: 5_080_000,
        max_bw_khz: 0,
        auto_bw: true,
        classes: Classes::one(PowerClass::Legacy),
        restrictions: Restrictions::NONE,
        limits: Limits::default(),
        cac_ms: 0,
        wmm: None,
    };
    let rules = [
        rule,
        Rule {
            start_khz: 5_080_000,
            end_khz: 5_160_000,
            max_bw_khz: 40_000,
            ..rule
        },
    ];
    let source = Source::ordered(&rules);
    assert_eq!(
        checked(RegBandwidth::from_source(source, 0, PowerClass::Legacy))?.khz(),
        160_000
    );
    assert_eq!(
        checked(RegBandwidth::from_source(source, 1, PowerClass::Legacy))?.khz(),
        40_000
    );
    Ok(())
}

#[test]
fn multipart_offsets_align_nested_and_outer_u64_fields() -> TestResult {
    let report = Station {
        interface: interface()?,
        peer: [2, 0, 0, 0, 0, 2],
        generation: 7,
        mlo: None,
        info: StationInfo {
            counters: Counters {
                rx_bytes: Some(ByteCount::Wide(u64::MAX)),
                tx_duration: Some(99),
                ..Counters::default()
            },
            ..StationInfo::default()
        },
    };
    let mut bytes = [0; 512];
    for start in [0, 4, 8, 124] {
        let n = checked(report.encode(false, false, Encoding::new(&mut bytes, start, true)))?;
        let fields = attrs(&bytes[4..n], start + 20)?;
        let wdev = fields
            .iter()
            .find(|a| a.kind == u::NL80211_ATTR_WDEV)
            .ok_or("wdev")?;
        assert_eq!(wdev.offset % 8, 0);
        let mut actual: Vec<_> = fields
            .iter()
            .filter(|a| a.kind != u::NL80211_ATTR_PAD)
            .map(|a| a.kind)
            .collect();
        let mut expected = [
            u::NL80211_ATTR_IFINDEX,
            u::NL80211_ATTR_WDEV,
            u::NL80211_ATTR_MAC,
            u::NL80211_ATTR_GENERATION,
            u::NL80211_ATTR_STA_INFO | (1 << 15),
        ];
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
        assert_eq!(wdev.payload, report.interface.id.wire().get().to_ne_bytes());
        assert_eq!(
            payload(&fields, u::NL80211_ATTR_IFINDEX)?,
            1_u32.to_ne_bytes()
        );
        assert_eq!(payload(&fields, u::NL80211_ATTR_MAC)?, report.peer);
        assert_eq!(
            payload(&fields, u::NL80211_ATTR_GENERATION)?,
            7_u32.to_ne_bytes()
        );
        let info = fields
            .iter()
            .find(|a| a.kind == u::NL80211_ATTR_STA_INFO | (1 << 15))
            .ok_or("sta info")?;
        let info = attrs(info.payload, info.offset)?;
        for (kind, value) in [
            (u::NL80211_STA_INFO_RX_BYTES64, u64::MAX),
            (u::NL80211_STA_INFO_TX_DURATION, 99),
        ] {
            let field = info.iter().find(|a| a.kind == kind).ok_or("u64 field")?;
            assert_eq!(field.offset % 8, 0);
            assert_eq!(field.payload, value.to_ne_bytes());
        }
    }
    assert_eq!(
        report.encode(false, false, Encoding::new(&mut bytes, 2, true)),
        Err(Error::INVALID)
    );
    assert_eq!(
        report.encode(
            false,
            false,
            Encoding::new(&mut bytes, usize::MAX - 3, true)
        ),
        Err(Error::MESSAGE_SIZE)
    );
    Ok(())
}

fn normalized_domain_fixture() -> [Rule; 3] {
    [
        Rule {
            start_khz: 5_590_000,
            end_khz: 5_650_000,
            max_bw_khz: 40_000,
            auto_bw: true,
            classes: Classes::one(PowerClass::Legacy),
            restrictions: Restrictions::DFS
                .union(Restrictions::NO_IR)
                .union(Restrictions::NO_HT40_MINUS)
                .union(Restrictions::NO_160)
                .union(Restrictions::NO_EHT),
            limits: Limits {
                eirp_mbm: Some(2300),
                antenna_gain_mbi: Some(600),
                psd_mbm_mhz: None,
                conducted_mbm: Some(1200),
            },
            cac_ms: 600_000,
            wmm: None,
        },
        Rule {
            start_khz: 5_945_000,
            end_khz: 6_425_000,
            max_bw_khz: 320_000,
            auto_bw: true,
            classes: Classes::one(PowerClass::Lpi),
            restrictions: Restrictions::INDOOR.union(Restrictions::NO_CLIENT),
            limits: Limits {
                eirp_mbm: Some(2300),
                antenna_gain_mbi: None,
                psd_mbm_mhz: Some(-1601),
                conducted_mbm: None,
            },
            cac_ms: 0,
            wmm: None,
        },
        Rule {
            start_khz: 6_500_000,
            end_khz: 6_600_000,
            max_bw_khz: 0,
            auto_bw: false,
            classes: Classes::one(PowerClass::Lpi),
            restrictions: Restrictions::NONE,
            limits: Limits::default(),
            cac_ms: 0,
            wmm: None,
        },
    ]
}

#[test]
fn normalized_domain_reports_original_ceiling_not_channel_permission() -> TestResult {
    let source_rules = normalized_domain_fixture();
    let source = Source::ordered(&source_rules);
    let rules = [
        checked(RegRule::from_source(source, 0, PowerClass::Legacy))?.ok_or("DFS rule")?,
        checked(RegRule::from_source(source, 1, PowerClass::Lpi))?.ok_or("indoor rule")?,
    ];
    assert!(checked(RegRule::from_source(source, 2, PowerClass::Lpi))?.is_none());
    assert!(RegRule::from_source(source, 1, PowerClass::Vlp).is_err());
    let mut bytes = [0; 512];
    let wiphy = interface()?.id.wiphy();
    let domain = RegDomain {
        alpha2: *b"PL",
        dfs_region: DfsRegion::Etsi,
        rules: &rules,
        scope: RegScope::Private(RegDevice {
            wiphy,
            self_managed: true,
        }),
    };
    let len = checked(domain.encode(RegReply::Dump, Encoding::new(&mut bytes, 0, false)))?;
    let fields = attrs(&bytes[4..len], 20)?;
    assert_eq!(
        payload(&fields, u::NL80211_ATTR_WIPHY)?,
        wiphy.index().to_ne_bytes()
    );
    assert_eq!(
        payload(&fields, u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?,
        []
    );
    let nest = fields
        .iter()
        .find(|f| f.kind == u::NL80211_ATTR_REG_RULES)
        .ok_or("rules")?;
    let records = attrs(nest.payload, nest.offset)?;
    assert_eq!(kinds(&records), [0, 1]);
    // Linux UAPI flag values and exact source units; no fabricated
    // NO_IR on indoor-only spectrum and no conducted-power substitution.
    let first = attrs(records[0].payload, records[0].offset)?;
    assert_eq!(
        payload(&first, u::NL80211_ATTR_REG_RULE_FLAGS)?,
        0x0009_2890_u32.to_ne_bytes()
    );
    assert_eq!(
        payload(&first, u::NL80211_ATTR_FREQ_RANGE_MAX_BW)?,
        40_000_u32.to_ne_bytes()
    );
    assert_eq!(
        payload(&first, u::NL80211_ATTR_POWER_RULE_MAX_EIRP)?,
        2300_u32.to_ne_bytes()
    );
    assert_eq!(
        payload(&first, u::NL80211_ATTR_DFS_CAC_TIME)?,
        600_000_u32.to_ne_bytes()
    );
    let second = attrs(records[1].payload, records[1].offset)?;
    assert_eq!(
        payload(&second, u::NL80211_ATTR_REG_RULE_FLAGS)?,
        0x0010_0808_u32.to_ne_bytes()
    );
    assert_eq!(
        payload(&second, u::NL80211_ATTR_FREQ_RANGE_MAX_BW)?,
        320_000_u32.to_ne_bytes()
    );
    assert_eq!(
        payload(&second, u::NL80211_ATTR_POWER_RULE_PSD)?,
        (-17_i8).to_ne_bytes()
    );
    Ok(())
}
