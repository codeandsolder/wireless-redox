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

#[test]
fn regulatory_change_uses_original_precedence_and_all_namespaces() -> TestResult {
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
            assert_eq!(fields[0].kind, u::NL80211_ATTR_REG_INITIATOR);
            assert_eq!(fields[0].payload, [3]);
            assert_eq!(fields[1].kind, u::NL80211_ATTR_REG_TYPE);
            assert_eq!(fields[1].payload, [kind]);
            let mut expected = vec![u::NL80211_ATTR_REG_INITIATOR, u::NL80211_ATTR_REG_TYPE];
            if kind == 0 {
                expected.push(u::NL80211_ATTR_REG_ALPHA2);
                assert_eq!(fields[2].payload, b"PL\0");
            }
            if device.is_some() {
                expected.extend([
                    u::NL80211_ATTR_WIPHY,
                    u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG,
                ]);
            }
            assert_eq!(kinds(&fields), expected);
        }
    }
    Ok(())
}

#[test]
fn domain_reply_scope_order_signed_psd_and_rule_indices() -> TestResult {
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
            psd_dbm_mhz: None,
            ..rule
        },
    ];
    let mut bytes = [0; 512];
    let body = [
        u::NL80211_ATTR_REG_ALPHA2,
        u::NL80211_ATTR_DFS_REGION,
        u::NL80211_ATTR_REG_RULES,
    ];
    for (scope, mode, before, after) in [
        (
            RegScope::Global { cell_hint: true },
            RegReply::Single,
            vec![u::NL80211_ATTR_USER_REG_HINT_TYPE],
            vec![],
        ),
        (
            RegScope::Global { cell_hint: true },
            RegReply::Dump,
            vec![],
            vec![u::NL80211_ATTR_USER_REG_HINT_TYPE],
        ),
        (RegScope::Inherited(wiphy), RegReply::Single, vec![], vec![]),
        (
            RegScope::Private(RegDevice {
                wiphy,
                self_managed: true,
            }),
            RegReply::Single,
            vec![u::NL80211_ATTR_WIPHY],
            vec![],
        ),
        (
            RegScope::Private(RegDevice {
                wiphy,
                self_managed: true,
            }),
            RegReply::Dump,
            vec![],
            vec![
                u::NL80211_ATTR_WIPHY,
                u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG,
            ],
        ),
    ] {
        let domain = RegDomain {
            alpha2: *b"PL",
            dfs_region: DfsRegion::Etsi,
            rules: &rules,
            scope,
        };
        let len = checked(domain.encode(mode, Encoding::new(&mut bytes, 0, false)))?;
        let fields = attrs(&bytes[4..len], 20)?;
        let mut expected = before;
        expected.extend(body);
        expected.extend(after);
        assert_eq!(kinds(&fields), expected);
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
    let first = attrs(records[0].payload, records[0].offset)?;
    assert_eq!(first.len(), 8);
    assert_eq!(first[7].kind, u::NL80211_ATTR_POWER_RULE_PSD);
    assert_eq!(first[7].payload, (-17i8).to_ne_bytes());
    assert_eq!(attrs(records[1].payload, records[1].offset)?.len(), 7);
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
        let n = checked(report.encode(false, Encoding::new(&mut bytes, start, true)))?;
        let fields = attrs(&bytes[4..n], start + 20)?;
        let wdev = fields
            .iter()
            .find(|a| a.kind == u::NL80211_ATTR_WDEV)
            .ok_or("wdev")?;
        assert_eq!(wdev.offset % 8, 0);
        assert_eq!(
            fields
                .iter()
                .filter(|a| a.kind != u::NL80211_ATTR_PAD)
                .map(|a| a.kind)
                .collect::<Vec<_>>(),
            [
                u::NL80211_ATTR_IFINDEX,
                u::NL80211_ATTR_WDEV,
                u::NL80211_ATTR_MAC,
                u::NL80211_ATTR_GENERATION,
                u::NL80211_ATTR_STA_INFO | (1 << 15)
            ]
        );
        let info = fields
            .iter()
            .find(|a| a.kind == u::NL80211_ATTR_STA_INFO | (1 << 15))
            .ok_or("sta info")?;
        let info = attrs(info.payload, info.offset)?;
        for kind in [
            u::NL80211_STA_INFO_RX_BYTES64,
            u::NL80211_STA_INFO_TX_DURATION,
        ] {
            let field = info.iter().find(|a| a.kind == kind).ok_or("u64 field")?;
            assert_eq!(field.offset % 8, 0);
        }
    }
    assert_eq!(
        report.encode(false, Encoding::new(&mut bytes, 2, true)),
        Err(Error::INVALID)
    );
    assert_eq!(
        report.encode(false, Encoding::new(&mut bytes, usize::MAX - 3, true)),
        Err(Error::MESSAGE_SIZE)
    );
    Ok(())
}
