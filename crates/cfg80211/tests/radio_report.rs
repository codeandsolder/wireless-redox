// SPDX-License-Identifier: GPL-2.0-only
//! Actual split and legacy wiphy report routing over qualified radio profiles.
mod report_wire;
use core::num::{NonZeroU32, NonZeroU64};
use report_wire::{Attr, Test, absent, children, exact, one, parse};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, InterfaceState, Limits, LinkTarget, Policy, ScanChannel, Target,
        replies::{AntennaMasks, Encoding, RadioDetails, Wiphy as Report},
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceId, Link, Namespace, Physical,
        Profile, Radio, Wiphy, WiphyId,
        capability::{Combination, Common, Limit, Limits as RoleLimits, Role},
    },
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const FIRST: Physical = NonZeroU64::MIN.saturating_add(32);
const SECOND: Physical = NonZeroU64::MIN;
const COMMON: Common = Common {
    roles: Role::Station.bit() | Role::Ap.bit(),
    features: 0,
    extended: [0; 4],
    mlo_roles: 0,
    max_links: 1,
    netns: false,
};
fn combination(max: u16) -> Test<Combination> {
    Ok(Combination {
        limits: RoleLimits::new(&[Limit {
            roles: COMMON.roles,
            max,
        }])
        .ok_or("limits")?,
        max_interfaces: max,
        max_channels: 1,
        radar_widths: 0,
        radar_regions: 0,
        beacon_min_gcd: 0,
        beacon_infra_match: false,
    })
}
#[derive(Clone, Copy)]
struct Frontend {
    qualified: bool,
    mask: bool,
    rts: bool,
}
impl Policy for Frontend {
    fn discovery_netdev(&self, _: Namespace, _: NonZeroU32) -> dispatch::DiscoveryNetdev {
        dispatch::DiscoveryNetdev::Missing
    }
    fn supports(&self, _: Option<WiphyId>, _: u8) -> bool {
        false
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits::default()
    }
    fn antenna_masks(&self, _: WiphyId) -> Option<AntennaMasks> {
        self.qualified.then_some(AntennaMasks {
            tx: 0b0101,
            rx: 0b1111,
        })
    }
    fn radio_details(&self, _: WiphyId, id: Physical) -> RadioDetails {
        if id == FIRST {
            RadioDetails {
                antenna_mask: self.mask.then_some(NonZeroU32::MIN.saturating_add(4)),
                rts_threshold: self.rts.then_some(NonZeroU32::MAX),
            }
        } else {
            RadioDetails::default()
        }
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState::default()
    }
    fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        core::iter::empty()
    }
}

fn scalar(attrs: &[Attr<'_>], kind: u16, value: u32) -> Test {
    exact(attrs, kind, &value.to_ne_bytes())
}

fn verify_combination(attr: Attr<'_>, max: u32, large: bool, nested: u16) -> Test {
    assert_eq!(attr.raw, attr.kind() | nested);
    let attrs = children(attr)?;
    let limits = one(&attrs, 1)?;
    assert_eq!(limits.raw, 1 | nested);
    let limits = children(limits)?;
    assert_eq!(limits.len(), 1);
    let limit = one(&limits, 1)?;
    assert_eq!(limit.raw, 1);
    let limit = children(limit)?;
    scalar(&limit, 1, max)?;
    let roles = one(&limit, 2)?;
    assert_eq!(roles.raw, 2);
    let roles = children(roles)?;
    exact(&roles, 2, &[])?;
    exact(&roles, 3, &[])?;
    assert_eq!(roles.len(), 2);
    scalar(&attrs, 2, max)?;
    scalar(&attrs, 4, 1)?;
    absent(&attrs, 3);
    absent(&attrs, 7);
    if large {
        scalar(&attrs, 5, 0)?;
        scalar(&attrs, 6, 0)?;
    } else {
        absent(&attrs, 5);
        absent(&attrs, 6);
    }
    assert_eq!(attrs.len(), if large { 5 } else { 3 });
    Ok(())
}

fn verify_list(attrs: &[Attr<'_>], kind: u16, max: u32, large: bool, nested: u16) -> Test {
    let list = one(attrs, kind)?;
    assert_eq!(list.raw, kind | nested);
    let list = children(list)?;
    assert_eq!(list.len(), 1);
    verify_combination(one(&list, 1)?, max, large, nested)
}

fn verify_radio(
    member: Attr<'_>,
    index: u16,
    ranges: &[(u32, u32)],
    max: u32,
    mask: bool,
    rts: bool,
) -> Test {
    assert_eq!(member.raw, index | 0x8000);
    let attrs = children(member)?;
    scalar(&attrs, 1, u32::from(index))?;
    if mask {
        scalar(&attrs, 4, 5)?;
    } else {
        absent(&attrs, 4);
    }
    if rts {
        scalar(&attrs, 5, u32::MAX)?;
    } else {
        absent(&attrs, 5);
    }
    let freq: Vec<_> = attrs.iter().copied().filter(|a| a.kind() == 2).collect();
    assert_eq!(freq.len(), ranges.len());
    for (attr, &(low, high)) in freq.into_iter().zip(ranges) {
        assert_eq!(attr.raw, 0x8002);
        let attrs = children(attr)?;
        assert_eq!(attrs.len(), 2);
        scalar(&attrs, 1, low)?;
        scalar(&attrs, 2, high)?;
    }
    verify_combination(one(&attrs, 3)?, max, true, 0x8000)?;
    assert_eq!(
        attrs.len(),
        2 + ranges.len() + usize::from(mask) + usize::from(rts)
    );
    Ok(())
}
fn attrs(wire: &[u8], id: WiphyId) -> Test<Vec<Attr<'_>>> {
    assert_eq!(wire.get(..4), Some([3, 1, 0, 0].as_slice()));
    let attrs = parse(&wire[4..], 20)?;
    scalar(&attrs, 1, id.index())?;
    exact(&attrs, 2, b"phy0\0")?;
    scalar(&attrs, 46, 17)?;
    Ok(attrs)
}
fn verify_topology(attrs: &[Attr<'_>], frontend: Frontend) -> Test {
    absent(attrs, 120);
    verify_list(attrs, 332, 5, true, 0x8000)?;
    let topology = one(attrs, 331)?;
    assert_eq!(topology.raw, 0x814b);
    let members = children(topology)?;
    assert_eq!(members.len(), 2);
    // Stable inventory mask order, not the numerical physical IDs.
    assert_eq!(members.iter().map(|a| a.kind()).collect::<Vec<_>>(), [0, 1]);
    verify_radio(
        one(&members, 0)?,
        0,
        &[(2_400_000, 2_500_000), (4_900_000, 5_900_000)],
        2,
        frontend.mask,
        frontend.rts,
    )?;
    verify_radio(
        one(&members, 1)?,
        1,
        &[(5_955_000, 7_115_000)],
        3,
        false,
        false,
    )
}

#[test]
fn split_topology_uses_exact_order_and_legacy_first_member() -> Test {
    let first = [combination(2)?];
    let second = [combination(3)?];
    let aggregate = [combination(5)?];
    let ranges = [
        FrequencyRange {
            low: 2_400_000,
            high: 2_500_000,
        },
        FrequencyRange {
            low: 4_900_000,
            high: 5_900_000,
        },
        FrequencyRange {
            low: 5_955_000,
            high: 7_115_000,
        },
    ];
    let radios = [
        Radio {
            id: FIRST,
            common: COMMON,
            frequencies: &ranges[..2],
            combinations: &first,
        },
        Radio {
            id: SECOND,
            common: COMMON,
            frequencies: &ranges[2..],
            combinations: &second,
        },
    ];
    let profile = Profile {
        radios: &radios,
        software_roles: 0,
        combinations: &aggregate,
    };
    let mut inv = check(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [] as [Option<Interface>; 0],
        [None::<Link>; 0],
    ))?;
    let mut reg = inv.registry();
    let id = check(reg.reserve_wiphy(NonZeroU64::MIN, profile))?;
    check(reg.publish_wiphy(id))?;
    let report = Report {
        id,
        name: b"phy0",
        generation: 17,
        profile: &profile,
        limits: Limits::default(),
        bands: &[],
    };
    assert_eq!(report.sections(), 2);
    for (qualified, mask, rts) in [
        (false, false, false),
        (true, false, true),
        (false, true, false),
        (true, true, true),
    ] {
        let frontend = Frontend {
            qualified,
            mask,
            rts,
        };
        let mut out = [0xa5; 4096];
        for section in [None, Some(0), Some(1)] {
            let n = check(report.encode(section, &frontend, Encoding::new(&mut out, 0, false)))?;
            let wire_attrs = attrs(&out[..n], id)?;
            if section == Some(1) {
                verify_topology(&wire_attrs, frontend)?;
            } else {
                verify_list(&wire_attrs, 120, 2, section.is_some(), 0)?;
                absent(&wire_attrs, 331);
                absent(&wire_attrs, 332);
                if qualified {
                    scalar(&wire_attrs, 113, 5)?;
                    scalar(&wire_attrs, 114, 15)?;
                } else {
                    absent(&wire_attrs, 113);
                    absent(&wire_attrs, 114);
                }
            }
            verify_retry(&report, section, frontend, &out[..n])?;
        }
        let mut scratch = [0xa5; 4096];
        assert_eq!(
            report.encode(Some(2), &frontend, Encoding::new(&mut scratch, 0, false)),
            Err(dispatch::Error::INVALID)
        );
        assert_eq!(scratch, [0xa5; 4096]);
        verify_single(&report, &radios[..1], &first, frontend)?;
    }
    Ok(())
}

fn verify_single(
    report: &Report<'_, Profile<'_>>,
    radios: &[Radio<'_>],
    combinations: &[Combination],
    frontend: Frontend,
) -> Test {
    let profile = Profile {
        radios,
        software_roles: 0,
        combinations,
    };
    let single = Report {
        profile: &profile,
        ..*report
    };
    let mut out = [0xa5; 4096];
    assert_eq!(single.sections(), 1);
    let n = check(single.encode(Some(0), &frontend, Encoding::new(&mut out, 0, false)))?;
    let wire_attrs = attrs(&out[..n], report.id)?;
    absent(&wire_attrs, 331);
    absent(&wire_attrs, 332);
    verify_list(&wire_attrs, 120, 2, true, 0)
}

fn verify_retry(
    report: &Report<'_, Profile<'_>>,
    section: Option<usize>,
    frontend: Frontend,
    expected: &[u8],
) -> Test {
    let n = expected.len();
    for capacity in 0..n {
        let mut scratch = [0xa5; 4096];
        assert_eq!(
            report.encode(
                section,
                &frontend,
                Encoding::new(&mut scratch[..capacity], 0, false)
            ),
            Err(dispatch::Error::MESSAGE_SIZE)
        );
        assert_eq!(&scratch[..4], &[0xa5; 4]);
        assert!(scratch[capacity..].iter().all(|&b| b == 0xa5));
        assert_eq!(
            check(report.encode(
                section,
                &frontend,
                Encoding::new(&mut scratch[..n], 0, false)
            ))?,
            n
        );
        assert_eq!(&scratch[..n], expected);
    }
    Ok(())
}

#[test]
fn radio_mask_bounds_are_enforced_at_inventory_admission() -> Test {
    let range = [FrequencyRange {
        low: 2_400_000,
        high: 2_500_000,
    }];
    let radios: Vec<_> = (0..33)
        .map(|i| Radio {
            id: NonZeroU64::MIN.saturating_add(i),
            common: COMMON,
            frequencies: &range,
            combinations: &[],
        })
        .collect();
    let mut inv = check(Authority::new(
        Generations::default(),
        [const { None::<Wiphy<Profile<'_>>> }; 2],
        [] as [Option<Interface>; 0],
        [None::<Link>; 0],
    ))?;
    let mut reg = inv.registry();
    let profile = Profile {
        radios: &radios,
        software_roles: 0,
        combinations: &[],
    };
    assert!(reg.reserve_wiphy(NonZeroU64::MIN, profile).is_err());
    let id = check(reg.reserve_wiphy(
        NonZeroU64::MIN,
        Profile {
            radios: &radios[..32],
            ..profile
        },
    ))?;
    check(reg.publish_wiphy(id))?;
    let profile = Profile {
        radios: &radios[..32],
        ..profile
    };
    let report = Report {
        id,
        name: b"phy0",
        generation: 17,
        profile: &profile,
        limits: Limits::default(),
        bands: &[],
    };
    let frontend = Frontend {
        qualified: false,
        mask: false,
        rts: false,
    };
    let mut wire = [0xa5; 4096];
    let n = check(report.encode(Some(1), &frontend, Encoding::new(&mut wire, 0, false)))?;
    let wire_attrs = attrs(&wire[..n], id)?;
    let members = children(one(&wire_attrs, 331)?)?;
    assert_eq!(members.len(), 32);
    for index in 0u16..32 {
        let member = one(&members, index)?;
        assert_eq!(member.raw, index | 0x8000);
        let fields = children(member)?;
        scalar(&fields, 1, u32::from(index))?;
        let range = children(one(&fields, 2)?)?;
        scalar(&range, 1, 2_400_000)?;
        scalar(&range, 2, 2_500_000)?;
        assert_eq!(fields.len(), 2);
    }
    Ok(())
}

#[test]
fn repeated_radio_alternatives_and_disjoint_role_budgets_survive_report() -> Test {
    let split_budget = Combination {
        limits: RoleLimits::new(&[
            Limit {
                roles: Role::Station.bit(),
                max: 1,
            },
            Limit {
                roles: Role::Ap.bit(),
                max: 3,
            },
        ])
        .ok_or("role budgets")?,
        max_interfaces: 4,
        max_channels: 1,
        radar_widths: 4,
        radar_regions: 2,
        beacon_min_gcd: 25,
        beacon_infra_match: true,
    };
    let first = [combination(2)?, split_budget];
    let aggregate = [combination(5)?, split_budget];
    let range = [FrequencyRange {
        low: 4_900_000,
        high: 5_900_000,
    }];
    let radios = [
        Radio {
            id: FIRST,
            common: COMMON,
            frequencies: &range,
            combinations: &first,
        },
        Radio {
            id: SECOND,
            common: COMMON,
            frequencies: &range,
            combinations: &[],
        },
    ];
    let profile = Profile {
        radios: &radios,
        software_roles: 0,
        combinations: &aggregate,
    };
    let mut inv = check(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [] as [Option<Interface>; 0],
        [None::<Link>; 0],
    ))?;
    let mut reg = inv.registry();
    let id = check(reg.reserve_wiphy(NonZeroU64::MIN, profile))?;
    check(reg.publish_wiphy(id))?;
    let report = Report {
        id,
        name: b"phy0",
        generation: 17,
        profile: &profile,
        limits: Limits::default(),
        bands: &[],
    };
    let frontend = Frontend {
        qualified: false,
        mask: false,
        rts: false,
    };
    let mut wire = [0xa5; 4096];
    let n = check(report.encode(Some(1), &frontend, Encoding::new(&mut wire, 0, false)))?;
    let wire_attrs = attrs(&wire[..n], id)?;
    let members = children(one(&wire_attrs, 331)?)?;
    let first = children(one(&members, 0)?)?;
    let alternatives: Vec<_> = first.iter().copied().filter(|a| a.kind() == 3).collect();
    assert_eq!(alternatives.len(), 2);
    let [base, special] = alternatives.as_slice() else {
        return Err("missing physical alternatives".into());
    };
    verify_combination(*base, 2, true, 0x8000)?;
    verify_split_budget(*special)?;
    absent(&children(one(&members, 1)?)?, 3);
    let aggregate = children(one(&wire_attrs, 332)?)?;
    assert_eq!(aggregate.len(), 2);
    verify_combination(one(&aggregate, 1)?, 5, true, 0x8000)?;
    verify_split_budget(one(&aggregate, 2)?)?;
    Ok(())
}

fn verify_split_budget(attr: Attr<'_>) -> Test {
    assert_eq!(attr.raw, attr.kind() | 0x8000);
    let attrs = children(attr)?;
    let limits = one(&attrs, 1)?;
    assert_eq!(limits.raw, 0x8001);
    let limits = children(limits)?;
    assert_eq!(limits.len(), 2);
    for (entry, role, max) in [(1, 2, 1u32), (2, 3, 3u32)] {
        let attr = one(&limits, entry)?;
        assert_eq!(attr.raw, entry);
        let limit = children(attr)?;
        assert_eq!(limit.len(), 2);
        scalar(&limit, 1, max)?;
        let roles = one(&limit, 2)?;
        assert_eq!(roles.raw, 2);
        let roles = children(roles)?;
        assert_eq!(roles.len(), 1);
        exact(&roles, role, &[])?;
    }
    scalar(&attrs, 2, 4)?;
    exact(&attrs, 3, &[])?;
    scalar(&attrs, 4, 1)?;
    scalar(&attrs, 5, 4)?;
    scalar(&attrs, 6, 2)?;
    scalar(&attrs, 7, 25)?;
    assert_eq!(attrs.len(), 7);
    Ok(())
}

#[test]
fn discovery_only_wiphy_reports_closed_physical_channels_without_roles() -> Test {
    use wireless_cfg80211::{
        dispatch::replies::{Band, Frequency, FrequencyFlags},
        nl80211::uapi as u,
    };
    let range = [FrequencyRange {
        low: 5_150_000,
        high: 5_350_000,
    }];
    let radios = [Radio {
        id: FIRST,
        common: Common { roles: 0, ..COMMON },
        frequencies: &range,
        combinations: &[],
    }];
    let profile = Profile {
        radios: &radios,
        software_roles: 0,
        combinations: &[],
    };
    let mut inv = check(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [] as [Option<Interface>; 0],
        [None::<Link>; 0],
    ))?;
    let mut reg = inv.registry();
    let id = check(reg.reserve_wiphy(NonZeroU64::MIN, profile))?;
    check(reg.publish_wiphy(id))?;
    let frequencies = [Frequency {
        khz: 5_260_000,
        power: 0,
        flags: FrequencyFlags::DISABLED,
        psd_dbm_mhz: None,
        dfs_state: None,
        cac_ms: None,
    }];
    let bands = [Band {
        index: u::NL80211_BAND_5GHZ,
        frequencies: &frequencies,
        rates: &[],
        capabilities: &[],
        roles: &[],
    }];
    let report = Report {
        id,
        name: b"phy0",
        generation: 17,
        profile: &profile,
        limits: Limits::default(),
        bands: &bands,
    };
    let mut wire = [0; 4096];
    let frontend = Frontend {
        qualified: false,
        mask: false,
        rts: false,
    };
    let n = check(report.encode(None, &frontend, Encoding::new(&mut wire, 0, false)))?;
    let fields = attrs(&wire[..n], id)?;
    assert!(children(one(&fields, u::NL80211_ATTR_SUPPORTED_IFTYPES)?)?.is_empty());
    assert!(children(one(&fields, u::NL80211_ATTR_INTERFACE_COMBINATIONS)?)?.is_empty());
    let bands = children(one(&fields, u::NL80211_ATTR_WIPHY_BANDS)?)?;
    let band = children(one(&bands, u::NL80211_BAND_5GHZ)?)?;
    absent(&band, u::NL80211_BAND_ATTR_IFTYPE_DATA);
    let freqs = children(one(&band, u::NL80211_BAND_ATTR_FREQS)?)?;
    let frequency = children(one(&freqs, 1)?)?;
    scalar(&frequency, u::NL80211_FREQUENCY_ATTR_FREQ, 5260)?;
    exact(&frequency, u::NL80211_FREQUENCY_ATTR_DISABLED, &[])?;
    scalar(&frequency, u::NL80211_FREQUENCY_ATTR_MAX_TX_POWER, 0)?;
    absent(&frequency, u::NL80211_FREQUENCY_ATTR_DFS_STATE);
    Ok(())
}
