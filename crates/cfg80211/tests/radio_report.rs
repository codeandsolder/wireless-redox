// SPDX-License-Identifier: GPL-2.0-only
//! Actual split and legacy wiphy report routing over qualified radio profiles.
use core::num::{NonZeroU32, NonZeroU64};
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
    nl80211::{
        decoder::{Attribute, AttributeIter},
        uapi as u,
    },
};

type Test<T = ()> = Result<T, String>;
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
struct Frontend {
    qualified: bool,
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
        if self.qualified && id == FIRST {
            RadioDetails {
                antenna_mask: NonZeroU32::new(0b0101),
                rts_threshold: NonZeroU32::new(u32::MAX),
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

fn field(bytes: &[u8], kind: u16) -> Test<Attribute<'_>> {
    AttributeIter::new(bytes, 0)
        .find(|a| a.kind() == kind)
        .ok_or_else(|| format!("missing attribute {kind}"))
}
fn missing(bytes: &[u8], kind: u16) -> bool {
    AttributeIter::new(bytes, 0).all(|a| a.kind() != kind)
}
fn number(bytes: &[u8], kind: u16) -> Test<u32> {
    field(bytes, kind)?
        .u32()
        .ok_or_else(|| format!("invalid u32 {kind}"))
}
fn maximum(bytes: &[u8], kind: u16) -> Test<u32> {
    let list = field(bytes, kind)?;
    number(
        field(list.bytes(), 1)?.bytes(),
        u::NL80211_IFACE_COMB_MAXNUM,
    )
}
fn verify_members(attrs: &[u8], ranges: &[FrequencyRange]) -> Test {
    let topology = field(attrs, u::NL80211_ATTR_WIPHY_RADIOS)?;
    assert_eq!(topology.raw_type(), u::NL80211_ATTR_WIPHY_RADIOS | 0x8000);
    let mut members = AttributeIter::new(topology.bytes(), 0);
    let a = members.next().ok_or("first member")?;
    let b = members.next().ok_or("second member")?;
    assert!(members.next().is_none());
    assert_eq!(a.raw_type(), 0x8000);
    assert_eq!(b.raw_type(), 0x8001);
    assert_eq!(number(a.bytes(), u::NL80211_WIPHY_RADIO_ATTR_INDEX)?, 0);
    assert_eq!(number(b.bytes(), u::NL80211_WIPHY_RADIO_ATTR_INDEX)?, 1);
    assert_eq!(
        number(a.bytes(), u::NL80211_WIPHY_RADIO_ATTR_ANTENNA_MASK)?,
        5
    );
    assert_eq!(
        number(a.bytes(), u::NL80211_WIPHY_RADIO_ATTR_RTS_THRESHOLD)?,
        u32::MAX
    );
    assert!(missing(b.bytes(), u::NL80211_WIPHY_RADIO_ATTR_ANTENNA_MASK));
    let freq: Vec<_> = AttributeIter::new(a.bytes(), 0)
        .filter(|f| f.kind() == u::NL80211_WIPHY_RADIO_ATTR_FREQ_RANGE)
        .collect();
    assert_eq!(freq.len(), 2);
    for (actual, expected) in freq.into_iter().zip(ranges) {
        assert_eq!(
            number(actual.bytes(), u::NL80211_WIPHY_RADIO_FREQ_ATTR_START)?,
            expected.low
        );
        assert_eq!(
            number(actual.bytes(), u::NL80211_WIPHY_RADIO_FREQ_ATTR_END)?,
            expected.high
        );
    }
    assert_eq!(
        number(
            field(b.bytes(), u::NL80211_WIPHY_RADIO_ATTR_INTERFACE_COMBINATION)?.bytes(),
            u::NL80211_IFACE_COMB_MAXNUM
        )?,
        3
    );
    Ok(())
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
    let frontend = Frontend { qualified: true };
    assert_eq!(report.sections(), 2);
    let mut out = [0; 4096];
    for section in [None, Some(0)] {
        let n = check(report.encode(section, &frontend, Encoding::new(&mut out, 0, false)))?;
        let attrs = &out[4..n];
        assert_eq!(maximum(attrs, u::NL80211_ATTR_INTERFACE_COMBINATIONS)?, 2);
        assert!(missing(attrs, u::NL80211_ATTR_WIPHY_RADIOS));
        assert_eq!(number(attrs, u::NL80211_ATTR_WIPHY_ANTENNA_AVAIL_TX)?, 5);
        assert_eq!(number(attrs, u::NL80211_ATTR_WIPHY_ANTENNA_AVAIL_RX)?, 15);
        let comb = field(
            field(attrs, u::NL80211_ATTR_INTERFACE_COMBINATIONS)?.bytes(),
            1,
        )?;
        assert_eq!(
            missing(comb.bytes(), u::NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS),
            section.is_none()
        );
    }
    let n = check(report.encode(Some(1), &frontend, Encoding::new(&mut out, 0, false)))?;
    let attrs = &out[4..n];
    assert!(missing(attrs, u::NL80211_ATTR_INTERFACE_COMBINATIONS));
    assert_eq!(
        maximum(attrs, u::NL80211_ATTR_WIPHY_INTERFACE_COMBINATIONS)?,
        5
    );
    verify_members(attrs, &ranges[..2])?;
    assert_eq!(
        report.encode(Some(2), &frontend, Encoding::new(&mut out, 0, false)),
        Err(dispatch::Error::INVALID)
    );
    let unknown = Frontend { qualified: false };
    let n = check(report.encode(Some(0), &unknown, Encoding::new(&mut out, 0, false)))?;
    assert!(missing(&out[4..n], u::NL80211_ATTR_WIPHY_ANTENNA_AVAIL_TX));
    let single = Profile {
        radios: &radios[..1],
        software_roles: 0,
        combinations: &first,
    };
    let single = Report {
        profile: &single,
        ..report
    };
    assert_eq!(single.sections(), 1);
    let n = check(single.encode(Some(0), &frontend, Encoding::new(&mut out, 0, false)))?;
    assert!(missing(&out[4..n], u::NL80211_ATTR_WIPHY_RADIOS));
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
    Ok(())
}
