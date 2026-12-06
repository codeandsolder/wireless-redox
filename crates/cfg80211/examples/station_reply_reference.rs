// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use std::io::{self, Write};
use wireless_cfg80211::{
    dispatch::replies::{
        ByteCount, Capability, Counters, Encoding, LinkRate, Station, StationInfo,
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceRegistration, InterfaceView,
        Link, Profile, Radio, Selector, Wiphy,
        capability::{Common, Role},
    },
    nl80211::uapi as u,
};

type Test<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn interfaces() -> Test<[InterfaceView; 2]> {
    let ns = NonZeroU64::MIN;
    let profile = Profile {
        radios: &[Radio {
            id: ns,
            common: Common {
                roles: Role::Station.bit() | Role::Nan.bit(),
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
    let mut authority = check(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [const { None::<Interface> }; 2],
        [None::<Link>; 1],
    ))?;
    let mut reg = authority.registry();
    let wiphy = check(reg.reserve_wiphy(ns, profile))?;
    check(reg.publish_wiphy(wiphy))?;
    let mut create = |role, ifindex| {
        let id = check(reg.reserve_interface(
            wiphy,
            InterfaceRegistration {
                role,
                address: [2, 0, 0, 0, 0, 1],
                radio: ns,
            },
        ))?;
        if let Some(ifindex) = ifindex {
            check(reg.bind_ifindex(ns, id, ifindex))?;
        }
        check(reg.publish_interface(id))?;
        check(reg.resolve(
            ns,
            Selector {
                wdev: Some(id.wire().get()),
                ..Selector::default()
            },
        ))
    };
    Ok([
        create(Role::Station, NonZeroU32::new(7))?,
        create(Role::Nan, None)?,
    ])
}
const fn field(kind: u16, bytes: &'static [u8]) -> Capability<'static> {
    Capability { kind, bytes }
}
const HT: [Capability<'static>; 3] = [
    field(u::NL80211_RATE_INFO_40_MHZ_WIDTH, &[]),
    field(u::NL80211_RATE_INFO_MCS, &[7]),
    field(u::NL80211_RATE_INFO_SHORT_GI, &[]),
];
const VHT: [Capability<'static>; 3] = [
    field(u::NL80211_RATE_INFO_80_MHZ_WIDTH, &[]),
    field(u::NL80211_RATE_INFO_VHT_MCS, &[9]),
    field(u::NL80211_RATE_INFO_VHT_NSS, &[2]),
];
const HE: [Capability<'static>; 5] = [
    field(u::NL80211_RATE_INFO_HE_MCS, &[7]),
    field(u::NL80211_RATE_INFO_HE_NSS, &[2]),
    field(u::NL80211_RATE_INFO_HE_GI, &[1]),
    field(u::NL80211_RATE_INFO_HE_DCM, &[0]),
    field(u::NL80211_RATE_INFO_HE_RU_ALLOC, &[3]),
];
const EHT: [Capability<'static>; 4] = [
    field(u::NL80211_RATE_INFO_320_MHZ_WIDTH, &[]),
    field(u::NL80211_RATE_INFO_EHT_MCS, &[13]),
    field(u::NL80211_RATE_INFO_EHT_NSS, &[2]),
    field(u::NL80211_RATE_INFO_EHT_GI, &[2]),
];
const EHT_RU: [Capability<'static>; 4] = [
    field(u::NL80211_RATE_INFO_EHT_MCS, &[9]),
    field(u::NL80211_RATE_INFO_EHT_NSS, &[2]),
    field(u::NL80211_RATE_INFO_EHT_GI, &[0]),
    field(u::NL80211_RATE_INFO_EHT_RU_ALLOC, &[5]),
];
const fn rate(f: u32) -> LinkRate<'static> {
    LinkRate {
        bitrate: Some([0, 1, 65_535, 65_536, 120_000][(f % 5) as usize]),
        fields: match f % 6 {
            0 => &[],
            1 => &HT,
            2 => &VHT,
            3 => &HE,
            4 => &EHT,
            _ => &EHT_RU,
        },
    }
}
const fn bytes(mode: u8, value: u64) -> Option<ByteCount> {
    match mode {
        0 => None,
        1 => {
            let [a, b, c, d, _, _, _, _] = value.to_le_bytes();
            Some(ByteCount::Narrow(u32::from_le_bytes([a, b, c, d])))
        }
        _ => Some(ByteCount::Wide(value)),
    }
}
fn info(f: u32, rx: u8, tx: u8) -> StationInfo<'static> {
    let mask = match f {
        0 => 0,
        1 => 0xffff,
        _ => f.wrapping_mul(0x9e37_79b9) >> 16,
    };
    let valid = |bit: u32| mask & (1u32 << bit) != 0u32;
    StationInfo {
        connected_seconds: valid(0).then_some(17),
        inactive_ms: valid(1).then_some(42),
        assoc_at: valid(2).then_some(0x1122_3344_5566_7788),
        signal_dbm: valid(5).then_some(-42),
        signal_avg_dbm: valid(6).then_some(-51),
        tx_rate: valid(7).then_some(rate(f)),
        rx_rate: valid(8).then_some(rate(f + 2)),
        expected_throughput: valid(13).then_some(1_234_567),
        flags: valid(14).then_some((0x5a, 0x12)),
        counters: Counters {
            rx_bytes: bytes(rx, 0x1234_5678_abcd_ef01),
            tx_bytes: bytes(tx, 0xabcd_ef01_2345_6789),
            rx_duration: valid(3).then_some(0x1_2345_6789),
            tx_duration: valid(4).then_some(0xa_bcde_f012),
            rx_packets: valid(9).then_some(123),
            tx_packets: valid(10).then_some(456),
            tx_retries: valid(11).then_some(7),
            tx_failed: valid(12).then_some(2),
            rx_dropped: valid(15).then_some(0x1_2345_6789),
        },
    }
}
fn emit(output: &mut impl Write, report: &Station<'_>) -> Test {
    for offset in [0, 4] {
        for align in [false, true] {
            for deleted in [false, true] {
                let mut wire = [0; 512];
                let len = check(report.encode(deleted, Encoding::new(&mut wire, offset, align)))?;
                for b in &wire[..len] {
                    check(write!(output, "{b:02x}"))?;
                }
                check(writeln!(output))?;
            }
        }
    }
    Ok(())
}
fn main() -> Test {
    let interfaces = interfaces()?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    for f in 0..128 {
        for rx in 0..3 {
            for tx in 0..3 {
                for interface in interfaces {
                    emit(
                        &mut out,
                        &Station {
                            interface,
                            peer: [2, 0, 0, 0, 0, 21],
                            generation: 37,
                            info: info(f, rx, tx),
                        },
                    )?;
                }
            }
        }
    }
    check(out.flush())
}
