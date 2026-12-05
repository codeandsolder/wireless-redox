// SPDX-License-Identifier: GPL-2.0-only
use core::{fmt::Debug, num::NonZeroU64};
use wireless_cfg80211::{
    dispatch::bss,
    inventory::{
        Authority, FrequencyRange, Generations, Profile, Radio, WiphyId,
        capability::{Common, Role},
    },
};

pub const PEER: [u8; 6] = [2, 0, 0, 0, 0, 1];
pub const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 2];
pub const FREQ: u32 = 2_412_000;
pub type TestResult<T = ()> = Result<T, String>;

pub fn checked<T, E: Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}

pub fn wiphys() -> TestResult<[WiphyId; 2]> {
    const RADIO: [Radio<'static>; 1] = [Radio {
        id: NonZeroU64::MIN,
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
    }];
    const PROFILE: Profile<'static> = Profile {
        radios: &RADIO,
        software_roles: 0,
        combinations: &[],
    };
    let second_radio = [Radio {
        id: NonZeroU64::new(2).ok_or("physical")?,
        ..RADIO[0]
    }];
    let second_profile = Profile {
        radios: &second_radio,
        ..PROFILE
    };
    let mut authority = checked(Authority::new(Generations::default(), [None, None], [], []))?;
    let mut registry = authority.registry();
    let first = checked(registry.reserve_wiphy(NonZeroU64::MIN, PROFILE))?;
    checked(registry.publish_wiphy(first))?;
    let second = checked(registry.reserve_wiphy(NonZeroU64::MIN, second_profile))?;
    checked(registry.publish_wiphy(second))?;
    Ok([first, second])
}

pub fn frame(peer: [u8; 6], name: Option<&[u8]>, probe: bool, tsf: u64) -> TestResult<Vec<u8>> {
    let mut frame = vec![0; 36];
    frame[0] = if probe { 0x50 } else { 0x80 };
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&peer);
    frame[16..22].copy_from_slice(&peer);
    frame[24..32].copy_from_slice(&tsf.to_le_bytes());
    frame[32..34].copy_from_slice(&100u16.to_le_bytes());
    frame[34..36].copy_from_slice(&1u16.to_le_bytes());
    if let Some(name) = name {
        frame.push(0);
        frame.push(checked(u8::try_from(name.len()))?);
        frame.extend(name);
    }
    Ok(frame)
}

pub const fn meta(now: u64, frequency_khz: u32) -> bss::Metadata {
    bss::Metadata {
        frequency_khz,
        seen_ms: now,
        boottime_ns: None,
        signal_mbm: Some(-5000),
        chain_dbm: [None; 8],
    }
}

type TestCache = bss::Cache<Vec<u8>, Vec<bss::Slot<Vec<u8>>>>;

pub fn cache(wiphy: WiphyId, capacity: usize) -> TestResult<TestCache> {
    checked(bss::Cache::new(
        wiphy,
        (0..capacity)
            .map(|_| bss::Slot::empty())
            .collect::<Vec<_>>(),
    ))
}
