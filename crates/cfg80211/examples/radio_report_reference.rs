// SPDX-License-Identifier: GPL-2.0-only
//! Byte-for-byte parity with the extracted original C radio encoders.
use core::num::{NonZeroU32, NonZeroU64};
use std::io::{self, Write};
use wireless_cfg80211::{
    dispatch::replies::{RadioDetails, append_radio_topology},
    inventory::{
        FrequencyRange, Profile, Radio,
        capability::{Combination, Common, Limit, Limits, Role},
    },
    nl80211::Attributes,
};

type Test<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const RANGES: [[(u32, u32); 3]; 3] = [
    [
        (2_400_000, 2_484_000),
        (4_900_000, 5_350_000),
        (5_470_000, 5_895_000),
    ],
    [
        (5_150_000, 5_350_000),
        (5_470_000, 5_895_000),
        (5_955_000, 7_115_000),
    ],
    [
        (5_955_000, 6_415_000),
        (6_435_000, 6_875_000),
        (6_895_000, 7_115_000),
    ],
];
const LIMITS: [Limit; 3] = [
    Limit {
        max: 2,
        roles: Role::Station.bit(),
    },
    Limit {
        max: 8,
        roles: Role::Ap.bit() | Role::P2pGo.bit(),
    },
    Limit {
        max: 1,
        roles: Role::P2pDevice.bit(),
    },
];
const COMMON: Common = Common {
    roles: Role::Station.bit() | Role::Ap.bit() | Role::P2pGo.bit() | Role::P2pDevice.bit(),
    features: 0,
    extended: [0; 4],
    mlo_roles: 0,
    max_links: 1,
    netns: false,
};

fn combination(i: usize, mask: u32, profile: usize) -> Test<Combination> {
    Ok(Combination {
        limits: Limits::new(&LIMITS[..=(profile + i) % 3]).ok_or("limits")?,
        beacon_infra_match: (mask >> i) & 1 != 0,
        max_channels: 1 + check(u32::try_from(i))?,
        max_interfaces: 2 + check(u16::try_from(i))?,
        radar_widths: if mask & 8 != 0 { 1 << (i + 1) } else { 0 },
        radar_regions: if mask & 16 != 0 { 1 << i } else { 0 },
        beacon_min_gcd: if mask & 32 != 0 {
            50 + check(u32::try_from(i))?
        } else {
            0
        },
    })
}

fn fixture(n: usize, mask: u32, shape: usize, out: &mut impl Write) -> Test {
    let comb = [
        combination(0, mask, shape)?,
        combination(1, mask, shape)?,
        combination(2, mask, shape)?,
    ];
    let ranges = RANGES.map(|r| r.map(|(low, high)| FrequencyRange { low, high }));
    let radios = [0usize, 1, 2].map(|i| Radio {
        id: NonZeroU64::MIN.saturating_add(i as u64),
        common: COMMON,
        frequencies: &ranges[i][..=(shape + 2 * i) % 3],
        combinations: &comb[..(shape + i) % 3],
    });
    let profile = Profile {
        radios: &radios[..n],
        software_roles: 0,
        combinations: &comb[..shape % 3],
    };
    let details = |id: NonZeroU64| {
        let i = id.get() - 1;
        RadioDetails {
            antenna_mask: if mask & 1 != 0 {
                NonZeroU32::new(3 << (2 * i))
            } else {
                None
            },
            rts_threshold: if mask & 2 != 0 {
                NonZeroU32::new(if i == 0 { 2347 } else { u32::MAX })
            } else {
                None
            },
        }
    };
    let mut buffer = [0u8; 8192];
    let mut attrs = Attributes::new(&mut buffer);
    check(append_radio_topology(&mut attrs, &profile, details))?;
    let len = attrs.len();
    check(write!(out, "{n} {mask} {shape} {len} "))?;
    for byte in &buffer[..len] {
        check(write!(out, "{byte:02x}"))?;
    }
    // A preexisting attribute remains intact on every rejected capacity,
    // including failure in the global combinations after the radio nest.
    for cap in 0..len {
        let mut attrs = Attributes::new(&mut buffer[..cap + 8]);
        check(attrs.u32(1, 0xdead_beef))?;
        if append_radio_topology(&mut attrs, &profile, details).is_ok() || attrs.len() != 8 {
            return Err(format!(
                "nontransactional failure at {n} {mask} {shape} {cap}"
            ));
        }
        if buffer[..2] != 8u16.to_ne_bytes()
            || buffer[2..4] != 1u16.to_ne_bytes()
            || buffer[4..8] != 0xdead_beefu32.to_ne_bytes()
        {
            return Err("preexisting attribute corrupted".into());
        }
    }
    check(writeln!(out, " {len}"))
}
fn main() -> Test {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for n in 0..=3 {
        for mask in 0..64 {
            for shape in 0..6 {
                fixture(n, mask, shape, &mut out)?;
            }
        }
    }
    check(out.flush())
}
