// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::io::{self, Read};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi_assoc::{
        Association, Crypto, Eht, Flags, He, LinkFlags, MAX_BYTES, Mcs, Mlo, Partner, Ppe, Vht,
    },
    wmi_peer::Target,
};
const fn value(s: u32, i: u32) -> u32 {
    s.wrapping_mul(0x9e37_79b9) ^ i.wrapping_mul(0x85eb_ca6b)
}
fn ppe(s: u32, base: u32) -> Ppe {
    Ppe {
        nss_minus_one: s % 8,
        ru_mask: value(s, base) & 31,
        values: core::array::from_fn(|i| value(s, base + u32::try_from(i).unwrap_or_default() + 1)),
    }
}
fn mcs(s: u32, rx: u32, tx: u32) -> [Mcs; 3] {
    core::array::from_fn(|i| {
        let i = u32::try_from(i).unwrap_or_default();
        Mcs {
            rx: value(s, rx + i),
            tx: value(s, tx + i),
        }
    })
}
fn flags(s: u32) -> Flags {
    let source = value(s, 1);
    let bits = [
        Flags::AUTH,
        Flags::QOS,
        Flags::PTK,
        Flags::GTK,
        Flags::HE,
        Flags::APSD,
        Flags::HT,
        Flags::BW40,
        Flags::STBC,
        Flags::LDPC,
        Flags::DYNAMIC_MIMOPS,
        Flags::STATIC_MIMOPS,
        Flags::SPATIAL_MUX,
        Flags::TWT_REQUESTER,
        Flags::TWT_RESPONDER,
        Flags::VHT,
        Flags::BW80,
        Flags::PMF,
        Flags::BW160,
    ];
    let basic = bits.into_iter().enumerate().fold(0, |acc, (i, flag)| {
        if source & (1 << i) != 0 {
            acc | flag
        } else {
            acc
        }
    });
    Flags {
        basic,
        extended: (source >> 19) & 3,
        wme: s & 2 != 0,
        safe_mode: s & 4 != 0,
        association: s & 16 != 0,
        crypto: if s & 8 != 0 {
            Crypto::Host
        } else {
            Crypto::Hardware
        },
    }
}
fn partner(s: u32, i: u32) -> Partner {
    Partner {
        vdev: (s + i + 1) % 256,
        hardware_link: i + 1,
        flags: LinkFlags {
            association: s & (1 << i) != 0,
            primary: s & (1 << (i + 4)) != 0,
            logical: (s & (1 << (i + 8)) != 0).then_some(i + 1),
        },
    }
}
fn compare(
    input: &mut impl Read,
    target: Target,
    p: &Association<'_>,
    s: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut actual = [0; MAX_BYTES];
    let mut expected = [0; MAX_BYTES];
    let mut size = [0; 4];
    input.read_exact(&mut size)?;
    let len = usize::try_from(u32::from_le_bytes(size))?;
    let expected = expected
        .get_mut(..len)
        .ok_or("oracle command length exceeds ABI maximum")?;
    input.read_exact(expected)?;
    let written = p
        .write(target, &mut actual)
        .map_err(|err| format!("{err:?}"))?;
    if written != len {
        return Err(format!("length mismatch {s}: {written} != {len}").into());
    }
    if let Some(i) = expected
        .iter()
        .zip(&actual[..written])
        .position(|(a, b)| a != b)
    {
        return Err(format!(
            "association mismatch {s} mlo={} offset {i}: expected {:02x}, got {:02x}",
            p.mlo.is_some(),
            expected[i],
            actual[i]
        )
        .into());
    }
    Ok(())
}
fn sample(input: &mut impl Read, s: u32) -> Result<(), Box<dyn std::error::Error>> {
    let sb = s.to_le_bytes();
    let target = Target {
        vif: VifTarget {
            radio: Radio {
                boot: BootIdentity {
                    device: NonZeroU64::MIN,
                    generation: NonZeroU64::MIN,
                },
                firmware_pdev: 0,
            },
            vdev: s % 256,
            incarnation: NonZeroU64::MIN,
        },
        address: [2, sb[0], sb[1], 3, 4, 5],
    };
    let legacy: [u8; 128] =
        core::array::from_fn(|i| value(s, u32::try_from(i).unwrap_or_default()).to_le_bytes()[0]);
    let ht: [u8; 128] = core::array::from_fn(|i| {
        value(s, u32::try_from(i).unwrap_or_default() + 128).to_le_bytes()[0]
    });
    let he_mcs = mcs(s, 28, 31);
    let eht_mcs = mcs(s, 34, 37);
    let partners = [partner(s, 0), partner(s, 1), partner(s, 2), partner(s, 3)];
    let mut params = Association {
        new_assoc: s & 1 != 0,
        aid: value(s, 2) & 0x3fff,
        flags: flags(s),
        caps: value(s, 3),
        listen_interval: value(s, 4),
        ht_caps: value(s, 5),
        max_mpdu: value(s, 6),
        mpdu_density: value(s, 7),
        rate_caps: value(s, 8),
        nss: 1 + s % 8,
        vht_caps: value(s, 9),
        phy_mode: value(s, 10),
        bw_rxnss_override: value(s, 11),
        punct_bitmap: value(s, 12),
        min_data_rate: sb[0],
        legacy_rates: &legacy[..usize::try_from(s % 129)?],
        ht_rates: &ht[..usize::try_from((s / 7) % 129)?],
        vht: (s & 32 != 0).then_some(Vht {
            rx_max: value(s, 13),
            tx_max: value(s, 14),
            mcs: Mcs {
                rx: value(s, 15),
                tx: value(s, 16),
            },
        }),
        he: He {
            mac: [value(s, 17), value(s, 18)],
            internal: value(s, 19),
            band_6ghz: value(s, 20),
            operations: value(s, 21),
            phy: [value(s, 22), value(s, 23), value(s, 24)],
            ppe: ppe(s, 40),
            mcs: &he_mcs[..usize::try_from((s / 13) % 4)?],
        },
        eht: Eht {
            mac: [value(s, 58), value(s, 59)],
            phy: [value(s, 25), value(s, 26), value(s, 27)],
            ppe: ppe(s, 49),
            mcs: &eht_mcs[..usize::try_from((s / 17) % 4)?],
            disable_mcs15: s & 64 != 0,
        },
        mlo: Some(Mlo {
            address: [2, 8, 7, 6, 5, 4],
            flags: LinkFlags {
                association: s & 128 != 0,
                primary: s & 256 != 0,
                logical: (s & 512 != 0).then_some(s % 16),
            },
            peer_id: (s & 1024 != 0).then_some(s % 256),
            ieee_link: s % 16,
            eml_cap: u16::try_from(s)?,
            partners: &partners[..usize::try_from((s / 19) % 5)?],
        }),
    };
    compare(input, target, &params, s)?;
    if s < 1024 {
        params.mlo = None;
        compare(input, target, &params, s)?;
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = io::stdin().lock();
    for s in 0..=u32::from(u16::MAX) {
        sample(&mut input, s)?;
    }
    let trailing = input.read(&mut [0])?;
    drop(input);
    if trailing != 0 {
        return Err("trailing records".into());
    }
    Ok(())
}
