// SPDX-License-Identifier: GPL-2.0-only
//! Emit deterministic differential fixtures for original Linux regulatory C.

use std::io::{self, Write};
use wireless_cfg80211::regulatory::{
    ChannelDef, Classes, Edca, Limits, PowerClass, Restrictions, Rule, Source, Width, Wmm,
    valid_puncturing,
};

use wireless_ieee80211::channel::{Band, Channel};

const WIDTHS: [Width; 7] = [
    Width::Legacy20,
    Width::Mhz20,
    Width::Mhz40,
    Width::Mhz80,
    Width::Mhz80P80,
    Width::Mhz160,
    Width::Mhz320,
];
const FLAGS: [Restrictions; 5] = [
    Restrictions::NO_320,
    Restrictions::NO_160,
    Restrictions::NO_80,
    Restrictions::NO_HT40_MINUS,
    Restrictions::NO_HT40_PLUS,
];

fn restrictions(seed: u32) -> Restrictions {
    FLAGS
        .iter()
        .enumerate()
        .fold(Restrictions::NONE, |flags, (index, flag)| {
            if seed & (2 << index) != 0 {
                flags.union(*flag)
            } else {
                flags
            }
        })
}

fn bits(rule: Rule) -> u32 {
    FLAGS
        .iter()
        .enumerate()
        .fold(u32::from(rule.auto_bw), |flags, (index, flag)| {
            if rule.restrictions.intersects(*flag) {
                flags | (2 << index)
            } else {
                flags
            }
        })
}

fn edca(seed: u32) -> Edca {
    Edca {
        cw_min: (1u16 << (1 + seed % 4)) - 1,
        cw_max: (1u16 << (5 + seed % 4)) - 1,
        cot: u16::try_from(seed % 20).unwrap_or_default(),
        aifsn: u8::try_from(seed % 8).unwrap_or_default(),
    }
}

fn domain(variant: u32, side: u32) -> [Rule; 3] {
    let mut start = 5_150_000 + (variant % 3) * 10_000 + side * 20_000;
    core::array::from_fn(|index| {
        let seed = variant + u32::try_from(index).unwrap_or_default() * 7 + side * 11;
        let span = 40_000 << ((seed >> 2) & 1);
        let rule = Rule {
            start_khz: start,
            end_khz: start + span,
            max_bw_khz: 20_000 << ((seed >> 3) & 1),
            auto_bw: seed & 1 != 0,
            classes: Classes::one(PowerClass::Legacy),
            restrictions: restrictions(seed),
            limits: Limits {
                antenna_gain_mbi: i32::try_from(200 + (seed % 7) * 100).ok(),
                eirp_mbm: i32::try_from(1000 + (seed % 17) * 100).ok(),
                ..Limits::default()
            },
            cac_ms: 60_000 + (seed % 3) * 60_000,
            wmm: (!seed.is_multiple_of(3)).then(|| Wmm {
                client: core::array::from_fn(|ac| {
                    edca(seed + u32::try_from(ac).unwrap_or_default())
                }),
                ap: core::array::from_fn(|ac| {
                    edca(seed + u32::try_from(ac).unwrap_or_default() + 1)
                }),
            }),
        };
        start += span + if variant & 4 != 0 { 5000 } else { 0 };
        rule
    })
}

fn output_wmm(out: &mut impl Write, ac: Edca) -> io::Result<()> {
    write!(out, " {} {} {} {}", ac.cw_min, ac.cw_max, ac.cot, ac.aifsn)
}

fn output_rule(out: &mut impl Write, rule: Option<Rule>) -> io::Result<()> {
    let Some(rule) = rule else {
        return writeln!(out, "-");
    };
    write!(
        out,
        "{} {} {} {} {} {} {} {}",
        rule.start_khz,
        rule.end_khz,
        rule.max_bw_khz,
        bits(rule),
        rule.limits.antenna_gain_mbi.unwrap_or_default(),
        rule.limits.eirp_mbm.unwrap_or_default(),
        rule.cac_ms,
        u32::from(rule.wmm.is_some())
    )?;
    if let Some(wmm) = rule.wmm {
        for (client, ap) in wmm.client.into_iter().zip(wmm.ap) {
            output_wmm(out, client)?;
            output_wmm(out, ap)?;
        }
    }
    writeln!(out)
}

fn compatibility(out: &mut impl Write) -> io::Result<()> {
    let masks = [
        0, 1, 2, 4, 8, 0xc0, 0x30, 0xf000, 0x3000, 0xf, 0xf00, 0xf0, 0xc000,
    ];
    let mut cases = 0;
    for p in 0..24 {
        let primary = Channel {
            band: Band::Ghz6,
            number: 1 + 4 * p,
        };
        let primary_mhz = primary
            .frequency_khz()
            .ok_or_else(|| io::Error::other("invalid primary"))?
            / 1000;
        let mut defs = Vec::new();
        for width in WIDTHS.into_iter().skip(1) {
            let bw = width.segment_khz() / 1000;
            let variants = if width == Width::Mhz320 { 2 } else { 1 };
            for v in 0..variants {
                let center = if width == Width::Mhz320 {
                    6105 + 160 * v
                } else {
                    5945 + ((primary_mhz - 5945) / bw) * bw + bw / 2
                };
                let second = (width == Width::Mhz80P80).then_some(6_785_000);
                for mask in masks {
                    if let Ok(def) = ChannelDef::new(primary, width, center * 1000, second, mask) {
                        defs.push(def);
                    }
                }
            }
        }
        for &left in &defs {
            for &right in &defs {
                let result = left.compatible(right);
                out.write_all(&[if result == Some(right) {
                    2
                } else {
                    u8::from(result == Some(left))
                }])?;
                cases += 1;
            }
        }
    }
    writeln!(out, "\n{cases} compatibility cases")
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for width in WIDTHS {
        for index in 0..width.segment_khz() / 20_000 {
            for mask in 0..=u16::MAX {
                out.write_all(&[u8::from(valid_puncturing(width, index, mask))])?;
            }
        }
    }
    for variant in 0..64 {
        let a = domain(variant, 0);
        let source = Source::ordered(&a);
        for index in 0..3 {
            let bw = source
                .effective_bandwidth(index, PowerClass::Legacy)
                .ok_or_else(|| io::Error::other("invalid fixture"))?;
            writeln!(out, "{bw}")?;
        }
        for other in 0..64 {
            let b = domain(other, 1);
            let right = Source::ordered(&b);
            for i in 0..3 {
                for j in 0..3 {
                    output_rule(&mut out, source.intersect(i, right, j, PowerClass::Legacy))?;
                }
            }
        }
    }
    compatibility(&mut out)?;
    out.flush()
}
