// SPDX-License-Identifier: GPL-2.0-only
//! Original stock wake-owner observations and independent ownership mutations.
use std::collections::BTreeMap;
use wireless_mt7925::{
    board_policy::Digests,
    hif::{GateObservation, PcieGateLayout},
};

type Registers = BTreeMap<u32, u32>;
struct Pair {
    phase: &'static str,
    expected: GateObservation,
    first: Registers,
    last: Registers,
}
fn pairs() -> Result<Vec<Pair>, String> {
    let mut lines = include_str!("fixtures/hif-wow-wyse.txt").lines();
    let _ = lines.next().ok_or("source")?;
    let _ = lines.next().ok_or("hash")?;
    let addresses = lines
        .next()
        .ok_or("addresses")?
        .trim_start_matches("# ")
        .split_whitespace()
        .take_while(|x| !x.starts_with('('))
        .map(|x| u32::from_str_radix(x, 16).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    lines
        .map(|line| {
            let mut fields = line.split_whitespace();
            let phase = fields.next().ok_or("phase")?;
            let expected = match fields.next() {
                Some("idle") => GateObservation::Confirmed,
                Some("pending") => GateObservation::Pending,
                _ => return Err("expected".into()),
            };
            let mut read = || {
                addresses
                    .iter()
                    .map(|&a| {
                        Ok((
                            a,
                            u32::from_str_radix(fields.next().ok_or("value")?, 16)
                                .map_err(|e| e.to_string())?,
                        ))
                    })
                    .collect::<Result<Registers, String>>()
            };
            let mut first = read()?;
            let mut last = read()?;
            // The older physical pairs predate the separate continuation
            // word. Its independently captured idle value is supplied only
            // to isolate the original observations, not as a simultaneous
            // physical capture. The deferred indication byte is original.
            let continuation =
                u32::from_le_bytes(*include_bytes!("fixtures/hif-wow-continuation-idle.bin"));
            first.insert(0x0224_9f60, continuation);
            last.insert(0x0224_9f60, continuation);
            if fields.next().is_some() {
                return Err("extra words".into());
            }
            Ok(Pair {
                phase,
                expected,
                first,
                last,
            })
        })
        .collect()
}
fn read(map: &Registers, address: u32) -> Result<u32, u32> {
    map.get(&address).copied().ok_or(address)
}
#[test]
fn actual_ordinary_hif_and_stock_wow_transitions() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let mut counts = BTreeMap::new();
    for p in pairs()? {
        let mut visits = BTreeMap::new();
        let actual = layout.observe_non_wow_idle(|a| {
            let n = visits.entry(a).or_insert(0_u32);
            *n += 1;
            read(if *n == 1 { &p.first } else { &p.last }, a)
        });
        assert_eq!(actual, Ok(p.expected), "{}", p.phase);
        *counts.entry(p.phase).or_insert(0_u32) += 1;
        if p.phase == "WOW_STOPPED" {
            // Physically disarmed, with all retained packet fields empty.
            assert_eq!(p.first[&0x0224_9f48] & 0xff, 0);
            assert_eq!(p.first[&0x0224_9eb4] & 0xff00, 0x100);
            assert_eq!(p.expected, GateObservation::Pending);
        }
    }
    assert_eq!(
        counts,
        BTreeMap::from([
            ("BASELINE", 5),
            ("AWAKE", 5),
            ("HIF_HELD", 80),
            ("HIF_RESUMED", 80),
            ("WOW_ARMED", 20),
            ("WOW_STOPPED", 20),
            ("POST_REBIND", 5)
        ])
    );
    Ok(())
}
#[test]
fn independent_wake_owners_and_unavailable_or_changed_layout_cannot_qualify() -> Result<(), String>
{
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let idle = pairs()?
        .into_iter()
        .find(|p| p.phase == "HIF_HELD")
        .ok_or("held capture")?
        .first;
    // Isolate each independently retained owner in the real idle state.
    // Nonempty packets and timer mutations model the original firmware
    // insertion and callback paths, not a positive physical packet capture.
    for (address, value, expected) in [
        (0x0224_9eb4, 0x100, GateObservation::Pending),
        (0x0224_9eb4, 1, GateObservation::Pending),
        (0x0224_9f28, 1, GateObservation::Pending),
        (0x0224_9f48, 1, GateObservation::Pending),
        (0x0224_9f48, 0x0001_0000, GateObservation::Pending),
        (0x0224_9f60, 1, GateObservation::Pending),
        (0x0224_9f50, 0x0223_0a8c, GateObservation::Pending),
        (0x0224_9f54, 0x0223_0a8c, GateObservation::Pending),
        (0x0224_9f58, 1, GateObservation::Pending),
        (0x0222_fea0, 1, GateObservation::Pending),
        (0x0224_5e54, 0x0225_f2f0, GateObservation::Pending),
        (0x0224_5e58, 0x0225_f2f0, GateObservation::Pending),
        (0x0224_5e5c, 0x89ab_cdef, GateObservation::Pending),
        (0x0222_fdc4, 0x100, GateObservation::Pending),
        (0x0221_bf64, 0, GateObservation::LayoutMismatch),
        (0x0221_bf68, 0, GateObservation::LayoutMismatch),
        (0x0224_5e68, 1, GateObservation::LayoutMismatch),
        (0x0224_5e6c, 0, GateObservation::LayoutMismatch),
        (0x0224_9f48, 2, GateObservation::LayoutMismatch),
        (0x0224_9f48, 0x0002_0000, GateObservation::LayoutMismatch),
        (0x0224_9f60, 2, GateObservation::LayoutMismatch),
        (0x0221_43c0, 0, GateObservation::LayoutMismatch),
        (0x0223_009c, 1, GateObservation::Recovery),
        (0x0223_00c8, 1, GateObservation::Recovery),
    ] {
        for changed in [1, 2] {
            let mut visits = 0;
            let actual = layout.observe_non_wow_idle(|a| {
                if a == address {
                    visits += 1;
                    if visits == changed {
                        return Ok(value);
                    }
                }
                read(&idle, a)
            });
            assert_eq!(actual, Ok(expected), "{address:08x} sample {changed}");
        }
    }
    for &address in idle.keys().filter(|&&a| a != 0x0223_01a4) {
        assert_eq!(
            layout.observe_non_wow_idle(|a| if a == address {
                Ok(u32::MAX)
            } else {
                read(&idle, a)
            }),
            Ok(GateObservation::Unavailable),
            "{address:08x}"
        );
        assert_eq!(
            layout.observe_non_wow_idle(|a| if a == address { Err(a) } else { read(&idle, a) }),
            Err(address)
        );
    }
    // Packed neighboring fields are not independent wake owners.
    assert_eq!(
        layout.observe_non_wow_idle(|a| match a {
            0x0224_9eb4 | 0x0224_9f28 => Ok(0xffff_0000),
            0x0224_9f48 => Ok(0xff00_ff00),
            0x0224_9f60 | 0x0222_fea0 => Ok(0xffff_ff00),
            0x0222_fdc4 => Ok(0x1234_0001),
            _ => read(&idle, a),
        }),
        Ok(GateObservation::Confirmed)
    );
    Ok(())
}
