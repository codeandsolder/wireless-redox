// SPDX-License-Identifier: GPL-2.0-only
//! Original independent firmware TX and programmable RX owner observations.
use std::collections::BTreeMap;
use wireless_mt7925::{
    board_policy::Digests,
    hif::{GateObservation, PcieGateLayout},
};

type Registers = BTreeMap<u32, u32>;
fn captures(source: &str) -> Result<Vec<Registers>, String> {
    let mut lines = source.lines();
    let _ = lines.next().ok_or("source")?;
    let addresses = lines
        .next()
        .ok_or("addresses")?
        .trim_start_matches("# ")
        .split_whitespace()
        .map(|x| u32::from_str_radix(x, 16).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    lines
        .map(|line| {
            let values = line
                .split_whitespace()
                .map(|x| u32::from_str_radix(x, 16).map_err(|e| e.to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            if values.len() != addresses.len() {
                return Err("capture length".into());
            }
            Ok(addresses.iter().copied().zip(values).collect())
        })
        .collect()
}
fn read(map: &Registers, address: u32) -> Result<u32, u32> {
    map.get(&address).copied().ok_or(address)
}
#[test]
fn original_archived_firmware_owners_are_idle() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let captures = captures(include_str!("fixtures/hif-generated-tx-wyse.txt"))?;
    assert_eq!(captures.len(), 1);
    // The original archived SRAM state supplies a modeled repeated read.
    // It does not establish a fresh paired physical observation.
    let idle = &captures[0];
    assert_eq!(
        layout.observe_rx_filter_idle(|a| read(idle, a)),
        Ok(GateObservation::Confirmed)
    );
    assert_eq!(
        layout.observe_generated_tx_idle(|a| read(idle, a)),
        Ok(GateObservation::Confirmed)
    );
    Ok(())
}
#[test]
fn independent_owners_cannot_be_hidden_by_idle_other_queues() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let idle = captures(include_str!("fixtures/hif-generated-tx-live-wyse.txt"))?
        .into_iter()
        .find(|r| r[&0x0222_fdc4] & 0xff00 == 0)
        .ok_or("idle capture")?;
    // Counterfactual owner mutations, derived from the original field
    // semantics, not fabricated positive physical generated-TX records.
    for (generated_tx, address, value, expected) in [
        (false, 0x0223_88c8, 1, GateObservation::Pending),
        (false, 0x0223_88c8, 0x0000_0100, GateObservation::Pending),
        (false, 0x0223_88c8, 0x0004_0000, GateObservation::Pending),
        (false, 0x0222_fe44, 1, GateObservation::Pending),
        (false, 0x0222_fe44, 0x0100_0000, GateObservation::Pending),
        (false, 0x0222_ff6c, 0x0223_0a8c, GateObservation::Pending),
        (false, 0x0221_c0e4, 0, GateObservation::LayoutMismatch),
        (false, 0x0221_c0e8, 0, GateObservation::LayoutMismatch),
        (true, 0x0222_e18c, 0, GateObservation::LayoutMismatch),
        (true, 0x0226_05e8, 0x0225_f2f0, GateObservation::Pending),
        (true, 0x0226_05ec, 0x0225_f2f0, GateObservation::Pending),
        (true, 0x0226_05f0, 0x89ab_cdef, GateObservation::Pending),
        (true, 0x0226_05fc, 1, GateObservation::LayoutMismatch),
        (true, 0x0226_0600, 0, GateObservation::LayoutMismatch),
        (true, 0x0226_0614, 0x0223_0a8c, GateObservation::Pending),
        (true, 0x0226_0618, 0x0223_0a8c, GateObservation::Pending),
        (true, 0x0226_061c, 1, GateObservation::Pending),
        (true, 0x0222_fdc4, 0x100, GateObservation::Pending),
        (false, 0x0222_fdc4, 0x100, GateObservation::Pending),
        (true, 0x0223_009c, 1, GateObservation::Recovery),
        (false, 0x0223_00c8, 1, GateObservation::Recovery),
    ] {
        for changed in [1, 2] {
            let mut visits = 0;
            let observe = |a| {
                if a == address {
                    visits += 1;
                    if visits == changed {
                        return Ok(value);
                    }
                }
                read(&idle, a)
            };
            let actual = if generated_tx {
                layout.observe_generated_tx_idle(observe)
            } else {
                layout.observe_rx_filter_idle(observe)
            };
            assert_eq!(actual, Ok(expected), "{address:08x}, sample {changed}");
        }
        let unavailable = |a| {
            if a == address {
                Ok(u32::MAX)
            } else {
                read(&idle, a)
            }
        };
        let failed = |a| if a == address { Err(a) } else { read(&idle, a) };
        if generated_tx {
            assert_eq!(
                layout.observe_generated_tx_idle(unavailable),
                Ok(GateObservation::Unavailable)
            );
            assert_eq!(layout.observe_generated_tx_idle(failed), Err(address));
        } else {
            assert_eq!(
                layout.observe_rx_filter_idle(unavailable),
                Ok(GateObservation::Unavailable)
            );
            assert_eq!(layout.observe_rx_filter_idle(failed), Err(address));
        }
    }
    // Stale expiry/interval fields are not an active timer owner.
    assert_eq!(
        layout.observe_generated_tx_idle(|a| match a {
            0x0226_05f4 | 0x0226_05f8 => Ok(u32::MAX),
            _ => read(&idle, a),
        }),
        Ok(GateObservation::Confirmed)
    );
    Ok(())
}

#[test]
fn actual_stock_idle_owner_pairs_include_inactive_timer_with_stale_expiry() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let captured = captures(include_str!("fixtures/hif-generated-tx-live-wyse.txt"))?;
    assert_eq!(captured.len(), 80);
    for pair in captured.as_chunks::<2>().0 {
        for generated_tx in [false, true] {
            let mut visits = BTreeMap::new();
            let observe = |a| {
                let n = visits.entry(a).or_insert(0_u32);
                *n += 1;
                read(&pair[usize::from(*n > 1)], a)
            };
            let observed = if generated_tx {
                layout.observe_generated_tx_idle(observe)
            } else {
                layout.observe_rx_filter_idle(observe)
            };
            assert_eq!(observed, Ok(GateObservation::Confirmed));
        }
        for sample in pair {
            assert_ne!(sample[&0x0226_05f4], 0);
            assert_ne!(sample[&0x0226_05f8], 0);
            assert_eq!([sample[&0x0226_05e8], sample[&0x0226_05ec]], [0; 2]);
        }
    }
    Ok(())
}
