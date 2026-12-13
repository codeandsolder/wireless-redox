// SPDX-License-Identifier: GPL-2.0-only

use wireless_mt7925::{
    board_policy::Digests,
    hif::{GateObservation, PcieGateLayout},
};

const ADDRESSES: [u32; 13] = [
    0x0221_bf74,
    0x0221_bf78,
    0x0221_bfbc,
    0x0221_bfc0,
    0x0223_009c,
    0x0223_00c8,
    0x0221_8fac,
    0x0222_e18c,
    0x0226_05c8,
    0x0226_05e4,
    0x0226_0604,
    0x0226_0608,
    0x0226_060c,
];

fn capture(line: &str) -> Result<[u32; 13], String> {
    let words = line
        .split_whitespace()
        .skip(1)
        .map(|w| u32::from_str_radix(w, 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    words
        .try_into()
        .map_err(|_| "invalid physical source extent".into())
}

fn rows() -> impl Iterator<Item = &'static str> {
    include_str!("fixtures/hif-result-source-wyse.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
}

fn read(words: &[u32; 13], addr: u32) -> Result<u32, u32> {
    ADDRESSES
        .iter()
        .position(|&a| a == addr)
        .map(|i| words[i])
        .ok_or(addr)
}

#[test]
fn live_result_route_and_retry_owner_survive_hif_sequence_wraps() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let mut total = 0;
    for line in rows() {
        let words = capture(line)?;
        assert_eq!(
            layout.observe_result_source(|addr| read(&words, addr)),
            Ok(GateObservation::Confirmed),
            "{line}"
        );
        total += 1;
    }
    assert_eq!(total, 64);
    Ok(())
}

#[test]
fn each_live_result_owner_and_retry_list_boundary_must_match() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let words = capture(rows().next().ok_or("missing source")?)?;
    for (index, &address) in ADDRESSES.iter().enumerate() {
        let changed = match index {
            4 | 5 => GateObservation::Recovery,
            10..=12 => GateObservation::Pending,
            _ => GateObservation::LayoutMismatch,
        };
        for occurrence in [1, 2] {
            for (value, expected) in [
                (words[index] ^ 1, changed),
                (u32::MAX, GateObservation::Unavailable),
            ] {
                let mut visits = 0;
                let result = layout.observe_result_source(|addr| -> Result<u32, u32> {
                    let actual = read(&words, addr)?;
                    if addr == address {
                        visits += 1;
                        if visits == occurrence {
                            return Ok(value);
                        }
                    }
                    Ok(actual)
                });
                assert_eq!(
                    result,
                    Ok(expected),
                    "physical source {address:08x}, read {occurrence}"
                );
            }
            let mut visits = 0;
            assert_eq!(
                layout.observe_result_source(|addr| {
                    if addr == address {
                        visits += 1;
                        if visits == occurrence {
                            return Err(addr);
                        }
                    }
                    read(&words, addr)
                }),
                Err(address)
            );
        }
    }
    Ok(())
}

#[test]
fn retry_list_busy_cannot_hide_a_late_recovery() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let words = capture(rows().next().ok_or("missing source")?)?;
    let mut recovery_reads = 0;
    assert_eq!(
        layout.observe_result_source(|addr| {
            if addr == 0x0223_009c {
                recovery_reads += 1;
                return Ok(u32::from(recovery_reads == 2));
            }
            if addr == 0x0226_060c {
                return Ok(1);
            }
            read(&words, addr)
        }),
        Ok(GateObservation::Recovery)
    );
    Ok(())
}
