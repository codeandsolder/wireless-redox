// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/recovery_guard.rs"]
mod recovery_guard;

use wireless_mt7925::{
    board_policy::Digests,
    hif::{GateObservation, PcieGateLayout},
};

const TX: u32 = 0x8102_1104;
const HIF0: u32 = 0x5700_0044;
const HIF1: u32 = 0x7c02_7044;
const IRQ: u32 = 0x7c02_4200;
const ENABLE: u32 = 0x7c02_4204;
const RINGS: u32 = 0x7c02_4500;

struct Capture {
    scenario: &'static str,
    phase: &'static str,
    expected: GateObservation,
    words: [u32; 21],
}

impl Capture {
    fn parse(line: &'static str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let scenario = fields.next()?;
        let phase = fields.next()?;
        let expected = match fields.next()? {
            "idle" => GateObservation::Confirmed,
            "pending" => GateObservation::Pending,
            _ => return None,
        };
        let mut words = [0; 21];
        for word in &mut words {
            *word = u32::from_str_radix(fields.next()?, 16).ok()?;
        }
        fields.next().is_none().then_some(Self {
            scenario,
            phase,
            expected,
            words,
        })
    }

    fn read(&self, address: u32) -> Result<u32, u32> {
        let index = match address {
            0x0221_bf74 => return Ok(7),
            0x0221_bf78 => return Ok(0xe003_08c4),
            TX => 0,
            HIF0 => 1,
            HIF1 => 2,
            IRQ => 3,
            ENABLE => 4,
            RINGS..=0x7c02_453c if address.is_multiple_of(4) => {
                5 + ((address - RINGS) / 4) as usize
            }
            _ => return recovery_guard::read(address).ok_or(address),
        };
        self.words.get(index).copied().ok_or(address)
    }
}

fn captures() -> impl Iterator<Item = &'static str> {
    include_str!("fixtures/hif-traffic-wyse.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
}

fn held() -> Option<Capture> {
    captures().find_map(|line| {
        let capture = Capture::parse(line)?;
        (capture.scenario == "suspended" && capture.phase == "held").then_some(capture)
    })
}

#[test]
fn physical_backpressure_and_hif_completion_replay() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let mut physical = 0;
    let mut immediate = 0;
    let mut held = 0;
    let mut total = 0;
    for line in captures() {
        let capture = Capture::parse(line).ok_or("invalid capture")?;
        assert_eq!(
            layout.observe_transport_idle(|address| capture.read(address)),
            Ok(capture.expected),
            "{line}"
        );
        match (capture.scenario, capture.phase) {
            ("physical", _) => physical += 1,
            ("suspended", "suspended") => {
                // In all three cycles the HIF result and gate were visible
                // before the TX transport actually became idle.
                assert_eq!(capture.expected, GateObservation::Pending);
                immediate += 1;
            }
            ("suspended", "held") => {
                assert_eq!(capture.expected, GateObservation::Confirmed);
                held += 1;
            }
            _ => {}
        }
        total += 1;
    }
    assert_eq!((physical, immediate, held, total), (48, 3, 30, 87));
    Ok(())
}

#[test]
fn each_independent_busy_source_prevents_idle() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let capture = held().ok_or("idle capture")?;
    for (address, value) in [
        (TX, capture.words[0] | (1 << 16)),
        (TX, capture.words[0] | (1 << 17)),
        (TX, capture.words[0] | (1 << 18)),
        (TX, capture.words[0] | (1 << 19)),
        (HIF0, capture.words[1] | 1),
        (HIF1, capture.words[2] | 1),
        (IRQ, 4),
        // A full ring has coincident indices, not empty.
        (RINGS + 12, capture.words[7]),
        (RINGS + 44, capture.words[15]),
    ] {
        for changed_sample in [1, 2] {
            let mut visits = 0;
            assert_eq!(
                layout.observe_transport_idle(|addr| {
                    if addr == address {
                        visits += 1;
                        if visits == changed_sample {
                            return Ok(value);
                        }
                    }
                    capture.read(addr)
                }),
                Ok(GateObservation::Pending)
            );
        }
    }
    // A masked interrupt is not an enabled pending interrupt.
    assert_eq!(
        layout.observe_transport_idle(|addr| match addr {
            IRQ => Ok(4),
            ENABLE => Ok(0),
            _ => capture.read(addr),
        }),
        Ok(GateObservation::Confirmed)
    );
    Ok(())
}

#[test]
fn missing_geometry_and_recovery_cannot_look_idle() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let capture = held().ok_or("idle capture")?;
    for (address, value, expected) in [
        (RINGS, 0, GateObservation::LayoutMismatch),
        (RINGS + 4, 0, GateObservation::LayoutMismatch),
        (RINGS + 8, 512, GateObservation::LayoutMismatch),
        (RINGS + 12, 512, GateObservation::LayoutMismatch),
        (RINGS + 16, 0x1000, GateObservation::LayoutMismatch),
        (RINGS + 32, 0, GateObservation::LayoutMismatch),
        (RINGS + 36, 512, GateObservation::LayoutMismatch),
        (RINGS + 48, 0x1000, GateObservation::LayoutMismatch),
        (TX, u32::MAX, GateObservation::Unavailable),
        (HIF0, u32::MAX, GateObservation::Unavailable),
        (HIF1, u32::MAX, GateObservation::Unavailable),
        (IRQ, u32::MAX, GateObservation::Unavailable),
        (ENABLE, u32::MAX, GateObservation::Unavailable),
        (RINGS + 12, u32::MAX, GateObservation::Unavailable),
        (0x0221_bf78, 0, GateObservation::LayoutMismatch),
        (0x0223_009c, 1, GateObservation::Recovery),
        (0x0223_00c8, 1 << 31, GateObservation::Recovery),
    ] {
        for changed_sample in [1, 2] {
            let mut visits = 0;
            assert_eq!(
                layout.observe_transport_idle(|addr| {
                    if addr == address {
                        visits += 1;
                        if visits == changed_sample {
                            return Ok(value);
                        }
                    }
                    capture.read(addr)
                }),
                Ok(expected),
                "address {address:x} changed sample {changed_sample}"
            );
        }
    }
    Ok(())
}

#[test]
fn empty_cursors_must_remain_stable_even_across_wrap() -> Result<(), String> {
    const RINGS_PLUS_8: u32 = RINGS + 8;
    const RINGS_PLUS_12: u32 = RINGS + 12;
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let capture = held().ok_or("idle capture")?;
    let sample = |addr| match addr {
        RINGS_PLUS_8 => Ok(511),
        RINGS_PLUS_12 => Ok(0),
        _ => capture.read(addr),
    };
    assert_eq!(
        layout.observe_transport_idle(sample),
        Ok(GateObservation::Confirmed)
    );
    let mut cpu_reads = 0;
    let mut dma_reads = 0;
    assert_eq!(
        layout.observe_transport_idle(|addr| match addr {
            RINGS_PLUS_8 => {
                cpu_reads += 1;
                Ok(if cpu_reads == 1 { 511 } else { 0 })
            }
            RINGS_PLUS_12 => {
                dma_reads += 1;
                Ok(u32::from(dma_reads != 1))
            }
            _ => capture.read(addr),
        }),
        Ok(GateObservation::Pending)
    );
    Ok(())
}
