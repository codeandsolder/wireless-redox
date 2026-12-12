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
const PSE_EMPTY0: u32 = 0x820c_80b0;
const PSE_EMPTY1: u32 = 0x820c_80bc;
const PSE_PAGES: u32 = 0x820c_8150;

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
            // Older captures predate PSE occupancy sampling. Supply
            // independent idle PSE state to isolate their transport trace.
            PSE_EMPTY0 => return Ok(0x9fff_ffff),
            PSE_EMPTY1 => return Ok(0xffff_9fbf),
            PSE_PAGES..=0x820c_8180 if address.is_multiple_of(4) => return Ok(0),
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

struct PseCapture {
    transport: Capture,
    pse: [u32; 15],
}

impl PseCapture {
    fn parse(line: &'static str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let scenario = fields.next()?;
        let phase = fields.next()?;
        let expected = match fields.next()? {
            "idle" => GateObservation::Confirmed,
            "pending" => GateObservation::Pending,
            _ => return None,
        };
        let mut pse = [0; 15];
        let mut words = [0; 21];
        for word in pse.iter_mut().chain(words.iter_mut()) {
            *word = u32::from_str_radix(fields.next()?, 16).ok()?;
        }
        fields.next().is_none().then_some(Self {
            transport: Capture {
                scenario,
                phase,
                expected,
                words,
            },
            pse,
        })
    }

    fn read(&self, address: u32) -> Result<u32, u32> {
        let index = match address {
            PSE_EMPTY0 => 0,
            PSE_EMPTY1 => 1,
            PSE_PAGES..=0x820c_8180 if address.is_multiple_of(4) => {
                2 + ((address - PSE_PAGES) / 4) as usize
            }
            _ => return self.transport.read(address),
        };
        self.pse.get(index).copied().ok_or(address)
    }
}

fn pse_captures() -> impl Iterator<Item = PseCapture> {
    include_str!("fixtures/hif-pse-wyse.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(PseCapture::parse)
}

#[test]
fn observed_pse_occupancy_and_hif_hold() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let idle = pse_captures()
        .find(|capture| capture.transport.expected == GateObservation::Confirmed)
        .ok_or("idle capture")?;
    let mut held = 0;
    let mut pressured = 0;
    let mut missed_by_rom = 0;
    let mut mcu_backlog = 0;
    for capture in pse_captures() {
        assert_eq!(
            layout.observe_transport_idle(|address| capture.read(address)),
            Ok(capture.transport.expected),
            "{} {}",
            capture.transport.scenario,
            capture.transport.phase
        );
        if capture.transport.phase == "PRESSURE" {
            pressured += 1;
            // Substitute only the real quiescent transport state. A
            // backed-up PSE must independently veto an idle host ring.
            assert_eq!(
                layout.observe_transport_idle(|address| match address {
                    PSE_EMPTY0 | PSE_EMPTY1 | PSE_PAGES..=0x820c_8180 => capture.read(address),
                    _ => idle.read(address),
                }),
                Ok(GateObservation::Pending)
            );
            if capture.pse[0] & 0x0894_0000 == 0x0894_0000 && capture.pse[1] & 0xa == 0xa {
                missed_by_rom += 1;
            }
        } else if capture.transport.phase == "MCU_BACKLOG" {
            mcu_backlog += 1;
            // PSE state can be entirely idle while completed MCU
            // descriptors await host consumption. Isolate that actual
            // ring from unrelated ongoing radio traffic.
            assert_eq!(
                layout.observe_transport_idle(|address| match address {
                    PSE_EMPTY0 | PSE_EMPTY1 | PSE_PAGES..=0x820c_8180 | RINGS..=0x7c02_450c =>
                        capture.read(address),
                    _ => idle.read(address),
                }),
                Ok(GateObservation::Pending)
            );
            assert_eq!(
                layout.observe_transport_idle(|address| match address {
                    PSE_EMPTY0 | PSE_EMPTY1 | PSE_PAGES..=0x820c_8180 => capture.read(address),
                    _ => idle.read(address),
                }),
                Ok(GateObservation::Confirmed)
            );
        } else {
            assert_eq!(capture.transport.phase, "HIF_HELD");
            held += 1;
        }
    }
    assert_eq!(
        (held, pressured, missed_by_rom, mcu_backlog),
        (40, 7, 4, 20)
    );
    Ok(())
}

#[test]
fn every_named_pse_queue_and_page_owner_vetoes_idle() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let idle = pse_captures()
        .find(|capture| capture.transport.expected == GateObservation::Confirmed)
        .ok_or("idle capture")?;
    for (address, mask) in [(PSE_EMPTY0, 0x9fff_ffff), (PSE_EMPTY1, 0x3fff_8fbf)] {
        let value = idle.read(address).map_err(|a| format!("missing {a:x}"))?;
        for bit in 0..32 {
            let bit = 1 << bit;
            if mask & bit == 0 {
                continue;
            }
            for sample in [1, 2] {
                let mut visits = 0;
                assert_eq!(
                    layout.observe_transport_idle(|a| {
                        if a == address {
                            visits += 1;
                            if visits == sample {
                                return Ok(value & !bit);
                            }
                        }
                        idle.read(a)
                    }),
                    Ok(GateObservation::Pending)
                );
            }
        }
        // Unnamed/reserved status bits are not queues.
        assert_eq!(
            layout.observe_transport_idle(|a| if a == address { Ok(mask) } else { idle.read(a) }),
            Ok(GateObservation::Confirmed)
        );
    }
    for address in (PSE_PAGES..=0x820c_8180).step_by(4) {
        for sample in [1, 2] {
            let mut visits = 0;
            assert_eq!(
                layout.observe_transport_idle(|a| {
                    if a == address {
                        visits += 1;
                        if visits == sample {
                            return Ok(0x0001_0fff);
                        }
                    }
                    idle.read(a)
                }),
                Ok(GateObservation::Pending)
            );
        }
        // Quota reservations remain present even while source pages are zero.
        assert_eq!(
            layout.observe_transport_idle(|a| if a == address {
                Ok(0xfff)
            } else {
                idle.read(a)
            }),
            Ok(GateObservation::Confirmed)
        );
    }
    for address in [PSE_EMPTY0, PSE_EMPTY1]
        .into_iter()
        .chain((PSE_PAGES..=0x820c_8180).step_by(4))
    {
        assert_eq!(
            layout.observe_transport_idle(|a| if a == address {
                Ok(u32::MAX)
            } else {
                idle.read(a)
            }),
            Ok(GateObservation::Unavailable)
        );
    }
    Ok(())
}
