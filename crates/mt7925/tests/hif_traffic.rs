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
const GLOBAL: u32 = 0x7c02_4208;
const FIFO: u32 = 0x7c02_4138;
const FIFO_ENABLE: u32 = 0x7c02_413c;
const TX_BASES: [u32; 3] = [0x7c02_4300, 0x7c02_43f0, 0x7c02_4400];
const UNUSED_TX_BASES: [u32; 8] = [
    0x7c02_4310,
    0x7c02_4320,
    0x7c02_4330,
    0x7c02_4380,
    0x7c02_4390,
    0x7c02_43a0,
    0x7c02_43b0,
    0x7c02_43e0,
];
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
            // Older fixtures also lack TX ring and physical FIFO
            // observations. Supply a separate empty transport for them.
            GLOBAL => return Ok(0x5030_b875),
            FIFO => return Ok(0),
            FIFO_ENABLE => return Ok(0x1f),
            _ if UNUSED_TX_BASES.contains(&address) => return Ok(0),
            _ if let Some((index, base)) = TX_BASES
                .iter()
                .copied()
                .enumerate()
                .find(|&(_, base)| (base..=base + 12).contains(&address)) =>
            {
                return Ok(match address - base {
                    0 => [0x1000, 0x2000, 0x3000][index],
                    4 => [2048, 256, 128][index],
                    8 | 12 => 0,
                    _ => return Err(address),
                });
            }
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
        (GLOBAL, 0x5030_b877),
        (GLOBAL, 0x5030_b87d),
        (FIFO, 1),
        (FIFO, 2),
        (FIFO, 4),
        (FIFO, 1 << 31),
        (TX_BASES[0] + 8, 1),
        (TX_BASES[1] + 8, 1),
        (TX_BASES[2] + 8, 1),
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
        (GLOBAL, u32::MAX, GateObservation::Unavailable),
        (FIFO, u32::MAX, GateObservation::Unavailable),
        (FIFO_ENABLE, u32::MAX, GateObservation::Unavailable),
        (FIFO_ENABLE, 3, GateObservation::LayoutMismatch),
        (TX_BASES[0], 0, GateObservation::LayoutMismatch),
        (TX_BASES[1] + 4, 128, GateObservation::LayoutMismatch),
        (TX_BASES[2] + 12, 128, GateObservation::LayoutMismatch),
        (TX_BASES[2] + 8, u32::MAX, GateObservation::Unavailable),
        (UNUSED_TX_BASES[0], 0x1000, GateObservation::LayoutMismatch),
        (UNUSED_TX_BASES[7], u32::MAX, GateObservation::Unavailable),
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
    wfdma: Option<[u32; 23]>,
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
        Self::parse_words(scenario, phase, expected, fields)
    }

    fn parse_words(
        scenario: &'static str,
        phase: &'static str,
        expected: GateObservation,
        mut fields: impl Iterator<Item = &'static str>,
    ) -> Option<Self> {
        let mut pse = [0; 15];
        let mut words = [0; 21];
        for word in pse.iter_mut().chain(words.iter_mut()) {
            *word = u32::from_str_radix(fields.next()?, 16).ok()?;
        }
        let wfdma = if let Some(first) = fields.next() {
            let mut words = [0; 23];
            words[0] = u32::from_str_radix(first, 16).ok()?;
            for word in &mut words[1..] {
                *word = u32::from_str_radix(fields.next()?, 16).ok()?;
            }
            Some(words)
        } else {
            None
        };
        fields.next().is_none().then_some(Self {
            transport: Capture {
                scenario,
                phase,
                expected,
                words,
            },
            pse,
            wfdma,
        })
    }

    fn read(&self, address: u32) -> Result<u32, u32> {
        if let Some(words) = self.wfdma {
            let index = match address {
                GLOBAL => Some(0),
                FIFO => Some(1),
                FIFO_ENABLE => Some(2),
                _ => TX_BASES
                    .iter()
                    .copied()
                    .enumerate()
                    .find(|&(_, base)| (base..=base + 12).contains(&address))
                    .map(|(index, base)| 3 + index * 4 + ((address - base) / 4) as usize)
                    .or_else(|| {
                        UNUSED_TX_BASES
                            .iter()
                            .position(|&a| a == address)
                            .map(|i| 15 + i)
                    }),
            };
            if let Some(index) = index {
                return words.get(index).copied().ok_or(address);
            }
        }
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

#[test]
fn physical_wfdma_engines_and_fifos() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let rows = include_str!("fixtures/hif-wfdma-wyse.txt")
        .lines()
        .filter(|line| !line.starts_with('#'));
    let idle = rows
        .clone()
        .filter_map(PseCapture::parse)
        .find(|capture| capture.transport.expected == GateObservation::Confirmed)
        .ok_or("physical idle capture")?;
    let mut held = 0;
    let mut pressure = 0;
    let mut active = 0;
    let mut fifo_without_global = 0;
    for line in rows {
        let capture = PseCapture::parse(line).ok_or("invalid WFDMA capture")?;
        assert!(capture.wfdma.is_some());
        assert_eq!(
            layout.observe_transport_idle(|address| capture.read(address)),
            Ok(capture.transport.expected),
            "{line}"
        );
        match capture.transport.phase {
            "HIF_HELD" => held += 1,
            "PRESSURE" => pressure += 1,
            "RESUMED" => {
                active += 1;
                // Independently preserve the physical FIFO/engine fields,
                // holding the rest of the real suspend sample constant.
                assert_eq!(
                    layout.observe_transport_idle(|address| match address {
                        GLOBAL | FIFO | FIFO_ENABLE => capture.read(address),
                        _ => idle.read(address),
                    }),
                    Ok(GateObservation::Pending)
                );
                if capture.read(GLOBAL).map_err(|a| format!("{a:x}"))? & 0xa == 0
                    && capture.read(FIFO).map_err(|a| format!("{a:x}"))? & 4 != 0
                {
                    fifo_without_global += 1;
                }
            }
            phase => return Err(format!("unexpected phase {phase}")),
        }
    }
    assert_eq!(
        (held, pressure, active, fifo_without_global),
        (40, 14, 4, 1)
    );
    Ok(())
}

#[test]
fn tx_ring_empty_cursors_use_transmit_semantics_and_stable_epoch() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("firmware layout")?;
    let capture = held().ok_or("idle capture")?;
    for (base, count) in TX_BASES.into_iter().zip([2048, 256, 128]) {
        assert_eq!(
            layout.observe_transport_idle(|address| {
                if address == base + 8 || address == base + 12 {
                    Ok(count - 1)
                } else {
                    capture.read(address)
                }
            }),
            Ok(GateObservation::Confirmed)
        );
        let mut cpu_reads = 0;
        let mut dma_reads = 0;
        assert_eq!(
            layout.observe_transport_idle(|address| {
                if address == base + 8 {
                    cpu_reads += 1;
                    Ok(if cpu_reads == 1 { count - 1 } else { 0 })
                } else if address == base + 12 {
                    dma_reads += 1;
                    Ok(if dma_reads == 1 { count - 1 } else { 0 })
                } else {
                    capture.read(address)
                }
            }),
            Ok(GateObservation::Pending)
        );
        // Unlike RX, a DMA index one beyond CPU is not empty.
        assert_eq!(
            layout.observe_transport_idle(|address| {
                if address == base + 12 {
                    Ok(1)
                } else {
                    capture.read(address)
                }
            }),
            Ok(GateObservation::Pending)
        );
    }
    Ok(())
}

#[test]
fn captured_power_policies_require_both_gate_and_transport_drain() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let mut counts = [[0; 3]; 2];
    for line in include_str!("fixtures/hif-arb-owner-wyse.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let policy = fields.next().ok_or("missing policy")?;
        let index = match policy {
            "deep" => 0,
            "full" => 1,
            _ => return Err(format!("invalid policy: {line}")),
        };
        let phase = fields.next().ok_or("missing phase")?;
        let suspended = match phase {
            "held" => true,
            "resumed" => false,
            _ => return Err(format!("invalid phase: {line}")),
        };
        let expected = match fields.next() {
            Some("confirmed") => GateObservation::Confirmed,
            Some("pending") => GateObservation::Pending,
            _ => return Err(format!("invalid result: {line}")),
        };
        let mut words = [0; 10];
        for word in &mut words {
            *word = u32::from_str_radix(fields.next().ok_or("missing register")?, 16)
                .map_err(|error| error.to_string())?;
        }
        let transport = if suspended {
            Some(
                PseCapture::parse_words(policy, phase, GateObservation::Confirmed, fields)
                    .ok_or("missing simultaneous transport capture")?,
            )
        } else {
            assert!(fields.next().is_none());
            None
        };
        let sample = |addr| -> Result<u32, u32> {
            let index = match addr {
                0x0221_bf74 => return Ok(7),
                0x0221_bf78 => return Ok(0xe003_08c4),
                0x0221_8aa8 => 0,
                0x0221_8aac => 1,
                0x0225_fef4 => 2,
                0x0225_ff00 => 3,
                0x820e_3000 => 4,
                0x820e_3014 => 5,
                0x820f_3000 => 6,
                0x820f_3014 => 7,
                0x0223_01a4 => 8,
                // The queue-empty mask is not MAC gate ownership.
                0x820c_80b4 => 9,
                _ => {
                    return transport.as_ref().map_or_else(
                        || recovery_guard::read(addr).ok_or(addr),
                        |capture| capture.read(addr),
                    );
                }
            };
            Ok(words[index])
        };
        assert_eq!(layout.observe(suspended, sample), Ok(expected), "{line}");
        assert_eq!(
            layout.observe(!suspended, sample),
            Ok(GateObservation::Pending),
            "{line}"
        );
        if suspended {
            assert_eq!(
                layout.observe_transport_idle(sample),
                Ok(GateObservation::Confirmed),
                "{line}"
            );
            counts[index][usize::from(expected == GateObservation::Pending)] += 1;
        } else {
            counts[index][2] += 1;
        }
    }
    assert_eq!(counts, [[7, 33, 1], [40, 0, 1]]);
    Ok(())
}

#[test]
fn ordered_live_gate_and_transport_replay() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let mut total = 0;
    for line in include_str!("fixtures/hif-ordered-wyse.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let policy = fields.next().ok_or("missing policy")?;
        let mut expected = || match fields.next() {
            Some("confirmed") => Ok(GateObservation::Confirmed),
            Some("pending") => Ok(GateObservation::Pending),
            _ => Err("invalid gate result"),
        };
        let first = expected()?;
        let last = expected()?;
        let mut read = |address| -> Result<u32, String> {
            let (observed, value) = fields
                .next()
                .and_then(|field| field.split_once('='))
                .ok_or("missing physical read")?;
            let observed = u32::from_str_radix(observed, 16).map_err(|e| e.to_string())?;
            assert_eq!(address, observed, "{policy}: ordered physical observation");
            u32::from_str_radix(value, 16).map_err(|e| e.to_string())
        };
        // Exercise every recorded read, including the later observations
        // the production caller would skip after a pending entry gate.
        assert_eq!(layout.observe(true, &mut read)?, first, "{policy}");
        assert_eq!(
            layout.observe_transport_idle(&mut read)?,
            GateObservation::Confirmed,
            "{policy}"
        );
        assert_eq!(layout.observe(true, &mut read)?, last, "{policy}");
        assert!(fields.next().is_none());
        assert_eq!(
            first == GateObservation::Confirmed && last == GateObservation::Confirmed,
            policy == "full",
            "{policy}"
        );
        total += 1;
    }
    assert_eq!(total, 4);
    Ok(())
}

#[test]
fn compact_gate_and_transport_replay() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let mut counts = [[0; 2]; 2];
    for line in include_str!("fixtures/hif-compact-wyse.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let policy = fields.next().ok_or("missing policy")?;
        let index = match policy {
            "deep" => 0,
            "full" => 1,
            _ => return Err(format!("invalid policy: {line}")),
        };
        let expected = match fields.next() {
            Some("confirmed") => GateObservation::Confirmed,
            Some("pending") => GateObservation::Pending,
            _ => return Err(format!("invalid result: {line}")),
        };
        let mut reads = 0;
        let observed = layout.observe_suspended_idle(|address| -> Result<u32, String> {
            let (captured_address, value) = fields
                .next()
                .and_then(|field| field.split_once('='))
                .ok_or("missing physical read")?;
            let captured_address =
                u32::from_str_radix(captured_address, 16).map_err(|error| error.to_string())?;
            assert_eq!(
                address, captured_address,
                "{policy}: ordered physical observation"
            );
            reads += 1;
            u32::from_str_radix(value, 16).map_err(|error| error.to_string())
        })?;
        assert_eq!(observed, expected, "{line}");
        assert_eq!(reads, 148);
        assert!(fields.next().is_none());
        counts[index][usize::from(expected == GateObservation::Pending)] += 1;
    }
    assert_eq!(counts, [[1, 5], [1, 0]]);
    Ok(())
}

#[test]
fn compact_observation_checks_each_access_and_late_recovery() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let row = include_str!("fixtures/hif-compact-wyse.txt")
        .lines()
        .find(|line| line.starts_with("full confirmed "))
        .ok_or("missing complete full-power observation")?;
    let words = row
        .split_whitespace()
        .skip(2)
        .map(|field| {
            let (address, value) = field.split_once('=').ok_or("bad capture word")?;
            Ok::<_, String>((
                u32::from_str_radix(address, 16).map_err(|error| error.to_string())?,
                u32::from_str_radix(value, 16).map_err(|error| error.to_string())?,
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    for changed in 0..words.len() {
        let mut reads = 0;
        assert_eq!(
            layout.observe_suspended_idle(|address| {
                // After a failed PSE observation the implementation
                // may skip its remaining occupancy reads. The actual
                // healthy order is independently tested by physical replay.
                if reads > changed {
                    return words
                        .iter()
                        .find(|&&(captured, _)| captured == address)
                        .map(|&(_, value)| value)
                        .ok_or(address);
                }
                let (captured, value) = words[reads];
                assert_eq!(address, captured);
                let current = reads;
                reads += 1;
                Ok(if current == changed { u32::MAX } else { value })
            }),
            Ok(GateObservation::Unavailable),
            "unavailable read {changed}"
        );
        let mut reads = 0;
        assert_eq!(
            layout.observe_suspended_idle(|address| {
                let (captured, value) = words[reads];
                assert_eq!(address, captured);
                let current = reads;
                reads += 1;
                if current == changed {
                    Err(address)
                } else {
                    Ok(value)
                }
            }),
            Err(words[changed].0),
            "failed read {changed}"
        );
    }
    let mut reads = 0;
    assert_eq!(
        layout.observe_suspended_idle(|address| {
            let (captured, value) = words[reads];
            assert_eq!(address, captured);
            reads += 1;
            // PSE is not idle, then recovery starts during the exit
            // bracket. Recovery must not be hidden by retryable busy.
            Ok::<_, u32>(match address {
                PSE_EMPTY0 => value & !1,
                0x0223_009c if reads > 133 => 1,
                _ => value,
            })
        }),
        Ok(GateObservation::Recovery)
    );
    Ok(())
}

#[test]
fn ordered_physical_resume_requires_readable_open_macs() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("qualified image")?;
    let mut counts = [0; 2];
    for line in include_str!("fixtures/hif-resume-ordered-wyse.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace().skip(2);
        let expected = match fields.next() {
            Some("confirmed") => GateObservation::Confirmed,
            Some("pending") => GateObservation::Pending,
            _ => return Err(format!("invalid result: {line}")),
        };
        let observed = layout.observe(false, |address| -> Result<u32, String> {
            let (captured, value) = fields
                .next()
                .and_then(|field| field.split_once('='))
                .ok_or("missing physical read")?;
            assert_eq!(
                address,
                u32::from_str_radix(captured, 16).map_err(|error| error.to_string())?
            );
            u32::from_str_radix(value, 16).map_err(|error| error.to_string())
        })?;
        assert_eq!(observed, expected, "{line}");
        assert!(fields.next().is_none());
        counts[usize::from(expected == GateObservation::Pending)] += 1;
    }
    assert!(counts.into_iter().all(|count| count > 0));
    Ok(())
}
