// SPDX-License-Identifier: GPL-2.0-only
use std::collections::BTreeMap;
use wireless_mt7925::{
    dma::{Controller, Error, Poll, State},
    mmio::{Io, Registers},
    pci::{RingKind, RingMemory},
};

const GLOBAL: u32 = 0xd_4208;
const ENABLE: u32 = 0xd_4204;
const STATUS: u32 = 0xd_4200;
const MCU_STATUS: u32 = 0xd_41f0;
const OUTER: u32 = 0x1_0188;
const TX: u32 = (0x7fff << 4) | (7 << 25);
const RX_MCU: u32 = 1;
const RX_DATA: u32 = 4;
const SW: u32 = 1 << 29;
const ALL: u32 = TX | RX_MCU | RX_DATA | SW;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Read(u32),
    Write(u32, u32),
}

#[derive(Debug, Default)]
struct Mock {
    words: BTreeMap<u32, u32>,
    events: Vec<Event>,
    fail_at: Option<usize>,
}

impl Mock {
    fn record(&mut self, event: Event) -> Result<(), usize> {
        let n = self.events.len();
        self.events.push(event);
        if self.fail_at == Some(n) {
            Err(n)
        } else {
            Ok(())
        }
    }

    fn set(&mut self, offset: u32, value: u32) {
        self.words.insert(offset, value);
    }

    fn get(&self, offset: u32) -> u32 {
        self.words.get(&offset).copied().unwrap_or_default()
    }
}

impl Io for Mock {
    type Error = usize;

    fn read32(&mut self, offset: u32) -> Result<u32, usize> {
        self.record(Event::Read(offset))?;
        Ok(self.get(offset))
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), usize> {
        // Model write-one-to-clear IRQ status and ambiguous failed writes.
        if matches!(offset, STATUS | MCU_STATUS) {
            self.set(offset, self.get(offset) & !value);
        } else {
            self.set(offset, value);
        }
        self.record(Event::Write(offset, value))
    }
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn memories() -> Result<[RingMemory; 5], String> {
    let make = |kind: RingKind, base| check(RingMemory::new(kind, base, kind.spec().count * 16));
    Ok([
        make(RingKind::TxData, 0x1_0000)?,
        make(RingKind::TxMcu, 0x2_0000)?,
        make(RingKind::TxFirmware, 0x3_0000)?,
        make(RingKind::RxMcu, 0x4_0000)?,
        make(RingKind::RxData, 0x5_0000)?,
    ])
}

fn configured() -> Result<(Controller, Registers<Mock>), String> {
    let mut ctrl = Controller::new();
    let mut regs = Registers::new(Mock::default(), 0x20_0000);
    check(ctrl.begin_stop(&mut regs))?;
    assert!(check(ctrl.poll_stopped(&mut regs))?);
    check(ctrl.configure(&mut regs, memories()?, true))?;
    Ok((ctrl, regs))
}

fn post_rx(regs: &mut Registers<Mock>) -> Result<(), String> {
    for kind in [RingKind::RxMcu, RingKind::RxData] {
        check(regs.write(
            wireless_mt7925::mmio::Address::Bar(kind.spec().registers.cpu_index),
            8,
        ))?;
    }
    Ok(())
}

fn running() -> Result<(Controller, Registers<Mock>), String> {
    let (mut ctrl, mut regs) = configured()?;
    post_rx(&mut regs)?;
    check(ctrl.start(&mut regs))?;
    Ok((ctrl, regs))
}

fn mutate(regs: Registers<Mock>, f: impl FnOnce(&mut Mock)) -> Registers<Mock> {
    let mut backend = regs.into_backend();
    f(&mut backend);
    Registers::new(backend, 0x20_0000)
}

#[test]
fn init_order_and_exact_geometry() -> Result<(), String> {
    let (mut ctrl, mut regs) = configured()?;
    assert_eq!(ctrl.state(), State::Configured);
    assert_eq!(ctrl.start(&mut regs), Err(Error::RxUnposted));
    post_rx(&mut regs)?;
    check(ctrl.start(&mut regs))?;
    assert_eq!(ctrl.state(), State::Running);
    let backend = regs.into_backend();
    assert_eq!(backend.get(GLOBAL), 0x5020_b875);
    assert_eq!(backend.get(ENABLE), ALL);
    assert_eq!(backend.get(OUTER), 0xff);
    assert_eq!(backend.get(0xd_42b4), 1 << 28);
    assert_eq!(backend.get(0xd_4298), 0x0f00);
    assert_eq!(backend.get(0x2120), 2);
    assert_eq!(backend.get(0xd_6004), 1 << 28);
    for (offset, value) in [
        (0xd_4680, 0x0000_0004),
        (0xd_4684, 0x0040_0004),
        (0xd_4688, 0x0080_0004),
        (0xd_468c, 0x00c0_0004),
        (0xd_4600, 0x0100_0010),
        (0xd_4604, 0x0200_0010),
        (0xd_4608, 0x0300_0010),
        (0xd_460c, 0x0400_0010),
        (0xd_463c, 0x0500_0004),
        (0xd_4640, 0x0540_0004),
    ] {
        assert_eq!(backend.get(offset), value);
    }
    for ring in memories()? {
        let spec = ring.kind().spec();
        assert_eq!(backend.get(spec.registers.descriptor_base), ring.base());
        assert_eq!(
            backend.get(spec.registers.count),
            u32::try_from(spec.count).map_err(|e| e.to_string())?
        );
        assert_eq!(backend.get(spec.registers.dma_index), 0);
        assert_eq!(
            backend.get(spec.registers.cpu_index),
            if ring.kind().is_tx() { 0 } else { 8 }
        );
    }
    let position = |event| {
        backend
            .events
            .iter()
            .position(|item| *item == event)
            .ok_or("event missing")
    };
    let reset = position(Event::Write(0xd_4280, u32::MAX))?;
    let post = position(Event::Write(RingKind::RxMcu.spec().registers.cpu_index, 8))?;
    let enable = position(Event::Write(GLOBAL, 0x5020_b875))?;
    let irq = position(Event::Write(ENABLE, ALL))?;
    assert!(reset < post && post < enable && enable < irq);
    Ok(())
}

#[test]
fn stop_waits_for_both_engines_and_does_not_reset_early() -> Result<(), String> {
    let (mut ctrl, regs) = running()?;
    let mut regs = mutate(regs, |io| io.set(GLOBAL, io.get(GLOBAL) | 0xa));
    check(ctrl.begin_stop(&mut regs))?;
    assert!(!check(ctrl.poll_stopped(&mut regs))?);
    assert_eq!(ctrl.state(), State::Stopping);
    assert_eq!(
        ctrl.configure(&mut regs, memories()?, true),
        Err(Error::State(State::Stopping))
    );
    let mut regs = mutate(regs, |io| io.set(GLOBAL, io.get(GLOBAL) & !2));
    assert!(!check(ctrl.poll_stopped(&mut regs))?);
    let mut regs = mutate(regs, |io| io.set(GLOBAL, io.get(GLOBAL) & !8));
    assert!(check(ctrl.poll_stopped(&mut regs))?);
    assert_eq!(ctrl.state(), State::Idle);
    let backend = regs.into_backend();
    assert_eq!(backend.get(ENABLE), 0);
    assert_eq!(backend.get(OUTER), 0);
    assert_eq!(backend.get(GLOBAL) & 0xf, 0);
    Ok(())
}

#[test]
fn ring_preflight_and_readback() -> Result<(), String> {
    let mut ctrl = Controller::new();
    let mut regs = Registers::new(Mock::default(), 0x20_0000);
    check(ctrl.begin_stop(&mut regs))?;
    assert!(check(ctrl.poll_stopped(&mut regs))?);
    let mut rings = memories()?;
    rings[1] = rings[0];
    assert_eq!(
        ctrl.configure(&mut regs, rings, false),
        Err(Error::RingProfile)
    );
    rings = memories()?;
    rings[1] = check(RingMemory::new(RingKind::TxMcu, 0x1_0010, 4096))?;
    assert_eq!(
        ctrl.configure(&mut regs, rings, false),
        Err(Error::RingOverlap)
    );
    assert_eq!(ctrl.state(), State::Idle);
    let mut unordered = memories()?;
    unordered.reverse();
    check(ctrl.configure(&mut regs, unordered, false))?;
    post_rx(&mut regs)?;
    let mut regs = mutate(regs, |io| io.set(RingKind::RxMcu.spec().registers.count, 1));
    assert_eq!(ctrl.start(&mut regs), Err(Error::RingIndex));
    assert_eq!(ctrl.state(), State::Configured);
    let backend = regs.into_backend();
    assert_eq!(backend.get(GLOBAL) & 5, 0);
    assert_eq!(backend.get(ENABLE), 0);
    Ok(())
}

#[test]
fn poll_masks_wake_and_stale_tickets() -> Result<(), String> {
    let (mut ctrl, regs) = running()?;
    let mut regs = mutate(regs, |io| {
        io.set(STATUS, (1 << 25) | RX_MCU | RX_DATA | SW | (1 << 31));
    });
    regs = mutate(regs, |io| io.set(MCU_STATUS, 1));
    let event = check(ctrl.interrupt(&mut regs))?;
    assert_eq!(event.acknowledged, (1 << 25) | RX_MCU | RX_DATA | SW);
    assert_eq!(event.firmware_status, 1);
    let [Some(tx), Some(mcu), Some(data)] = event.schedule else {
        return Err("poll group missing".into());
    };
    assert_eq!(tx.poll, Poll::Tx);
    assert_eq!(mcu.poll, Poll::RxMcu);
    assert_eq!(data.poll, Poll::RxData);
    let mut regs = mutate(regs, |io| {
        assert_eq!(io.get(ENABLE), SW);
        assert_eq!(io.get(STATUS), 1 << 31);
        io.set(STATUS, RX_DATA | SW | (1 << 4));
        io.set(MCU_STATUS, 1);
    });
    let wake = check(ctrl.interrupt(&mut regs))?;
    assert_eq!(wake.acknowledged, SW);
    assert_eq!(wake.schedule, [None; 3]);
    let again = check(ctrl.complete(&mut regs, data))?.ok_or("wake lost")?;
    assert_ne!(again, data);
    assert_eq!(ctrl.complete(&mut regs, data), Err(Error::WrongTicket));
    assert_eq!(check(ctrl.complete(&mut regs, again))?, None);
    assert_eq!(check(ctrl.complete(&mut regs, mcu))?, None);
    assert_eq!(check(ctrl.complete(&mut regs, tx))?, None);
    let event = check(ctrl.interrupt(&mut regs))?;
    assert_eq!(event.acknowledged, RX_DATA | (1 << 4));
    let next = event.schedule[0].ok_or("TX not rescheduled")?;
    check(ctrl.begin_stop(&mut regs))?;
    assert!(check(ctrl.poll_stopped(&mut regs))?);
    check(ctrl.configure(&mut regs, memories()?, false))?;
    post_rx(&mut regs)?;
    check(ctrl.start(&mut regs))?;
    assert_eq!(ctrl.complete(&mut regs, next), Err(Error::WrongTicket));
    Ok(())
}

#[test]
fn all_enabled_source_combinations() -> Result<(), String> {
    for flags in 0..16_u32 {
        for wake in [false, true] {
            let (mut ctrl, regs) = running()?;
            let status = (flags & 1) << 4 | (flags & 2) >> 1 | (flags & 4) | (flags & 8) << 26;
            let mut regs = mutate(regs, |io| {
                io.set(STATUS, status);
                io.set(MCU_STATUS, u32::from(wake));
            });
            let event = check(ctrl.interrupt(&mut regs))?;
            assert_eq!(event.acknowledged, status);
            assert_eq!(event.schedule[0].is_some(), flags & 1 != 0);
            assert_eq!(event.schedule[1].is_some(), flags & 2 != 0);
            assert_eq!(
                event.schedule[2].is_some(),
                flags & 4 != 0 || (flags & 8 != 0 && wake)
            );
            for ticket in event.schedule.into_iter().flatten() {
                assert_eq!(check(ctrl.complete(&mut regs, ticket))?, None);
            }
            assert_eq!(regs.into_backend().get(ENABLE), ALL);
        }
    }
    Ok(())
}

#[test]
fn every_start_io_failure_faults_and_masks() -> Result<(), String> {
    let (mut ctrl, mut regs) = configured()?;
    post_rx(&mut regs)?;
    let backend = regs.into_backend();
    let base = backend.events.len();
    let mut regs = Registers::new(backend, 0x20_0000);
    check(ctrl.start(&mut regs))?;
    let end = regs.into_backend().events.len();
    for index in base..end {
        let (mut ctrl, mut regs) = configured()?;
        post_rx(&mut regs)?;
        let mut regs = mutate(regs, |io| io.fail_at = Some(index));
        assert!(matches!(ctrl.start(&mut regs), Err(Error::Register(_))));
        assert_eq!(ctrl.state(), State::Faulted);
        let backend = regs.into_backend();
        assert_eq!(backend.get(ENABLE), 0);
        assert_eq!(backend.get(OUTER), 0);
    }
    Ok(())
}

#[test]
fn disconnected_device_cannot_report_idle() -> Result<(), String> {
    let mut ctrl = Controller::new();
    let mut regs = Registers::new(Mock::default(), 0x20_0000);
    check(ctrl.begin_stop(&mut regs))?;
    let mut regs = mutate(regs, |io| io.set(GLOBAL, u32::MAX));
    assert_eq!(ctrl.poll_stopped(&mut regs), Err(Error::Unavailable));
    assert_eq!(ctrl.state(), State::Faulted);
    Ok(())
}

#[test]
fn unexpected_dma_restart_faults_before_programming_rings() -> Result<(), String> {
    let (mut ctrl, regs) = configured()?;
    let mut regs = mutate(regs, |io| io.set(GLOBAL, io.get(GLOBAL) | 2));
    assert_eq!(ctrl.start(&mut regs), Err(Error::UnexpectedDmaActive));
    assert_eq!(ctrl.state(), State::Faulted);
    let backend = regs.into_backend();
    assert_eq!(backend.get(ENABLE), 0);
    assert_eq!(backend.get(OUTER), 0);
    Ok(())
}
