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
const MCU_ENABLE: u32 = 0xd_41f4;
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
    assert_eq!(backend.get(MCU_ENABLE) & 0x3f, 0x3f);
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
fn firmware_recovery_never_schedules_ordinary_completions() -> Result<(), String> {
    for recovery in (1..32_u32).map(|bits| bits << 1) {
        let (mut ctrl, regs) = running()?;
        let mut regs = mutate(regs, |io| {
            io.set(STATUS, SW | RX_MCU | RX_DATA | (1 << 4));
            io.set(MCU_STATUS, recovery | 1);
            io.events.clear();
        });
        assert_eq!(
            ctrl.interrupt(&mut regs),
            Err(Error::FirmwareRecovery(recovery | 1))
        );
        assert_eq!(ctrl.state(), State::Faulted);
        assert!(ctrl.interrupt(&mut regs).is_err());
        let bus = regs.into_backend();
        assert_eq!(bus.get(MCU_STATUS), 0);
        assert_eq!(bus.get(ENABLE), 0);
        assert_eq!(bus.get(OUTER), 0);
        assert!(bus.events.iter().all(|event| !matches!(
            event, Event::Write(ENABLE | OUTER, value) if *value != 0
        )));
    }
    Ok(())
}

#[test]
fn recovery_during_retained_suspend_prevents_resume() -> Result<(), String> {
    for bit in 1..=5 {
        let (mut ctrl, regs) = suspended()?;
        let status = 1 << bit;
        let mut regs = mutate(regs, |bus| {
            bus.set(MCU_STATUS, status);
            bus.events.clear();
        });
        assert_eq!(
            ctrl.resume_retained(&mut regs),
            Err(Error::FirmwareRecovery(status))
        );
        assert_eq!(ctrl.state(), State::Faulted);
        let bus = regs.into_backend();
        assert_eq!(bus.get(MCU_STATUS), status);
        assert_eq!(bus.get(ENABLE), 0);
        assert_eq!(bus.get(OUTER), 0);
        assert!(bus.events.iter().all(|event| !matches!(
            event, Event::Write(GLOBAL, value) if value & 5 != 0
        )));
    }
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

fn suspended() -> Result<(Controller, Registers<Mock>), String> {
    let (mut ctrl, mut regs) = running()?;
    // Exercise nonzero, wrapped cursors, not just the startup inventory.
    regs = mutate(regs, |bus| {
        for ring in wireless_mt7925::pci::RINGS {
            let spec = ring.spec();
            bus.set(spec.registers.cpu_index, 7);
            bus.set(spec.registers.dma_index, 5);
        }
    });
    check(ctrl.close_interrupts(&mut regs))?;
    check(ctrl.begin_suspend(&mut regs))?;
    assert!(check(ctrl.poll_suspended(&mut regs))?);
    Ok((ctrl, regs))
}

#[test]
fn retained_suspend_never_resets_live_indices() -> Result<(), String> {
    let (mut ctrl, mut regs) = running()?;
    check(ctrl.close_interrupts(&mut regs))?;
    regs = mutate(regs, |bus| bus.set(GLOBAL, bus.get(GLOBAL) | 2 | 8));
    check(ctrl.begin_suspend(&mut regs))?;
    assert_eq!(ctrl.state(), State::Suspending);
    assert!(!check(ctrl.poll_suspended(&mut regs))?);
    regs = mutate(regs, |bus| bus.set(GLOBAL, bus.get(GLOBAL) & !(2 | 8)));
    assert!(check(ctrl.poll_suspended(&mut regs))?);
    assert_eq!(ctrl.state(), State::Suspended);
    let mut regs = mutate(regs, |bus| bus.events.clear());
    let tickets = check(ctrl.resume_retained(&mut regs))?;
    assert_eq!(ctrl.state(), State::Running);
    assert_eq!(tickets.map(|ticket| ticket.poll), Poll::ALL);
    let bus = regs.into_backend();
    assert_eq!(bus.get(GLOBAL) & 5, 5);
    assert_eq!(bus.get(ENABLE), ALL & !(RX_DATA | RX_MCU));
    assert_eq!(bus.get(OUTER), 0xff);
    assert!(bus.events.iter().all(|event| !matches!(event, Event::Write(offset, _) if *offset == 0xd_420c || *offset == 0xd_4280 || wireless_mt7925::pci::RINGS.iter().any(|kind| {
        let r = kind.spec().registers;
        [r.descriptor_base, r.count, r.cpu_index, r.dma_index].contains(offset)
    }))));
    Ok(())
}

#[test]
fn changed_retention_never_enables_dma() -> Result<(), String> {
    let mut changes = vec![(0x2120, 0), (GLOBAL, 0), (GLOBAL, 5)];
    for kind in wireless_mt7925::pci::RINGS {
        let r = kind.spec().registers;
        changes.extend([
            (r.descriptor_base, 0),
            (r.count, 1),
            (r.cpu_index, 8),
            (r.dma_index, 6),
        ]);
    }
    for (offset, value) in changes {
        let (mut ctrl, regs) = suspended()?;
        let mut regs = mutate(regs, |bus| {
            bus.set(offset, value);
            bus.events.clear();
        });
        assert_eq!(ctrl.resume_retained(&mut regs), Err(Error::RetentionLost));
        assert_eq!(ctrl.state(), State::Faulted);
        let bus = regs.into_backend();
        assert_eq!(bus.get(ENABLE), 0);
        assert_eq!(bus.get(OUTER), 0);
        assert!(
            bus.events
                .iter()
                .all(|event| !matches!(event, Event::Write(GLOBAL, value) if value & 5 != 0))
        );
    }
    Ok(())
}

#[test]
fn resume_io_failures_fault_and_mask() -> Result<(), String> {
    let (mut ctrl, regs) = suspended()?;
    let mut regs = mutate(regs, |bus| bus.events.clear());
    check(ctrl.resume_retained(&mut regs))?;
    let accesses = regs.into_backend().events.len();
    for fail_at in 0..accesses {
        let (mut ctrl, regs) = suspended()?;
        let mut regs = mutate(regs, |bus| {
            bus.events.clear();
            bus.fail_at = Some(fail_at);
        });
        assert!(ctrl.resume_retained(&mut regs).is_err());
        assert_eq!(ctrl.state(), State::Faulted);
        let bus = regs.into_backend();
        assert_eq!(bus.get(ENABLE), 0);
        assert_eq!(bus.get(OUTER), 0);
    }
    Ok(())
}

mod plane {
    use super::*;
    use std::{cell::RefCell, num::NonZeroU64, rc::Rc};
    use wireless_mt7925::{
        boot::Control,
        mmio::Address,
        plane::{Disposition, Error as PlaneError, Plane, Schedule},
        session::Epoch,
    };

    #[derive(Debug, Clone, Default)]
    struct Bus(Rc<RefCell<Mock>>);

    impl Io for Bus {
        type Error = usize;

        fn read32(&mut self, offset: u32) -> Result<u32, usize> {
            self.0.borrow_mut().read32(offset)
        }

        fn write32(&mut self, offset: u32, value: u32) -> Result<(), usize> {
            self.0.borrow_mut().write32(offset, value)
        }
    }

    fn setup() -> Result<(Plane<Bus>, Bus), String> {
        let bus = Bus::default();
        let epoch = Epoch {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        };
        let mut plane = Plane::new(epoch, Registers::new(bus.clone(), 0x20_0000));
        check(plane.begin_stop())?;
        assert!(check(plane.poll_stopped())?);
        check(plane.configure(memories()?, true))?;
        check(plane.transaction(|regs, _| {
            for kind in [RingKind::RxMcu, RingKind::RxData] {
                regs.write(Address::Bar(kind.spec().registers.cpu_index), 8)
                    .map_err(wireless_mt7925::boot::Error::Register)?;
            }
            Ok(())
        }))?;
        check(plane.start())?;
        Ok((plane, bus))
    }

    fn inject(
        plane: &mut Plane<Bus>,
        bus: &Bus,
        status: u32,
        wake: bool,
    ) -> Result<wireless_mt7925::plane::Dispatch, String> {
        {
            let mut io = bus.0.borrow_mut();
            let previous = io.get(STATUS);
            io.set(STATUS, previous | status);
            io.set(MCU_STATUS, u32::from(wake));
        }
        check(plane.interrupt())?.ok_or_else(|| "interrupt not admitted".to_owned())
    }

    #[test]
    fn recovery_closes_epoch_and_joins_existing_workers() -> Result<(), String> {
        let (mut plane, bus) = setup()?;
        inject(&mut plane, &bus, RX_DATA | RX_MCU, false)?;
        let active = check(plane.begin(Poll::RxData))?.ok_or("data")?;
        {
            let mut io = bus.0.borrow_mut();
            io.set(STATUS, SW | (1 << 4));
            io.set(MCU_STATUS, 4);
        }
        assert_eq!(
            plane.interrupt(),
            Err(PlaneError::Dma(Error::FirmwareRecovery(4)))
        );
        // The adapter closes the plane and mailbox under its IRQ lock.
        check(plane.close())?;
        assert!(plane.is_closed());
        assert_eq!(check(plane.begin(Poll::RxMcu))?, None);
        assert_eq!(check(plane.finish(active, Disposition::More))?, None);
        assert_eq!(check(plane.interrupt())?, None);
        assert_eq!(bus.0.borrow().get(ENABLE), 0);
        assert_eq!(bus.0.borrow().get(OUTER), 0);
        Ok(())
    }

    #[test]
    fn tx_progress_does_not_wait_for_busy_command_reap() -> Result<(), String> {
        let (mut plane, bus) = setup()?;
        let first = inject(&mut plane, &bus, 1 << 4, false)?;
        assert!(first.tx_progress);
        assert_eq!(
            first.schedule[0],
            Some(Schedule {
                poll: Poll::Tx,
                delayed: false
            })
        );
        assert_eq!(bus.0.borrow().get(ENABLE), ALL);
        let work = check(plane.begin(Poll::Tx))?.ok_or("TX work")?;
        assert_eq!(plane.begin(Poll::Tx), Err(PlaneError::Busy));
        let next = inject(&mut plane, &bus, 1 << 25, false)?;
        assert!(next.tx_progress);
        assert!(next.schedule[0].is_some());
        let third = inject(&mut plane, &bus, 1 << 26, false)?;
        assert!(third.tx_progress);
        assert_eq!(third.schedule, [None; 3]);
        assert_eq!(bus.0.borrow().get(ENABLE), ALL);
        assert_eq!(check(plane.finish(work, Disposition::Retry))?, None);
        let queued = check(plane.begin(Poll::Tx))?.ok_or("coalesced IRQ")?;
        assert_ne!(work, queued);
        assert_eq!(
            plane.finish(work, Disposition::Idle),
            Err(PlaneError::WrongTicket)
        );
        assert_eq!(check(plane.finish(queued, Disposition::Idle))?, None);
        assert_eq!(check(plane.begin(Poll::Tx))?, None);
        Ok(())
    }

    #[test]
    fn rx_retains_mask_for_budget_and_retry_then_handles_deferred_wake() -> Result<(), String> {
        let (mut plane, bus) = setup()?;
        let initial = inject(&mut plane, &bus, RX_DATA | RX_MCU, false)?;
        assert!(initial.schedule[1].is_some() && initial.schedule[2].is_some());
        assert_eq!(bus.0.borrow().get(ENABLE), ALL & !(RX_DATA | RX_MCU));
        let data = check(plane.begin(Poll::RxData))?.ok_or("data")?;
        let mcu = check(plane.begin(Poll::RxMcu))?.ok_or("MCU")?;
        assert_eq!(
            check(plane.finish(data, Disposition::More))?,
            Some(Schedule {
                poll: Poll::RxData,
                delayed: false
            })
        );
        assert_eq!(check(plane.begin(Poll::RxData))?, Some(data));
        let wake = inject(&mut plane, &bus, SW | RX_DATA, true)?;
        assert_eq!(wake.acknowledged, SW);
        assert_eq!(wake.schedule, [None; 3]);
        assert_eq!(
            check(plane.finish(data, Disposition::Retry))?,
            Some(Schedule {
                poll: Poll::RxData,
                delayed: true
            })
        );
        assert_eq!(check(plane.begin(Poll::RxData))?, Some(data));
        assert_eq!(
            check(plane.finish(data, Disposition::Idle))?,
            Some(Schedule {
                poll: Poll::RxData,
                delayed: false
            })
        );
        let again = check(plane.begin(Poll::RxData))?.ok_or("deferred wake")?;
        assert_ne!(data, again);
        assert_eq!(check(plane.finish(again, Disposition::Idle))?, None);
        assert_eq!(bus.0.borrow().get(ENABLE), ALL & !RX_MCU);
        assert_eq!(check(plane.finish(mcu, Disposition::Idle))?, None);
        assert_eq!(bus.0.borrow().get(ENABLE), ALL);
        Ok(())
    }

    #[test]
    fn close_cancels_admission_without_claiming_dma_quiescence() -> Result<(), String> {
        let (mut plane, bus) = setup()?;
        assert_eq!(plane.begin_stop(), Err(PlaneError::AdmissionOpen));
        inject(&mut plane, &bus, RX_MCU | RX_DATA | (1 << 4), false)?;
        let rx = check(plane.begin(Poll::RxMcu))?.ok_or("RX ticket")?;
        check(plane.close())?;
        assert!(plane.is_closed());
        assert_eq!(plane.dma_state(), State::Quiescing);
        assert_eq!(bus.0.borrow().get(ENABLE), 0);
        assert_eq!(bus.0.borrow().get(OUTER), 0);
        assert_eq!(bus.0.borrow().get(GLOBAL) & 5, 5);
        assert_eq!(check(plane.finish(rx, Disposition::More))?, None);
        assert_eq!(check(plane.begin(Poll::Tx))?, None);
        assert_eq!(check(plane.begin(Poll::RxData))?, None);
        assert_eq!(check(plane.interrupt())?, None);
        assert_eq!(
            plane.transaction(|_, _| Ok(())),
            Err(wireless_mt7925::boot::Error::Closed)
        );
        assert_eq!(plane.start(), Err(PlaneError::Closed));
        check(plane.begin_stop())?;
        assert!(check(plane.poll_stopped())?);
        assert_eq!(plane.dma_state(), State::Idle);
        Ok(())
    }
    #[test]
    fn idle_mcu_event_kicks_maintenance_without_tx_interrupt() -> Result<(), String> {
        let (mut plane, bus) = setup()?;
        let rx = inject(&mut plane, &bus, RX_MCU, false)?;
        assert!(!rx.tx_progress);
        let work = check(plane.begin(Poll::RxMcu))?.ok_or("RX work")?;
        assert_eq!(check(plane.finish(work, Disposition::Idle))?, None);
        assert_eq!(
            check(plane.request_maintenance())?,
            Some(Schedule {
                poll: Poll::Tx,
                delayed: false
            })
        );
        assert_eq!(check(plane.request_maintenance())?, None);
        assert_eq!(bus.0.borrow().get(ENABLE), ALL);
        let first = check(plane.begin(Poll::Tx))?.ok_or("maintenance")?;
        assert!(check(plane.request_maintenance())?.is_some());
        assert_eq!(check(plane.finish(first, Disposition::Retry))?, None);
        let second = check(plane.begin(Poll::Tx))?.ok_or("new maintenance")?;
        assert_ne!(first, second);
        assert_eq!(check(plane.finish(second, Disposition::Idle))?, None);
        check(plane.close())?;
        assert_eq!(plane.request_maintenance(), Err(PlaneError::Closed));
        Ok(())
    }

    #[test]
    fn pause_joins_active_callbacks_and_resume_kicks_every_group() -> Result<(), String> {
        let (mut plane, bus) = setup()?;
        inject(&mut plane, &bus, RX_MCU | RX_DATA | (1 << 4), false)?;
        let rx = check(plane.begin(Poll::RxMcu))?.ok_or("RX ticket")?;
        check(plane.pause())?;
        assert!(plane.is_paused());
        assert!(!plane.is_closed());
        assert_eq!(plane.begin_suspend(), Err(PlaneError::Busy));
        assert_eq!(check(plane.interrupt())?, None);
        assert_eq!(check(plane.request_maintenance())?, None);
        assert_eq!(check(plane.begin(Poll::RxData))?, None);
        assert_eq!(check(plane.finish(rx, Disposition::More))?, None);
        assert_eq!(plane.begin_stop(), Err(PlaneError::AdmissionOpen));
        check(plane.begin_suspend())?;
        assert!(check(plane.poll_suspended())?);
        assert_eq!(
            check(plane.resume_retained())?,
            Poll::ALL.map(|poll| Some(Schedule {
                poll,
                delayed: false
            }))
        );
        assert!(!plane.is_paused());
        assert_eq!(
            plane.finish(rx, Disposition::Idle),
            Err(PlaneError::WrongTicket)
        );
        for poll in Poll::ALL {
            let ticket = check(plane.begin(poll))?.ok_or("resume ticket")?;
            assert_ne!(ticket, rx);
            assert_eq!(check(plane.finish(ticket, Disposition::Idle))?, None);
        }
        assert_eq!(bus.0.borrow().get(ENABLE), ALL);
        assert_eq!(bus.0.borrow().get(OUTER), 0xff);
        Ok(())
    }
}
