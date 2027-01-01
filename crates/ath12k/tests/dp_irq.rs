// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use std::collections::BTreeMap;
use std::fmt::Debug;
use wireless_ath12k::{
    ce_irq::Io,
    dp_hw::MsiVectors,
    dp_irq::{Batch, Direct, Disposition, Error, Gate, Inventory, Next, Queued, Running},
    dp_service::{GROUPS, Work},
    srng_hw::Msi,
    transport::BootIdentity,
};

fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn nz(value: u32) -> Result<NonZeroU32, String> {
    NonZeroU32::new(value).ok_or_else(|| "zero IRQ".to_owned())
}
const fn boot() -> BootIdentity {
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    }
}
fn messages(count: u32) -> Result<MsiVectors, String> {
    let messages = (0..count)
        .map(|index| Msi {
            address: 0x1000 + u64::from(index % 2) * 4,
            data: 40 + index * 3,
        })
        .collect::<Vec<_>>();
    check(MsiVectors::new(&messages))
}
fn direct() -> Result<Direct, String> {
    Ok(Direct {
        tx: [nz(1)?, nz(2)?, nz(3)?, nz(4)?],
        reo: [nz(5)?, nz(6)?, nz(7)?, nz(8)?],
        exception: nz(9)?,
        rx_release: nz(10)?,
        status: nz(11)?,
        monitor: nz(12)?,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Mask(NonZeroU32),
    Unmask(NonZeroU32),
}
struct Fake {
    masked: BTreeMap<NonZeroU32, bool>,
    events: Vec<Event>,
}
impl Fake {
    fn new(inventory: &Inventory) -> Self {
        Self {
            masked: inventory.lines().map(|irq| (irq, true)).collect(),
            events: Vec::new(),
        }
    }
}
impl Io for Fake {
    fn mask_nosync(&mut self, irq: NonZeroU32) {
        assert_eq!(self.masked.insert(irq, true), Some(false));
        self.events.push(Event::Mask(irq));
    }
    fn unmask(&mut self, irq: NonZeroU32) {
        assert_eq!(self.masked.insert(irq, false), Some(true));
        self.events.push(Event::Unmask(irq));
    }
}
fn start(inventory: Inventory) -> Result<(Gate, Fake), String> {
    let mut io = Fake::new(&inventory);
    let mut gate = Gate::new(boot(), inventory);
    check(gate.start(&mut io))?;
    assert!(io.masked.values().all(|masked| !masked));
    io.events.clear();
    Ok((gate, io))
}
fn queued(batch: &mut Batch, group: u8) -> Result<Queued, String> {
    batch[usize::from(group)]
        .take()
        .ok_or_else(|| "missing queued group".to_owned())
}
fn begin(gate: &mut Gate, batch: &mut Batch, group: u8) -> Result<Running, String> {
    check(gate.begin(queued(batch, group)?))?.ok_or_else(|| "closed".to_owned())
}

#[test]
fn dedicated_direct_rings_follow_resources_across_irq_renumbering() -> Result<(), String> {
    let mut lines = direct()?;
    lines.tx.swap(0, 3);
    lines.reo.reverse();
    let inventory = check(Inventory::direct(lines))?;
    for (index, irq) in (0u8..3).zip(lines.tx) {
        assert_eq!(inventory.dedicated_direct_ring(irq), Some(Work::Tx(index)));
    }
    for (index, irq) in (0u8..4).zip(lines.reo) {
        assert_eq!(
            inventory.dedicated_direct_ring(irq),
            Some(Work::ReoDestination(index))
        );
    }
    for irq in [
        lines.tx[3],
        lines.exception,
        lines.status,
        lines.rx_release,
        lines.monitor,
        nz(991)?,
    ] {
        assert_eq!(inventory.dedicated_direct_ring(irq), None);
    }
    Ok(())
}

#[test]
fn direct_group_masks_all_four_lines_exactly_once_and_coalesces_irqs() -> Result<(), String> {
    let lines = direct()?;
    let inventory = check(Inventory::direct(lines))?;
    let (mut gate, mut io) = start(inventory)?;
    let mut batch = check(gate.interrupt(boot(), lines.exception, &mut io))?;
    assert_eq!(
        batch
            .iter()
            .flatten()
            .map(Queued::group)
            .collect::<Vec<_>>(),
        [3]
    );
    let mask = [
        Event::Mask(lines.tx[3]),
        Event::Mask(lines.exception),
        Event::Mask(lines.rx_release),
        Event::Mask(lines.status),
    ];
    assert_eq!(io.events, mask);
    assert!(
        check(gate.interrupt(boot(), lines.status, &mut io))?
            .iter()
            .all(Option::is_none)
    );
    let running = begin(&mut gate, &mut batch, 3)?;
    assert!(
        check(gate.interrupt(boot(), lines.rx_release, &mut io))?
            .iter()
            .all(Option::is_none)
    );
    let Next::Poll(queued) = check(gate.finish(running, Disposition::Rearm, &mut io))? else {
        return Err("missed retrigger".to_owned());
    };
    assert_eq!(io.events, mask);
    let running = check(gate.begin(queued))?.ok_or("closed")?;
    assert!(matches!(
        check(gate.finish(running, Disposition::Rearm, &mut io))?,
        Next::Idle
    ));
    assert_eq!(
        &io.events[4..],
        [
            Event::Unmask(lines.tx[3]),
            Event::Unmask(lines.exception),
            Event::Unmask(lines.rx_release),
            Event::Unmask(lines.status)
        ]
    );
    assert!(io.masked.values().all(|masked| !masked));
    gate.close(&mut io);
    assert!(gate.drained());
    assert!(io.masked.values().all(|masked| *masked));
    assert_eq!(gate.start(&mut io), Err(Error::State));
    Ok(())
}

#[test]
fn every_msi_vector_count_matches_hardware_modulo_group_mapping() -> Result<(), String> {
    for count in 1..=16 {
        let vectors = (100..100 + count).map(nz).collect::<Result<Vec<_>, _>>()?;
        let msi = messages(count)?;
        let inventory = check(Inventory::hybrid(&msi, &vectors))?;
        assert!(
            inventory
                .lines()
                .all(|irq| inventory.dedicated_direct_ring(irq).is_none())
        );
        assert_eq!(
            inventory.lines().count(),
            usize::try_from(count.min(u32::from(GROUPS))).map_err(|error| error.to_string())?
        );
        for group in 0..GROUPS {
            let vector =
                usize::try_from(u32::from(group) % count).map_err(|error| error.to_string())?;
            assert!(inventory.active(group));
            assert_eq!(msi.group(group).data, 40 + (u32::from(group) % count) * 3);
            for (index, irq) in vectors.iter().copied().enumerate() {
                assert_eq!(
                    inventory
                        .groups(irq)
                        .is_some_and(|mask| mask & (1 << group) != 0),
                    index == vector
                );
            }
        }
    }
    let mut duplicate = direct()?;
    duplicate.status = duplicate.tx[0];
    assert_eq!(Inventory::direct(duplicate), Err(Error::AliasedLine));
    let msi = messages(2)?;
    assert_eq!(Inventory::hybrid(&msi, &[nz(1)?]), Err(Error::Inventory));
    assert_eq!(
        Inventory::hybrid(&msi, &[nz(1)?, nz(1)?]),
        Err(Error::AliasedLine)
    );
    Ok(())
}

#[test]
fn shared_vector_rearms_only_after_all_groups_finish_including_deferred_retry() -> Result<(), String>
{
    let lines = [nz(100)?, nz(101)?, nz(102)?, nz(103)?];
    let msi = messages(4)?;
    let (mut gate, mut io) = start(check(Inventory::hybrid(&msi, &lines))?)?;
    let mut batch = check(gate.request(boot(), 0, &mut io))?;
    assert_eq!(
        batch
            .iter()
            .flatten()
            .map(Queued::group)
            .collect::<Vec<_>>(),
        [0, 4, 8]
    );
    assert_eq!(io.events, [Event::Mask(lines[0])]);
    let a = begin(&mut gate, &mut batch, 0)?;
    let b = begin(&mut gate, &mut batch, 4)?;
    let c = begin(&mut gate, &mut batch, 8)?;
    assert!(matches!(
        check(gate.finish(c, Disposition::Rearm, &mut io))?,
        Next::Idle
    ));
    let Next::Process(deferred) = check(gate.finish(b, Disposition::Defer, &mut io))? else {
        return Err("missing deferred owner".to_owned());
    };
    assert_eq!(deferred.group(), 4);
    assert!(matches!(
        check(gate.finish(a, Disposition::Rearm, &mut io))?,
        Next::Idle
    ));
    assert_eq!(io.events, [Event::Mask(lines[0])]);
    let queued = check(gate.resume(deferred))?.ok_or("closed")?;
    let b = check(gate.begin(queued))?.ok_or("closed")?;
    assert!(matches!(
        check(gate.finish(b, Disposition::Rearm, &mut io))?,
        Next::Idle
    ));
    assert_eq!(io.events, [Event::Mask(lines[0]), Event::Unmask(lines[0])]);
    Ok(())
}

#[test]
fn closing_running_queued_deferred_and_faulted_groups_never_rearms() -> Result<(), String> {
    let lines = direct()?;
    let (mut gate, mut io) = start(check(Inventory::direct(lines))?)?;
    let mut a = check(gate.interrupt(boot(), lines.tx[0], &mut io))?;
    let mut b = check(gate.interrupt(boot(), lines.tx[1], &mut io))?;
    let mut c = check(gate.interrupt(boot(), lines.tx[2], &mut io))?;
    let mut d = check(gate.interrupt(boot(), lines.exception, &mut io))?;
    let a = begin(&mut gate, &mut a, 0)?;
    let b = queued(&mut b, 1)?;
    let c = begin(&mut gate, &mut c, 2)?;
    let d = begin(&mut gate, &mut d, 3)?;
    let Next::Process(c) = check(gate.finish(c, Disposition::Defer, &mut io))? else {
        return Err("missing deferred owner".to_owned());
    };
    assert!(matches!(
        check(gate.finish(d, Disposition::Fault, &mut io))?,
        Next::Idle
    ));
    let error = gate.cancel_poll(b).err().ok_or("cancelled open gate")?;
    assert_eq!(error.reason, Error::State);
    let b = error.owner;
    gate.close(&mut io);
    assert!(!gate.drained());
    let events = io.events.len();
    assert!(matches!(
        check(gate.finish(a, Disposition::Repoll, &mut io))?,
        Next::Idle
    ));
    check(gate.cancel_poll(b))?;
    check(gate.cancel_process(c))?;
    assert!(gate.drained());
    assert_eq!(io.events.len(), events);
    assert!(io.masked.values().all(|masked| *masked));
    assert!(
        check(gate.interrupt(boot(), lines.tx[0], &mut io))?
            .iter()
            .all(Option::is_none)
    );
    Ok(())
}

#[test]
fn napi_completion_plan_respects_every_budget_and_kernel_handshake() {
    use wireless_ath12k::dp_irq::PollPlan;
    for budget in 0..=64 {
        for packets in 0..=budget + 1 {
            for disposition in [
                Disposition::Rearm,
                Disposition::Repoll,
                Disposition::Defer,
                Disposition::Fault,
            ] {
                for closed in [false, true] {
                    let actual = if packets > budget {
                        Disposition::Fault
                    } else {
                        disposition
                    };
                    let plan = PollPlan::new(budget, packets, disposition, closed);
                    match plan {
                        PollPlan::Retain { returned } => {
                            assert_eq!(returned, budget);
                            assert!(budget == 0 || (!closed && actual == Disposition::Repoll));
                            for completed in [false, true] {
                                let result = plan.finish(completed);
                                assert_eq!(result.returned, budget);
                                assert_eq!(result.disposition, Disposition::Repoll);
                                assert!(!result.reschedule);
                            }
                        }
                        PollPlan::Complete {
                            returned,
                            disposition,
                        } => {
                            assert!(budget > 0);
                            assert_eq!(
                                returned,
                                if packets > budget {
                                    0
                                } else {
                                    packets.min(budget - 1)
                                }
                            );
                            assert_eq!(
                                disposition,
                                if closed { Disposition::Rearm } else { actual }
                            );
                            let failed = plan.finish(false);
                            assert_eq!(failed.disposition, Disposition::Repoll);
                            assert!(!failed.reschedule);
                            let completed = plan.finish(true);
                            assert_eq!(completed.disposition, disposition);
                            assert!(completed.reschedule);
                            assert_eq!(completed.returned, returned);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn startup_snapshots_all_groups_before_any_shared_vector_unmasks() -> Result<(), String> {
    let line = nz(100)?;
    let inventory = check(Inventory::hybrid(&messages(1)?, &[line]))?;
    let mut io = Fake::new(&inventory);
    let mut gate = Gate::new(boot(), inventory);
    let mut batch = check(gate.start_poll(&mut io))?;
    assert_eq!(batch.iter().flatten().count(), usize::from(GROUPS));
    assert_eq!(io.events, [] as [Event; 0]);
    assert!(gate.start_poll(&mut io).is_err());
    for group in 0..GROUPS {
        let running = begin(&mut gate, &mut batch, group)?;
        assert!(matches!(
            check(gate.finish(running, Disposition::Rearm, &mut io))?,
            Next::Idle
        ));
        if group + 1 < GROUPS {
            assert_eq!(io.events, [] as [Event; 0]);
        }
    }
    assert_eq!(io.events, [Event::Unmask(line)]);
    Ok(())
}

#[test]
fn recovery_pause_joins_all_original_groups_then_repolls_same_inventory() -> Result<(), String> {
    let inventory = check(Inventory::hybrid(
        &messages(3)?,
        &[nz(101)?, nz(102)?, nz(103)?],
    ))?;
    let (mut gate, mut io) = start(inventory)?;
    let mut batch = check(gate.interrupt(boot(), nz(101)?, &mut io))?;
    let running = begin(&mut gate, &mut batch, 0)?;
    let second = begin(&mut gate, &mut batch, 3)?;
    let Next::Process(deferred) = check(gate.finish(second, Disposition::Defer, &mut io))? else {
        return Err("missing original process ticket".into());
    };
    check(gate.pause(&mut io))?;
    assert!(io.masked.values().all(|masked| *masked));
    assert!(!gate.paused_drained());
    assert!(!gate.drained());
    assert!(matches!(gate.resume_poll(&mut io), Err(Error::State)));
    assert!(
        check(gate.interrupt(boot(), nz(102)?, &mut io))?
            .iter()
            .all(Option::is_none)
    );
    assert!(
        check(gate.request(boot(), 0, &mut io))?
            .iter()
            .all(Option::is_none)
    );
    assert!(matches!(
        check(gate.finish(running, Disposition::Repoll, &mut io))?,
        Next::Idle
    ));
    check(gate.cancel_process(deferred))?;
    for ticket in batch.into_iter().flatten() {
        check(gate.cancel_poll(ticket))?;
    }
    assert!(gate.paused_drained());
    assert!(!gate.drained());
    let batch = check(gate.resume_poll(&mut io))?;
    assert!(io.masked.values().all(|masked| *masked));
    assert_eq!(batch.iter().flatten().count(), usize::from(GROUPS));
    for ticket in batch.into_iter().flatten() {
        let running = check(gate.begin(ticket))?.ok_or("recovery poll missing")?;
        assert!(matches!(
            check(gate.finish(running, Disposition::Rearm, &mut io))?,
            Next::Idle
        ));
    }
    assert!(io.masked.values().all(|masked| !*masked));
    check(gate.pause(&mut io))?;
    gate.close(&mut io);
    assert!(gate.drained());
    assert!(matches!(gate.resume_poll(&mut io), Err(Error::State)));
    Ok(())
}

#[test]
fn in_flight_fault_during_pause_cannot_be_reopened() -> Result<(), String> {
    let inventory = check(Inventory::direct(direct()?))?;
    let (mut gate, mut io) = start(inventory)?;
    let mut batch = check(gate.interrupt(boot(), nz(1)?, &mut io))?;
    let running = begin(&mut gate, &mut batch, 0)?;
    check(gate.pause(&mut io))?;
    assert!(matches!(
        check(gate.finish(running, Disposition::Fault, &mut io))?,
        Next::Idle
    ));
    assert!(!gate.paused_drained());
    assert!(matches!(gate.resume_poll(&mut io), Err(Error::State)));
    gate.close(&mut io);
    assert!(gate.drained());
    Ok(())
}
