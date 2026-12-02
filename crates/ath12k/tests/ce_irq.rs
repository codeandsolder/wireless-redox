// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_irq::{Disposition, Error, Gate, Io, Lines, Queued, Schedule},
    ce_owner::Identity,
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn inventory() -> [Option<NonZeroU32>; 12] {
    [100, 103, 106, 109, 0, 115, 0, 0, 0, 127, 0, 0].map(NonZeroU32::new)
}

const fn pipe(pipe: u8) -> Identity {
    Identity { boot: BOOT, pipe }
}

fn deliver(gate: &mut Gate, pipe: u8, io: &mut Backend) -> Result<Option<Queued>, Error> {
    let irq = inventory()[usize::from(pipe)].ok_or(Error::Inventory)?;
    let mut batch = gate.interrupt(BOOT, irq, io)?;
    let result = batch[usize::from(pipe)].take();
    assert!(batch.iter().all(Option::is_none));
    Ok(result)
}

#[derive(Debug, Default)]
struct Backend {
    depth: [u8; 12],
    masks: Vec<u32>,
    unmasks: Vec<u32>,
}

impl Backend {
    fn registered() -> Self {
        Self {
            depth: [1; 12],
            ..Self::default()
        }
    }
}

impl Io for Backend {
    fn mask_nosync(&mut self, line: NonZeroU32) {
        let pipe = ((line.get() - 100) / 3) as usize;
        self.depth[pipe] += 1;
        self.masks.push(line.get());
    }
    fn unmask(&mut self, line: NonZeroU32) {
        let pipe = ((line.get() - 100) / 3) as usize;
        self.depth[pipe] -= 1;
        self.unmasks.push(line.get());
    }
}

#[test]
fn shutdown_cannot_double_mask_or_rearm_running_work() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    let mut io = Backend::registered();
    assert!(deliver(&mut gate, 1, &mut io)?.is_none());
    gate.start(&mut io)?;
    assert_eq!(io.unmasks, [100, 103, 106, 109, 115, 127]);
    assert!(gate.request_poll(pipe(3), Schedule::Immediate)?.is_none());
    let queued = deliver(&mut gate, 1, &mut io)?.ok_or(Error::State)?;
    assert!(deliver(&mut gate, 1, &mut io)?.is_none());
    let running = gate
        .begin(queued)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let queued = deliver(&mut gate, 2, &mut io)?.ok_or(Error::State)?;
    let cancel = deliver(&mut gate, 3, &mut io)?.ok_or(Error::State)?;
    let closed = gate.close(&mut io);
    assert_eq!(closed.boot(), BOOT);
    assert_eq!(
        closed
            .lines()
            .iter()
            .map(NonZeroU32::get)
            .collect::<Vec<_>>(),
        [100, 103, 106, 109, 115, 127]
    );
    assert_eq!(io.masks, [103, 106, 109, 100, 115, 127]);
    assert_eq!(io.depth, [1; 12]);
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    assert!(!gate.drained());
    assert!(
        gate.finish(running, Disposition::Rearm, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(
        gate.begin(queued)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(!gate.drained());
    gate.cancel(cancel).map_err(|failure| failure.reason)?;
    assert!(gate.drained());
    let _closed = gate.close(&mut io);
    assert_eq!(io.masks, [103, 106, 109, 100, 115, 127]);
    assert_eq!(io.unmasks, [100, 103, 106, 109, 115, 127]);
    assert_eq!(gate.start(&mut io), Err(Error::State));
    Ok(())
}

#[test]
fn completed_work_rearms_exactly_once_and_stale_boot_cannot_touch_irqs() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let stale = Identity {
        boot: BootIdentity {
            generation: BOOT.generation.saturating_add(1),
            ..BOOT
        },
        pipe: 1,
    };
    assert!(matches!(
        gate.interrupt(stale.boot, NonZeroU32::MIN, &mut io),
        Err(Error::WrongBoot)
    ));
    assert!(matches!(
        gate.interrupt(BOOT, NonZeroU32::MIN, &mut io),
        Err(Error::UnknownLine)
    ));
    assert!(gate.interrupt(BOOT, NonZeroU32::MIN, &mut io).is_err());
    for _ in 0..10 {
        let ticket = deliver(&mut gate, 1, &mut io)?.ok_or(Error::State)?;
        let running = gate
            .begin(ticket)
            .map_err(|failure| failure.reason)?
            .ok_or(Error::State)?;
        assert!(deliver(&mut gate, 1, &mut io)?.is_none());
        let retry = gate
            .finish(running, Disposition::Rearm, &mut io)
            .map_err(|failure| failure.reason)?
            .ok_or(Error::State)?;
        let running = gate
            .begin(retry)
            .map_err(|failure| failure.reason)?
            .ok_or(Error::State)?;
        assert!(
            gate.finish(running, Disposition::Rearm, &mut io)
                .map_err(|failure| failure.reason)?
                .is_none()
        );
    }
    assert_eq!(io.masks, [103; 10]);
    assert_eq!(&io.unmasks[6..], &[103; 10]);
    assert_eq!(io.depth[1], 0);
    let _closed = gate.close(&mut io);
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn rejects_missing_extra_and_aliased_physical_irq_lines() {
    let mut lines = inventory();
    lines[1] = None;
    assert_eq!(Lines::direct(lines), Err(Error::Inventory));
    let mut lines = inventory();
    lines[4] = NonZeroU32::new(999);
    assert_eq!(Lines::direct(lines), Err(Error::Inventory));
    let mut lines = inventory();
    lines[2] = lines[1];
    assert_eq!(Lines::direct(lines), Err(Error::AliasedLine));
}

#[test]
fn rejected_work_handoffs_return_the_original_ticket() -> Result<(), Error> {
    let lines = Lines::direct(inventory())?;
    let mut gate = Gate::new(BOOT, lines);
    let stale_boot = BootIdentity {
        generation: BOOT.generation.saturating_add(1),
        ..BOOT
    };
    let mut stale = Gate::new(stale_boot, lines);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = deliver(&mut gate, 1, &mut io)?.ok_or(Error::State)?;
    let rejected = stale.begin(ticket).err().ok_or(Error::State)?;
    assert_eq!(rejected.reason, Error::WrongBoot);
    let rejected = gate.cancel(rejected.work).err().ok_or(Error::State)?;
    assert_eq!(rejected.reason, Error::State);
    let running = gate
        .begin(rejected.work)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let rejected = stale
        .finish(running, Disposition::Rearm, &mut io)
        .err()
        .ok_or(Error::State)?;
    assert_eq!(rejected.reason, Error::WrongBoot);
    let _closed = gate.close(&mut io);
    assert!(
        gate.finish(rejected.work, Disposition::Rearm, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn budget_continuations_keep_single_mask_and_shutdown_cancels_retry() -> Result<(), Error> {
    use wireless_ath12k::ce_owner::Reaped;
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = deliver(&mut gate, 1, &mut io)?.ok_or(Error::State)?;
    assert_eq!(ticket.schedule(), Schedule::Immediate);
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let more = Reaped {
        completed: 8,
        ready: 4,
        blocked: 0,
    };
    let ticket = gate
        .finish(running, more.into(), &mut io)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert_eq!(ticket.schedule(), Schedule::Immediate);
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let blocked = Reaped {
        completed: 4,
        ready: 0,
        blocked: 1,
    };
    let ticket = gate
        .finish(running, blocked.into(), &mut io)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert_eq!(ticket.schedule(), Schedule::Delayed);
    assert_eq!(io.masks, [103]);
    assert_eq!(io.depth[1], 1);
    assert_eq!(io.unmasks.len(), 6);
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let _closed = gate.close(&mut io);
    assert!(
        gate.finish(running, Disposition::Continue(Schedule::Immediate), &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn faulted_service_remains_masked_until_recovery() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = deliver(&mut gate, 2, &mut io)?.ok_or(Error::State)?;
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.finish(running, Disposition::Fault, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(deliver(&mut gate, 2, &mut io)?.is_none());
    assert_eq!(io.depth[2], 1);
    let _closed = gate.close(&mut io);
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn poll_only_service_coalesces_queued_triggers_and_replays_running_trigger() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    let mut io = Backend::registered();
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    gate.start(&mut io)?;
    assert!(gate.request_poll(pipe(6), Schedule::Immediate)?.is_none());
    assert!(gate.request_poll(pipe(1), Schedule::Immediate)?.is_none());
    let ticket = gate
        .request_poll(pipe(4), Schedule::Delayed)?
        .ok_or(Error::State)?;
    assert_eq!(ticket.schedule(), Schedule::Delayed);
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    let ticket = gate
        .finish(running, Disposition::Rearm, &mut io)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert_eq!(ticket.schedule(), Schedule::Immediate);
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let ticket = gate
        .finish(running, Disposition::Continue(Schedule::Immediate), &mut io)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert_eq!(io.masks, [] as [u32; 0]);
    assert_eq!(io.unmasks.len(), 6);
    let _closed = gate.close(&mut io);
    assert!(!gate.drained());
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    assert!(
        gate.begin(ticket)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn poll_fault_beats_retrigger_and_close_joins_running_poll() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = gate
        .request_poll(pipe(4), Schedule::Immediate)?
        .ok_or(Error::State)?;
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    assert!(
        gate.finish(running, Disposition::Fault, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    let _closed = gate.close(&mut io);
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    let mut gate = Gate::new(BOOT, Lines::direct(inventory())?);
    gate.start(&mut io)?;
    let ticket = gate
        .request_poll(pipe(4), Schedule::Immediate)?
        .ok_or(Error::State)?;
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(gate.request_poll(pipe(4), Schedule::Immediate)?.is_none());
    let _closed = gate.close(&mut io);
    assert!(!gate.drained());
    assert!(
        gate.finish(running, Disposition::Continue(Schedule::Immediate), &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(gate.drained());
    Ok(())
}

fn hybrid_inventory() -> Result<Lines, Error> {
    let [first, second, third, fourth, fifth] = [100, 103, 106, 109, 115].map(NonZeroU32::new);
    Lines::hybrid([
        first.ok_or(Error::Inventory)?,
        second.ok_or(Error::Inventory)?,
        third.ok_or(Error::Inventory)?,
        fourth.ok_or(Error::Inventory)?,
        fifth.ok_or(Error::Inventory)?,
    ])
}

#[test]
fn shared_hybrid_vector_owns_both_pipes_and_masks_once() -> Result<(), Error> {
    let lines = hybrid_inventory()?;
    let irq = lines.line(0).ok_or(Error::Inventory)?;
    assert_eq!(lines.line(9), Some(irq));
    assert_eq!(lines.pipes(irq).collect::<Vec<_>>(), [0, 9]);
    assert_eq!(lines.iter().count(), 5);
    let mut gate = Gate::new(BOOT, lines);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    assert_eq!(io.unmasks, [100, 103, 106, 109, 115]);
    let mut batch = gate.interrupt(BOOT, irq, &mut io)?;
    let first = gate
        .begin(batch[0].take().ok_or(Error::State)?)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let second = gate
        .begin(batch[9].take().ok_or(Error::State)?)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(batch.iter().all(Option::is_none));
    assert_eq!(io.masks, [100]);
    assert!(
        gate.finish(first, Disposition::Rearm, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert_eq!(io.depth[0], 1);
    // An in-flight callback for the masked vector must revisit the idle
    // sibling and retain a retrigger on the sibling still servicing it.
    let mut batch = gate.interrupt(BOOT, irq, &mut io)?;
    let first = gate
        .begin(batch[0].take().ok_or(Error::State)?)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(batch.iter().all(Option::is_none));
    let retry = gate
        .finish(second, Disposition::Rearm, &mut io)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.finish(first, Disposition::Rearm, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert_eq!(io.depth[0], 1);
    let second = gate
        .begin(retry)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.finish(second, Disposition::Rearm, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert_eq!(io.depth[0], 0);
    assert_eq!(io.masks, [100]);
    assert_eq!(io.unmasks, [100, 103, 106, 109, 115, 100]);
    let closed = gate.close(&mut io);
    assert_eq!(closed.lines().iter().count(), 5);
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn fault_or_close_on_shared_vector_never_rearms_a_sibling() -> Result<(), Error> {
    for close_first in [false, true] {
        let lines = hybrid_inventory()?;
        let irq = lines.line(0).ok_or(Error::Inventory)?;
        let mut gate = Gate::new(BOOT, lines);
        let mut io = Backend::registered();
        gate.start(&mut io)?;
        let mut batch = gate.interrupt(BOOT, irq, &mut io)?;
        let first = gate
            .begin(batch[0].take().ok_or(Error::State)?)
            .map_err(|failure| failure.reason)?
            .ok_or(Error::State)?;
        let second = batch[9].take().ok_or(Error::State)?;
        if close_first {
            let _closed = gate.close(&mut io);
        }
        assert!(
            gate.finish(first, Disposition::Fault, &mut io)
                .map_err(|failure| failure.reason)?
                .is_none()
        );
        if let Some(second) = gate.begin(second).map_err(|failure| failure.reason)? {
            assert!(
                gate.finish(second, Disposition::Rearm, &mut io)
                    .map_err(|failure| failure.reason)?
                    .is_none()
            );
        }
        assert_eq!(io.depth[0], 1);
        assert!(
            gate.interrupt(BOOT, irq, &mut io)?
                .iter()
                .all(Option::is_none)
        );
        let _closed = gate.close(&mut io);
        assert!(gate.drained());
        assert_eq!(io.depth, [1; 12]);
    }
    Ok(())
}
