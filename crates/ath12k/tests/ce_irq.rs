// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_irq::{Disposition, Error, Gate, Io, Lines, Schedule},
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
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
    let mut io = Backend::registered();
    assert!(gate.interrupt(pipe(1), &mut io)?.is_none());
    gate.start(&mut io)?;
    assert_eq!(io.unmasks, [100, 103, 106, 109, 115, 127]);
    assert!(
        gate.request_poll(pipe(3), Schedule::Immediate, &mut io)?
            .is_none()
    );
    let queued = gate.interrupt(pipe(1), &mut io)?.ok_or(Error::State)?;
    assert!(gate.interrupt(pipe(1), &mut io)?.is_none());
    let running = gate
        .begin(queued)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    let queued = gate.interrupt(pipe(2), &mut io)?.ok_or(Error::State)?;
    let cancel = gate.interrupt(pipe(3), &mut io)?.ok_or(Error::State)?;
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
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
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
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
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
        gate.interrupt(stale, &mut io),
        Err(Error::WrongBoot)
    ));
    assert!(matches!(
        gate.interrupt(pipe(12), &mut io),
        Err(Error::Pipe)
    ));
    assert!(gate.interrupt(pipe(4), &mut io)?.is_none());
    for _ in 0..10 {
        let ticket = gate.interrupt(pipe(1), &mut io)?.ok_or(Error::State)?;
        let running = gate
            .begin(ticket)
            .map_err(|failure| failure.reason)?
            .ok_or(Error::State)?;
        assert!(gate.interrupt(pipe(1), &mut io)?.is_none());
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
    assert_eq!(Lines::new(lines), Err(Error::Inventory));
    let mut lines = inventory();
    lines[4] = NonZeroU32::new(999);
    assert_eq!(Lines::new(lines), Err(Error::Inventory));
    let mut lines = inventory();
    lines[2] = lines[1];
    assert_eq!(Lines::new(lines), Err(Error::AliasedLine));
}

#[test]
fn rejected_work_handoffs_return_the_original_ticket() -> Result<(), Error> {
    let lines = Lines::new(inventory())?;
    let mut gate = Gate::new(BOOT, lines);
    let stale_boot = BootIdentity {
        generation: BOOT.generation.saturating_add(1),
        ..BOOT
    };
    let mut stale = Gate::new(stale_boot, lines);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = gate.interrupt(pipe(1), &mut io)?.ok_or(Error::State)?;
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
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = gate.interrupt(pipe(1), &mut io)?.ok_or(Error::State)?;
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
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = gate.interrupt(pipe(2), &mut io)?.ok_or(Error::State)?;
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.finish(running, Disposition::Fault, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(gate.interrupt(pipe(2), &mut io)?.is_none());
    assert_eq!(io.depth[2], 1);
    let _closed = gate.close(&mut io);
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}

#[test]
fn poll_only_service_coalesces_queued_triggers_and_replays_running_trigger() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
    let mut io = Backend::registered();
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
    gate.start(&mut io)?;
    assert!(
        gate.request_poll(pipe(6), Schedule::Immediate, &mut io)?
            .is_none()
    );
    assert!(
        gate.request_poll(pipe(1), Schedule::Immediate, &mut io)?
            .is_none()
    );
    let ticket = gate
        .request_poll(pipe(4), Schedule::Delayed, &mut io)?
        .ok_or(Error::State)?;
    assert_eq!(ticket.schedule(), Schedule::Delayed);
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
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
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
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
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let ticket = gate
        .request_poll(pipe(4), Schedule::Immediate, &mut io)?
        .ok_or(Error::State)?;
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
    assert!(
        gate.finish(running, Disposition::Fault, &mut io)
            .map_err(|failure| failure.reason)?
            .is_none()
    );
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
    let _closed = gate.close(&mut io);
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    let mut gate = Gate::new(BOOT, Lines::new(inventory())?);
    gate.start(&mut io)?;
    let ticket = gate
        .request_poll(pipe(4), Schedule::Immediate, &mut io)?
        .ok_or(Error::State)?;
    let running = gate
        .begin(ticket)
        .map_err(|failure| failure.reason)?
        .ok_or(Error::State)?;
    assert!(
        gate.request_poll(pipe(4), Schedule::Immediate, &mut io)?
            .is_none()
    );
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
